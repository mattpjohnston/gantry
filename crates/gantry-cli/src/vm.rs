//! `gantry vm` compatibility layer over `gantryd` for `linux-vm` and `windows-vm`.

use std::env;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write as _};
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf, absolute};
use std::process;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gantry_daemon::{CedePauseStatus, DaemonError, DaemonRequest, DaemonResponse};
use gantry_vm::{
    ClonePolicy, DisplaySpec, GantryExitCode, GuestOs, LeaseRecord, LeaseState, NetworkSpec,
    now_epoch_secs,
};
use rustix::event::{PollFd, PollFlags};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep, timeout_at};

use crate::args::{
    DaemonTarget, VmAction, VmName, VmProxyArgs, VmScreenshotArgs, VmSshConfigArgs, VmStartArgs,
    VmStopArgs, VmTargetArgs,
};
use crate::daemon;
use crate::format::{print, print_json, respond};
use crate::request::usage;

const VM_OWNER: &str = "gantry-vm";
const DEFAULT_TTL_SECS: u64 = 14_400;
const DEFAULT_IDLE_SECS: u64 = 1_800;
const SSH_ATTEMPT_LIMIT: Duration = Duration::from_secs(5);
const SSH_RETRY_DELAY: Duration = Duration::from_millis(250);
const STDIN_BUFFER_BYTES: usize = 16 * 1024;
const STDIN_QUEUE_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy)]
struct VmProfile {
    name: &'static str,
    key: &'static str,
    os: GuestOs,
    template: &'static str,
    default_backend: &'static str,
    default_vcpus: NonZeroU32,
    default_memory_mib: NonZeroU32,
    display: DisplaySpec,
}

impl VmProfile {
    fn of(vm: VmName) -> Self {
        let default_vcpus = NonZeroU32::new(4).unwrap_or(NonZeroU32::MIN);
        let default_memory_mib = NonZeroU32::new(4096).unwrap_or(NonZeroU32::MIN);
        match vm {
            VmName::Linux => Self {
                name: "linux-vm",
                key: "vm:linux-vm",
                os: GuestOs::Linux,
                template: "linux",
                default_backend: "cloud-hypervisor",
                default_vcpus,
                default_memory_mib,
                display: DisplaySpec::None,
            },
            VmName::Windows => Self {
                name: "windows-vm",
                key: "vm:windows-vm",
                os: GuestOs::Windows,
                template: "windows",
                default_backend: "qemu-desktop",
                default_vcpus,
                default_memory_mib,
                display: DisplaySpec::VirtualConsole {
                    width: 1280,
                    height: 720,
                },
            },
        }
    }
}

#[derive(Debug, Serialize)]
struct VmListOutput {
    vms: Vec<VmEntry>,
}

#[derive(Debug, Serialize)]
struct VmEntry {
    vm: &'static str,
    state: String,
    lease_id: Option<String>,
    backend: String,
    memory_mib: Option<u32>,
    vcpus: Option<u32>,
}

#[derive(Debug, Serialize)]
struct VmStartOutput {
    vm: &'static str,
    lease_id: String,
    created: bool,
    state: LeaseState,
    ssh_ready: bool,
}

#[derive(Debug, Serialize)]
struct VmStopOutput {
    vm: &'static str,
    was_running: bool,
    destroyed_leases: Vec<String>,
}

#[derive(Debug, Serialize)]
struct VmResetOutput {
    vm: &'static str,
    action: &'static str,
    destroyed_leases: Vec<String>,
}

struct VmSizing {
    vcpus: Option<NonZeroU32>,
    memory_mib: Option<NonZeroU32>,
    ttl_secs: u64,
    idle_secs: Option<u64>,
}

impl Default for VmSizing {
    fn default() -> Self {
        Self {
            vcpus: None,
            memory_mib: None,
            ttl_secs: DEFAULT_TTL_SECS,
            idle_secs: None,
        }
    }
}

pub(crate) async fn run(action: VmAction) -> Result<u8, DaemonError> {
    match action {
        VmAction::List(connection) => list(&connection.target, connection.json).await,
        VmAction::Start(args) => start(args).await,
        VmAction::Stop(args) => stop(args).await,
        VmAction::Reset(args) => reset(args).await,
        VmAction::Screenshot(args) => screenshot(args).await,
        VmAction::Proxy(args) => proxy(args).await,
        VmAction::SshConfig(args) => ssh_config(&args),
    }
}

fn validate_ssh_user(user: &str) -> Result<&str, DaemonError> {
    let invalid = user.is_empty()
        || user.starts_with('-')
        || user.chars().any(|ch| {
            ch.is_control()
                || ch.is_whitespace()
                || matches!(ch, '"' | '\'' | '\\' | '%' | '$' | '#' | '=')
        });
    if invalid {
        return Err(usage(format!("invalid SSH user {user:?}")));
    }
    Ok(user)
}

fn format_ssh_path(flag: &str, path: &Path) -> Result<String, DaemonError> {
    let text = path
        .to_str()
        .ok_or_else(|| usage(format!("{flag} must be valid UTF-8")))?;
    let bad_tilde = text.starts_with('~') && !text.starts_with("~/");
    if text.trim().is_empty()
        || bad_tilde
        || text
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '"' | '\'' | '\\' | '%' | '$'))
    {
        return Err(usage(format!("invalid path for {flag}: {text:?}")));
    }
    if text
        .chars()
        .any(|ch| ch.is_whitespace() || matches!(ch, '#' | '='))
    {
        Ok(format!("\"{text}\""))
    } else {
        Ok(text.to_owned())
    }
}

fn is_disabled_known_hosts(path: &Path) -> bool {
    matches!(path.to_str(), Some("none" | "/dev/null"))
}

fn resolve_known_hosts_path(raw: &Path) -> Result<Option<PathBuf>, DaemonError> {
    let text = raw
        .to_str()
        .ok_or_else(|| usage("--known-hosts must be valid UTF-8"))?;
    if text.trim().is_empty() || text.chars().any(char::is_control) {
        return Err(usage(format!("invalid path for --known-hosts: {text:?}")));
    }
    if matches!(text, "none" | "/dev/null") {
        return Ok(None);
    }
    if let Some(rest) = text.strip_prefix("~/") {
        let home = env::var_os("HOME")
            .filter(|val| !val.is_empty())
            .ok_or_else(|| usage("HOME must be set to expand ~/ in --known-hosts"))?;
        return Ok(Some(PathBuf::from(home).join(rest)));
    }
    if text.starts_with('~') {
        return Err(usage(format!("invalid path for --known-hosts: {text:?}")));
    }
    Ok(Some(raw.to_path_buf()))
}

fn format_proxy_arg(
    flag: &str,
    path: &Path,
    reject_leading_dash: bool,
) -> Result<String, DaemonError> {
    let text = path
        .to_str()
        .ok_or_else(|| usage(format!("{flag} must be valid UTF-8")))?;
    if text.is_empty()
        || (reject_leading_dash && (text.trim().is_empty() || text.starts_with('-')))
        || text.chars().any(|ch| ch.is_control() || ch == '%')
    {
        return Err(usage(format!("invalid value for {flag}: {text:?}")));
    }
    let is_safe_bare = text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b':' | b'-'));
    if is_safe_bare {
        Ok(text.to_owned())
    } else {
        Ok(format!("'{}'", text.replace('\'', "'\\''")))
    }
}

fn ssh_config(args: &VmSshConfigArgs) -> Result<u8, DaemonError> {
    let user = args.user.as_deref().map(validate_ssh_user).transpose()?;
    let identity_file = args
        .identity_file
        .as_deref()
        .map(|path| format_ssh_path("--identity-file", path))
        .transpose()?;
    let known_hosts = format_ssh_path("--known-hosts", &args.known_hosts)?;
    let proxy_known_hosts = if is_disabled_known_hosts(&args.known_hosts) {
        None
    } else {
        Some(format_proxy_arg("--known-hosts", &args.known_hosts, false)?)
    };
    let proxy_bin = format_proxy_arg("--proxy-bin", &args.proxy_bin, true)?;
    let state_dir = args
        .state_dir
        .as_deref()
        .map(|path| format_proxy_arg("--state-dir", path, false))
        .transpose()?;
    let socket = args
        .socket
        .as_deref()
        .map(|path| format_proxy_arg("--socket", path, false))
        .transpose()?;

    let targets: &[VmName] = match &args.vm {
        Some(vm) => std::slice::from_ref(vm),
        None => &[VmName::Linux, VmName::Windows],
    };
    let mut text = String::new();
    for (idx, vm) in targets.iter().enumerate() {
        if idx > 0 {
            text.push('\n');
        }
        let name = VmProfile::of(*vm).name;
        let mut proxy_cmd = format!("{proxy_bin} vm proxy {name} --port %p");
        if let Some(dir) = &state_dir {
            let _ = write!(proxy_cmd, " --state-dir={dir}");
        }
        if let Some(sock) = &socket {
            let _ = write!(proxy_cmd, " --socket={sock}");
        }
        if let Some(kh) = &proxy_known_hosts {
            let _ = write!(proxy_cmd, " --known-hosts={kh}");
        }
        let _ = writeln!(text, "Host {name}");
        let _ = writeln!(text, "    HostKeyAlias {name}");
        let _ = writeln!(text, "    Port 22");
        if let Some(user) = user {
            let _ = writeln!(text, "    User {user}");
        }
        if let Some(identity) = &identity_file {
            let _ = writeln!(text, "    IdentityFile {identity}");
        }
        let _ = writeln!(text, "    ProxyCommand {proxy_cmd}");
        let _ = writeln!(text, "    ForwardAgent no");
        let _ = writeln!(text, "    ClearAllForwardings yes");
        let _ = writeln!(text, "    IdentitiesOnly yes");
        let _ = writeln!(text, "    IdentityAgent none");
        let _ = writeln!(text, "    ForwardX11 no");
        let _ = writeln!(text, "    PermitLocalCommand no");
        let _ = writeln!(text, "    Tunnel no");
        let _ = writeln!(text, "    HashKnownHosts no");
        let _ = writeln!(text, "    StrictHostKeyChecking accept-new");
        let _ = writeln!(text, "    UserKnownHostsFile {known_hosts}");
    }
    print(&text)?;
    Ok(0)
}

fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

fn write_private_atomic(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    for attempt in 0..16u32 {
        let tmp_name = format!(
            ".{}.tmp.{}.{}.{}",
            target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("gantry"),
            process::id(),
            nanos,
            attempt
        );
        let tmp = parent.join(tmp_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
        {
            Ok(mut file) => {
                if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
                    let _ = fs::remove_file(&tmp);
                    return Err(err);
                }
                drop(file);
                if let Err(err) = fs::rename(&tmp, target) {
                    let _ = fs::remove_file(&tmp);
                    return Err(err);
                }
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate unique temporary file",
    ))
}

fn pattern_matches_vm(pattern: &str, vm_name: &str) -> bool {
    if pattern.eq_ignore_ascii_case(vm_name) {
        return true;
    }
    pattern
        .strip_prefix('[')
        .and_then(|rest| rest.split_once("]:"))
        .is_some_and(|(host, _port)| host.eq_ignore_ascii_case(vm_name))
}

fn strip_known_hosts_entry(content: &str, vm_name: &str) -> String {
    let mut out = String::with_capacity(content.len());
    for line in content.split_inclusive('\n') {
        let (body, nl) = line
            .strip_suffix('\n')
            .map_or((line, ""), |stripped| (stripped, "\n"));
        let trimmed = body.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out.push_str(line);
            continue;
        }
        let mut rest = trimmed;
        let prefix_len = body.len() - trimmed.len();
        let mut host_start = prefix_len;
        if let Some(marker) = rest.split_whitespace().next()
            && matches!(marker, "@cert-authority" | "@revoked")
        {
            let after_marker = &rest[marker.len()..];
            let ws_len = after_marker.len() - after_marker.trim_start().len();
            host_start += marker.len() + ws_len;
            rest = after_marker.trim_start();
        }
        let Some(hosts_token) = rest.split_whitespace().next() else {
            out.push_str(line);
            continue;
        };
        let host_end = host_start + hosts_token.len();
        let kept: Vec<&str> = hosts_token
            .split(',')
            .filter(|pat| !pattern_matches_vm(pat, vm_name))
            .collect();
        if kept.is_empty() {
            continue;
        }
        if kept.len() == hosts_token.split(',').count() {
            out.push_str(line);
            continue;
        }
        out.push_str(&body[..host_start]);
        out.push_str(&kept.join(","));
        out.push_str(&body[host_end..]);
        out.push_str(nl);
    }
    out
}

fn sync_host_key_for_lease(
    known_hosts: &Path,
    state_dir: &Path,
    vm_name: &str,
    lease_id: &str,
) -> io::Result<()> {
    if let Some(parent) = known_hosts.parent().filter(|p| !p.as_os_str().is_empty())
        && !parent.exists()
    {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    let lock_path = append_path_suffix(known_hosts, ".lock");
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)?;
    lock_file.lock()?;

    let marker_path = append_path_suffix(known_hosts, &format!(".{vm_name}.lease"));
    let expected = format!("{}\t{}\n", state_dir.display(), lease_id);
    if fs::read_to_string(&marker_path).ok().as_deref() == Some(expected.as_str()) {
        return Ok(());
    }
    match fs::read_to_string(known_hosts) {
        Ok(existing) => {
            let filtered = strip_known_hosts_entry(&existing, vm_name);
            if filtered != existing {
                write_private_atomic(known_hosts, filtered.as_bytes())?;
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    write_private_atomic(&marker_path, expected.as_bytes())
}

async fn list(target: &DaemonTarget, json: bool) -> Result<u8, DaemonError> {
    let leases = list_vm_leases(target).await?;
    let mut vms = Vec::with_capacity(2);
    for vm in [VmName::Linux, VmName::Windows] {
        let profile = VmProfile::of(vm);
        let entry = match select_active(target, &leases, profile.key).await? {
            Some(lease) => VmEntry {
                vm: profile.name,
                state: state_name(lease.state),
                lease_id: Some(lease.lease_id),
                backend: lease.backend,
                memory_mib: Some(lease.memory_mib),
                vcpus: Some(lease.vcpus),
            },
            None => VmEntry {
                vm: profile.name,
                state: "off".to_owned(),
                lease_id: None,
                backend: profile.default_backend.to_owned(),
                memory_mib: None,
                vcpus: None,
            },
        };
        vms.push(entry);
    }
    let output = VmListOutput { vms };
    if json {
        print_json(&output)?;
    } else {
        let mut table = String::from(
            "NAME         STATE      LEASE           BACKEND           MEMORY    VCPUS\n",
        );
        for entry in &output.vms {
            let lease = entry.lease_id.as_deref().unwrap_or("-");
            let memory = entry
                .memory_mib
                .map_or_else(|| "-".to_owned(), |mib| format!("{mib} MiB"));
            let vcpus = entry
                .vcpus
                .map_or_else(|| "-".to_owned(), |n| n.to_string());
            let _ = writeln!(
                table,
                "{:<12} {:<10} {:<15} {:<17} {:<9} {}",
                entry.vm, entry.state, lease, entry.backend, memory, vcpus
            );
        }
        print(&table)?;
    }
    Ok(0)
}

async fn start(args: VmStartArgs) -> Result<u8, DaemonError> {
    let _ = ssh_deadline(args.ssh_timeout_secs)?;
    let profile = VmProfile::of(args.vm);
    let target = &args.connection.target;
    let sizing = VmSizing {
        vcpus: args.vcpus,
        memory_mib: args.memory_mib,
        ttl_secs: args.ttl_secs,
        idle_secs: args.idle_secs,
    };
    let (lease, created) = ensure_lease(target, profile, sizing).await?;
    let _ = wait_for_ssh_stream(
        target,
        &lease.lease_id,
        profile,
        args.port,
        args.ssh_timeout_secs,
    )
    .await?;
    if args.connection.json {
        print_json(&VmStartOutput {
            vm: profile.name,
            lease_id: lease.lease_id,
            created,
            state: lease.state,
            ssh_ready: true,
        })?;
    } else {
        print(&format!(
            "{} is ready: ssh {}\n",
            profile.name, profile.name
        ))?;
    }
    Ok(0)
}

async fn stop(args: VmStopArgs) -> Result<u8, DaemonError> {
    let profile = VmProfile::of(args.vm);
    let target = &args.connection.target;
    let leases = list_vm_leases(target).await?;
    let active_ids: Vec<String> = leases
        .into_iter()
        .filter(|lease| {
            !lease.state.is_terminal() && lease.idempotency_key.as_deref() == Some(profile.key)
        })
        .map(|lease| lease.lease_id)
        .collect();
    let destroyed = destroy_leases(target, active_ids, args.force).await?;
    let was_running = !destroyed.is_empty();
    if args.connection.json {
        print_json(&VmStopOutput {
            vm: profile.name,
            was_running,
            destroyed_leases: destroyed,
        })?;
    } else if was_running {
        print(&format!(
            "{} is off (disposable disk discarded).\n",
            profile.name
        ))?;
    } else {
        print(&format!("{} is off.\n", profile.name))?;
    }
    Ok(0)
}

async fn reset(args: VmTargetArgs) -> Result<u8, DaemonError> {
    let profile = VmProfile::of(args.vm);
    let target = &args.connection.target;
    let leases = list_vm_leases(target).await?;
    let ids: Vec<String> = leases
        .into_iter()
        .filter(|lease| {
            lease.state != LeaseState::Released
                && lease.idempotency_key.as_deref() == Some(profile.key)
        })
        .map(|lease| lease.lease_id)
        .collect();
    let destroyed = destroy_leases(target, ids, true).await?;
    if args.connection.json {
        print_json(&VmResetOutput {
            vm: profile.name,
            action: "reset",
            destroyed_leases: destroyed,
        })?;
    } else {
        print(&format!("{} is back to its clean base.\n", profile.name))?;
    }
    Ok(0)
}

async fn screenshot(args: VmScreenshotArgs) -> Result<u8, DaemonError> {
    let profile = VmProfile::of(args.vm);
    let target = &args.connection.target;
    let leases = list_vm_leases(target).await?;
    let Some(active) = select_active(target, &leases, profile.key).await? else {
        return Err(DaemonError::new(
            GantryExitCode::InfraFailed,
            format!(
                "{} is not running; start it with `gantry vm start {}`",
                profile.name, profile.name
            ),
        ));
    };
    let output_path = absolute(&args.output)
        .map_err(|err| usage(format!("output path {}: {err}", args.output.display())))?;
    let request = DaemonRequest::Screenshot {
        lease_id: active.lease_id,
        owner: VM_OWNER.to_owned(),
        name: profile.name.to_owned(),
        source: args.source,
        output_path: Some(output_path),
    };
    let response = daemon::call(target, &request).await?;
    respond(&request, response, args.connection.json)
}

async fn proxy(args: VmProxyArgs) -> Result<u8, DaemonError> {
    let _ = ssh_deadline(args.ssh_timeout_secs)?;
    let known_hosts = args
        .known_hosts
        .as_deref()
        .map(resolve_known_hosts_path)
        .transpose()?
        .flatten();
    let profile = VmProfile::of(args.vm);
    let target = &args.target;
    let leases = list_vm_leases(target).await?;
    let lease = match select_active(target, &leases, profile.key)
        .await?
        .filter(|lease| matches!(lease.state, LeaseState::Ready | LeaseState::Running))
    {
        Some(lease) => lease,
        None => ensure_lease(target, profile, VmSizing::default()).await?.0,
    };
    let (stream, banner) = wait_for_ssh_stream(
        target,
        &lease.lease_id,
        profile,
        args.port,
        args.ssh_timeout_secs,
    )
    .await?;
    if let Some(known_hosts_path) = known_hosts {
        let state_dir = absolute(target.state_dir())?;
        sync_host_key_for_lease(&known_hosts_path, &state_dir, profile.name, &lease.lease_id)?;
    }
    bridge(stream, banner).await
}

fn ssh_deadline(ssh_timeout_secs: NonZeroU64) -> Result<Instant, DaemonError> {
    Instant::now()
        .checked_add(Duration::from_secs(ssh_timeout_secs.get()))
        .ok_or_else(|| {
            usage(format!(
                "--ssh-timeout-secs {ssh_timeout_secs} is too large"
            ))
        })
}

async fn ensure_lease(
    target: &DaemonTarget,
    profile: VmProfile,
    sizing: VmSizing,
) -> Result<(LeaseRecord, bool), DaemonError> {
    let active = if sizing.vcpus.is_none() || sizing.memory_mib.is_none() {
        let leases = list_vm_leases(target).await?;
        select_active(target, &leases, profile.key).await?
    } else {
        None
    };
    let vcpus = sizing
        .vcpus
        .or_else(|| {
            active
                .as_ref()
                .and_then(|lease| NonZeroU32::new(lease.vcpus))
        })
        .unwrap_or(profile.default_vcpus);
    let memory_mib = sizing
        .memory_mib
        .or_else(|| {
            active
                .as_ref()
                .and_then(|lease| NonZeroU32::new(lease.memory_mib))
        })
        .unwrap_or(profile.default_memory_mib);
    let idle_timeout_secs = sizing
        .idle_secs
        .unwrap_or(DEFAULT_IDLE_SECS)
        .min(sizing.ttl_secs);
    let request = DaemonRequest::CreateLease {
        owner: VM_OWNER.to_owned(),
        idempotency_key: Some(profile.key.to_owned()),
        os: profile.os,
        template: Some(profile.template.to_owned()),
        boot: None,
        vcpus,
        memory_mib,
        network: NetworkSpec::None,
        display: profile.display,
        clone_policy: ClonePolicy::ReflinkOnly,
        ttl_secs: sizing.ttl_secs,
        idle_timeout_secs,
        keep_on_fail_secs: None,
    };
    match daemon::call(target, &request).await? {
        DaemonResponse::LeaseCreated { lease, created } => Ok((*lease, created)),
        _ => Err(unexpected()),
    }
}

async fn list_vm_leases(target: &DaemonTarget) -> Result<Vec<LeaseRecord>, DaemonError> {
    let request = DaemonRequest::ListLeases {
        owner: Some(VM_OWNER.to_owned()),
    };
    match daemon::call(target, &request).await? {
        DaemonResponse::Leases { leases } => Ok(leases),
        _ => Err(unexpected()),
    }
}

async fn destroy_leases(
    target: &DaemonTarget,
    lease_ids: Vec<String>,
    force: bool,
) -> Result<Vec<String>, DaemonError> {
    let mut destroyed = Vec::with_capacity(lease_ids.len());
    for lease_id in lease_ids {
        let request = DaemonRequest::DestroyLease {
            lease_id: lease_id.clone(),
            owner: VM_OWNER.to_owned(),
            force,
        };
        match daemon::call(target, &request).await? {
            DaemonResponse::LeaseDestroyed { .. } => destroyed.push(lease_id),
            _ => return Err(unexpected()),
        }
    }
    Ok(destroyed)
}

/// Selects the newest live lease for `key`, ignoring superseded, destroying, and hard-expired
/// records, and consulting Cede pause totals before treating a `Ready` lease as idle-expired.
async fn select_active(
    target: &DaemonTarget,
    leases: &[LeaseRecord],
    key: &str,
) -> Result<Option<LeaseRecord>, DaemonError> {
    let now = now_epoch_secs();
    let mut candidates: Vec<&LeaseRecord> = leases
        .iter()
        .filter(|lease| {
            !lease.state.is_terminal()
                && lease.state != LeaseState::Destroying
                && !lease.superseded
                && lease.idempotency_key.as_deref() == Some(key)
                && now < lease.hard_deadline_epoch_s
        })
        .collect();
    candidates.sort_by(|a, b| {
        (b.created_at_epoch_s, b.revision).cmp(&(a.created_at_epoch_s, a.revision))
    });
    for lease in candidates {
        if !lease.is_expired_at(now) {
            return Ok(Some(lease.clone()));
        }
        if lease.state == LeaseState::Ready && lease.cede_job_id.is_some() {
            let request = DaemonRequest::InspectLease {
                lease_id: lease.lease_id.clone(),
                owner: Some(VM_OWNER.to_owned()),
            };
            match daemon::call(target, &request).await {
                Ok(DaemonResponse::Lease {
                    lease: latest,
                    cede_pause,
                    ..
                }) => {
                    if !latest.state.is_terminal()
                        && latest.state != LeaseState::Destroying
                        && !latest.superseded
                        && is_live_with_pause(&latest, &cede_pause, now_epoch_secs())
                    {
                        return Ok(Some(*latest));
                    }
                }
                Ok(_) => return Err(unexpected()),
                Err(err) if err.exit_code != GantryExitCode::InfraFailed => return Err(err),
                Err(_) => {}
            }
        }
    }
    Ok(None)
}

/// Mirrors `LeaseManager::credit_pauses` so a paused Cede lease stays visible as active.
fn is_live_with_pause(lease: &LeaseRecord, pause: &CedePauseStatus, now: u64) -> bool {
    let paused_ms = pause
        .pause_total_ms
        .saturating_sub(lease.pause_total_ms_baseline);
    let credited = lease
        .last_active_epoch_s
        .saturating_add(paused_ms.div_ceil(1000));
    let effective_last_active = if pause.paused { now } else { now.min(credited) };
    now < lease.hard_deadline_epoch_s
        && now < effective_last_active.saturating_add(lease.idle_timeout_secs)
}

async fn wait_for_ssh_stream(
    target: &DaemonTarget,
    lease_id: &str,
    profile: VmProfile,
    port: NonZeroU16,
    ssh_timeout_secs: NonZeroU64,
) -> Result<(UnixStream, [u8; 4]), DaemonError> {
    // Start the SSH wait deadline after lease setup so VM boot never consumes the SSH budget.
    let deadline = ssh_deadline(ssh_timeout_secs)?;
    let timed_out = || ssh_timed_out(profile, lease_id, port, ssh_timeout_secs);
    loop {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        let forwarded = timeout_at(
            deadline,
            daemon::tcp_forward(target, lease_id, VM_OWNER, port),
        )
        .await
        .map_err(|_| timed_out())?;
        match forwarded {
            Ok(mut stream) => {
                let attempt_end = deadline.min(Instant::now() + SSH_ATTEMPT_LIMIT);
                if let Ok(Ok(Some(banner))) =
                    timeout_at(attempt_end, read_ssh_banner(&mut stream)).await
                {
                    return Ok((stream, banner));
                }
            }
            Err(err) if err.exit_code != GantryExitCode::InfraFailed => return Err(err),
            Err(err) => {
                let connected = timeout_at(deadline, UnixStream::connect(&target.socket()))
                    .await
                    .map_err(|_| timed_out())?;
                if connected.is_err() {
                    return Err(err);
                }
                timeout_at(deadline, check_lease_alive(target, lease_id, profile.name))
                    .await
                    .map_err(|_| timed_out())??;
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timed_out());
        }
        sleep(SSH_RETRY_DELAY.min(remaining)).await;
    }
}

fn ssh_timed_out(
    profile: VmProfile,
    lease_id: &str,
    port: NonZeroU16,
    ssh_timeout_secs: NonZeroU64,
) -> DaemonError {
    let hint = if profile.os == GuestOs::Windows {
        format!(
            "try: gantry vm screenshot {} /tmp/{}.png",
            profile.name, profile.name
        )
    } else {
        format!("try: gantry inspect --lease {lease_id} --owner {VM_OWNER}")
    };
    DaemonError::new(
        GantryExitCode::TimedOut,
        format!(
            "{} did not answer SSH on port {port} within {ssh_timeout_secs}s; {hint}",
            profile.name
        ),
    )
}

async fn check_lease_alive(
    target: &DaemonTarget,
    lease_id: &str,
    vm_name: &str,
) -> Result<(), DaemonError> {
    let request = DaemonRequest::InspectLease {
        lease_id: lease_id.to_owned(),
        owner: Some(VM_OWNER.to_owned()),
    };
    match daemon::call(target, &request).await {
        Ok(DaemonResponse::Lease { lease, .. }) if lease.state.is_terminal() => {
            Err(DaemonError::new(
                GantryExitCode::InfraFailed,
                format!(
                    "{vm_name} stopped while waiting for SSH (state={})",
                    state_name(lease.state)
                ),
            ))
        }
        Ok(DaemonResponse::Lease { .. }) => Ok(()),
        Ok(_) => Err(unexpected()),
        Err(err) if err.exit_code != GantryExitCode::InfraFailed => Err(err),
        Err(_) => Ok(()),
    }
}

async fn read_ssh_banner(stream: &mut UnixStream) -> io::Result<Option<[u8; 4]>> {
    let mut banner = [0u8; 4];
    stream.read_exact(&mut banner).await?;
    Ok((&banner == b"SSH-").then_some(banner))
}

async fn bridge(stream: UnixStream, prefix: [u8; 4]) -> Result<u8, DaemonError> {
    let (mut from_guest, mut to_guest) = stream.into_split();
    let mut stdout = tokio::io::stdout();
    let wrote_prefix = match stdout.write_all(&prefix).await {
        Ok(()) => stdout.flush().await,
        Err(err) => Err(err),
    };
    if let Err(err) = wrote_prefix {
        return if is_peer_close(&err) {
            Ok(0)
        } else {
            Err(DaemonError::new(
                GantryExitCode::InfraFailed,
                format!("proxy I/O failed: {err}"),
            ))
        };
    }

    let StdinReader {
        cancel,
        mut chunks,
        thread,
    } = spawn_stdin_reader().map_err(|err| {
        DaemonError::new(
            GantryExitCode::InfraFailed,
            format!("proxy stdin reader failed: {err}"),
        )
    })?;

    let result = {
        let upload = async {
            while let Some(chunk) = chunks.recv().await {
                let bytes = chunk?;
                to_guest.write_all(&bytes).await?;
            }
            let _ = to_guest.shutdown().await;
            Ok::<(), io::Error>(())
        };
        let download = async {
            let copied = tokio::io::copy(&mut from_guest, &mut stdout).await;
            let flushed = stdout.flush().await;
            copied.and(flushed)
        };
        tokio::pin!(download);
        tokio::select! {
            result = &mut download => result,
            upload = upload => match upload {
                Ok(()) => download.await,
                Err(err) if is_peer_close(&err) => download.await,
                Err(err) => Err(err),
            },
        }
    };
    // Close the channel receiver (waking `blocking_send` under stdin backpressure) and the cancel
    // pipe (waking `poll` when stdin is idle) before joining the reader thread.
    drop(chunks);
    drop(cancel);
    let _ = thread.join();
    match result {
        Ok(()) => Ok(0),
        Err(err) if is_peer_close(&err) => Ok(0),
        Err(err) => Err(DaemonError::new(
            GantryExitCode::InfraFailed,
            format!("proxy I/O failed: {err}"),
        )),
    }
}

struct StdinReader {
    cancel: StdUnixStream,
    chunks: mpsc::Receiver<io::Result<Vec<u8>>>,
    thread: JoinHandle<()>,
}

fn spawn_stdin_reader() -> io::Result<StdinReader> {
    let (cancel, cancel_rx) = StdUnixStream::pair()?;
    let (tx, chunks) = mpsc::channel(STDIN_QUEUE_DEPTH);
    let thread = thread::spawn(move || {
        let stdin = io::stdin();
        let mut buf = vec![0u8; STDIN_BUFFER_BYTES];
        loop {
            let mut fds = [
                PollFd::new(&stdin, PollFlags::IN),
                PollFd::new(&cancel_rx, PollFlags::IN),
            ];
            match rustix::event::poll(&mut fds, None) {
                Ok(_) => {}
                Err(err) => {
                    let io_err = io::Error::from(err);
                    if io_err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    let _ = tx.blocking_send(Err(io_err));
                    break;
                }
            }
            if !fds[1].revents().is_empty() {
                break;
            }
            let revents = fds[0].revents();
            if revents.contains(PollFlags::NVAL) {
                break;
            }
            if revents.intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR) {
                match stdin.lock().read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.blocking_send(Ok(buf[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) => {
                        let _ = tx.blocking_send(Err(err));
                        break;
                    }
                }
            }
        }
    });
    Ok(StdinReader {
        cancel,
        chunks,
        thread,
    })
}

fn is_peer_close(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::NotConnected
    )
}

fn unexpected() -> DaemonError {
    DaemonError::new(
        GantryExitCode::Undetermined,
        "unexpected response from gantryd",
    )
}

fn state_name(state: LeaseState) -> String {
    match serde_json::to_value(state) {
        Ok(serde_json::Value::String(name)) => name,
        _ => "unknown".to_owned(),
    }
}
