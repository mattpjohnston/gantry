//! `gantry vm` compatibility layer over `gantryd` for `linux-vm` and `windows-vm`.

use std::fmt::Write as _;
use std::io;
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::path::absolute;
use std::time::Duration;

use gantry_daemon::{DaemonError, DaemonRequest, DaemonResponse};
use gantry_vm::{
    ClonePolicy, DisplaySpec, GantryExitCode, GuestOs, LeaseRecord, LeaseState, NetworkSpec,
    now_epoch_secs,
};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::time::{Instant, sleep, timeout};

use crate::args::{
    DaemonTarget, VmAction, VmName, VmProxyArgs, VmScreenshotArgs, VmStartArgs, VmStopArgs,
    VmTargetArgs,
};
use crate::daemon;
use crate::format::{print, print_json, respond};
use crate::request::usage;

const VM_OWNER: &str = "gantry-vm";
const DEFAULT_TTL_SECS: u64 = 14_400;
const DEFAULT_IDLE_SECS: u64 = 1_800;
const SSH_ATTEMPT_LIMIT: Duration = Duration::from_secs(5);
const SSH_RETRY_DELAY: Duration = Duration::from_millis(250);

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

pub(crate) async fn run(action: VmAction) -> Result<u8, DaemonError> {
    match action {
        VmAction::List(connection) => list(&connection.target, connection.json).await,
        VmAction::Start(args) => start(args).await,
        VmAction::Stop(args) => stop(args).await,
        VmAction::Reset(args) => reset(args).await,
        VmAction::Screenshot(args) => screenshot(args).await,
        VmAction::Proxy(args) => proxy(args).await,
    }
}

async fn list(target: &DaemonTarget, json: bool) -> Result<u8, DaemonError> {
    let leases = list_vm_leases(target).await?;
    let vms: Vec<VmEntry> = [VmName::Linux, VmName::Windows]
        .into_iter()
        .map(|vm| {
            let profile = VmProfile::of(vm);
            match select_active(&leases, profile.key) {
                Some(lease) => VmEntry {
                    vm: profile.name,
                    state: state_name(lease.state),
                    lease_id: Some(lease.lease_id.clone()),
                    backend: lease.backend.clone(),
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
            }
        })
        .collect();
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
    let profile = VmProfile::of(args.vm);
    let target = &args.connection.target;
    let sizing = VmSizing {
        vcpus: args.vcpus,
        memory_mib: args.memory_mib,
        ttl_secs: args.ttl_secs,
        idle_secs: args.idle_secs,
    };
    let (lease, created) = ensure_lease(target, profile, sizing).await?;
    wait_for_ssh(
        target,
        &lease.lease_id,
        profile.name,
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
    let Some(active) = select_active(&leases, profile.key) else {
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
        lease_id: active.lease_id.clone(),
        owner: VM_OWNER.to_owned(),
        name: profile.name.to_owned(),
        source: args.source,
        output_path: Some(output_path),
    };
    let response = daemon::call(target, &request).await?;
    respond(&request, response, args.connection.json)
}

async fn proxy(args: VmProxyArgs) -> Result<u8, DaemonError> {
    let profile = VmProfile::of(args.vm);
    let target = &args.target;
    let leases = list_vm_leases(target).await?;
    let existing = select_active(&leases, profile.key).filter(|lease| {
        matches!(lease.state, LeaseState::Ready | LeaseState::Running)
            && !lease.is_expired_at(now_epoch_secs())
    });
    let (lease_id, created) = if let Some(lease) = existing {
        (lease.lease_id.clone(), false)
    } else {
        let (lease, created) = ensure_lease(target, profile, VmSizing::default()).await?;
        (lease.lease_id, created)
    };
    if created {
        wait_for_ssh(
            target,
            &lease_id,
            profile.name,
            args.port,
            args.ssh_timeout_secs,
        )
        .await?;
    }
    let stream = match daemon::tcp_forward(target, &lease_id, VM_OWNER, args.port).await {
        Ok(stream) => stream,
        Err(err)
            if !created
                && err.exit_code == GantryExitCode::InfraFailed
                && UnixStream::connect(&target.socket()).await.is_ok() =>
        {
            wait_for_ssh(
                target,
                &lease_id,
                profile.name,
                args.port,
                args.ssh_timeout_secs,
            )
            .await?;
            daemon::tcp_forward(target, &lease_id, VM_OWNER, args.port).await?
        }
        Err(err) => return Err(err),
    };
    bridge(stream).await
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

async fn ensure_lease(
    target: &DaemonTarget,
    profile: VmProfile,
    sizing: VmSizing,
) -> Result<(LeaseRecord, bool), DaemonError> {
    let existing = if sizing.vcpus.is_none() || sizing.memory_mib.is_none() {
        let leases = list_vm_leases(target).await?;
        let now = now_epoch_secs();
        select_active(&leases, profile.key)
            .filter(|lease| !lease.is_expired_at(now))
            .map(|lease| {
                (
                    NonZeroU32::new(lease.vcpus),
                    NonZeroU32::new(lease.memory_mib),
                )
            })
    } else {
        None
    };
    let (active_vcpus, active_mem) = existing.unwrap_or((None, None));
    let vcpus = sizing
        .vcpus
        .or(active_vcpus)
        .unwrap_or(profile.default_vcpus);
    let memory_mib = sizing
        .memory_mib
        .or(active_mem)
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
        _ => Err(DaemonError::new(
            GantryExitCode::Undetermined,
            "unexpected response from gantryd",
        )),
    }
}

async fn list_vm_leases(target: &DaemonTarget) -> Result<Vec<LeaseRecord>, DaemonError> {
    let request = DaemonRequest::ListLeases {
        owner: Some(VM_OWNER.to_owned()),
    };
    match daemon::call(target, &request).await? {
        DaemonResponse::Leases { leases } => Ok(leases),
        _ => Err(DaemonError::new(
            GantryExitCode::Undetermined,
            "unexpected response from gantryd",
        )),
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
            _ => {
                return Err(DaemonError::new(
                    GantryExitCode::Undetermined,
                    "unexpected response from gantryd",
                ));
            }
        }
    }
    Ok(destroyed)
}

fn select_active<'a>(leases: &'a [LeaseRecord], key: &str) -> Option<&'a LeaseRecord> {
    leases
        .iter()
        .filter(|lease| !lease.state.is_terminal() && lease.idempotency_key.as_deref() == Some(key))
        .max_by_key(|lease| {
            (
                matches!(lease.state, LeaseState::Ready | LeaseState::Running),
                lease.created_at_epoch_s,
                lease.revision,
            )
        })
}

async fn wait_for_ssh(
    target: &DaemonTarget,
    lease_id: &str,
    vm_name: &str,
    port: NonZeroU16,
    ssh_timeout_secs: NonZeroU64,
) -> Result<(), DaemonError> {
    let deadline = Instant::now() + Duration::from_secs(ssh_timeout_secs.get());
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(DaemonError::new(
                GantryExitCode::TimedOut,
                format!(
                    "{vm_name} did not answer SSH on port {port} within {ssh_timeout_secs}s; \
                     try: gantry vm screenshot {vm_name} /tmp/{vm_name}.png"
                ),
            ));
        }
        let attempt = remaining.min(SSH_ATTEMPT_LIMIT);
        match daemon::tcp_forward(target, lease_id, VM_OWNER, port).await {
            Ok(mut stream) => {
                if matches!(
                    timeout(attempt, read_ssh_banner(&mut stream)).await,
                    Ok(Ok(true))
                ) {
                    return Ok(());
                }
            }
            Err(err) if err.exit_code != GantryExitCode::InfraFailed => return Err(err),
            Err(err) => {
                if UnixStream::connect(&target.socket()).await.is_err() {
                    return Err(err);
                }
                check_lease_alive(target, lease_id, vm_name).await?;
            }
        }
        let delay = SSH_RETRY_DELAY.min(deadline.saturating_duration_since(Instant::now()));
        if !delay.is_zero() {
            sleep(delay).await;
        }
    }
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
        Err(err) if err.exit_code != GantryExitCode::InfraFailed => Err(err),
        _ => Ok(()),
    }
}

async fn read_ssh_banner(stream: &mut UnixStream) -> io::Result<bool> {
    let mut banner = [0u8; 4];
    stream.read_exact(&mut banner).await?;
    Ok(&banner == b"SSH-")
}

async fn bridge(stream: UnixStream) -> Result<u8, DaemonError> {
    let (mut from_guest, mut to_guest) = stream.into_split();
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let upload = async {
        let copied = tokio::io::copy(&mut stdin, &mut to_guest).await;
        let _ = to_guest.shutdown().await;
        copied
    };
    let download = async {
        let copied = tokio::io::copy(&mut from_guest, &mut stdout).await;
        let flushed = stdout.flush().await;
        copied.and_then(|n| flushed.map(|()| n))
    };
    tokio::pin!(download);
    let result = tokio::select! {
        result = &mut download => result,
        upload = upload => match upload {
            Ok(_) => download.await,
            Err(err) if is_peer_close(&err) => download.await,
            Err(err) => Err(err),
        },
    };
    match result {
        Ok(_) => Ok(0),
        Err(err) if is_peer_close(&err) => Ok(0),
        Err(err) => Err(DaemonError::new(
            GantryExitCode::InfraFailed,
            format!("proxy I/O failed: {err}"),
        )),
    }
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

fn state_name(state: LeaseState) -> String {
    match serde_json::to_value(state) {
        Ok(serde_json::Value::String(name)) => name,
        _ => "unknown".to_owned(),
    }
}
