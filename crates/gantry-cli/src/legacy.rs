//! Commands that work on this host or GitHub directly, without gantryd.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Subcommand, ValueEnum};
use gantry_daemon::{DaemonConfig, DaemonError, resolve_daemon_target, verify_template};
use gantry_policy::{
    GantryConfig, PolitenessConfig, TrustTier, evaluate_capacity, sample_linux_pressure,
};
use gantry_scaleset::{GitHubConfigUrl, ScaleSetAuth, ScaleSetClient, ScaleSetError};
use gantry_vm::{
    CreateLeaseRequest, EgressPolicy, FirewallSpec, GantryExitCode, GuestOs, LeaseStore, VmError,
    now_epoch_secs, probe_host_readiness, render_nftables_ruleset,
};
use serde::Serialize;

use crate::args::CliGuestOs;
use crate::format::{print, print_json};
use crate::request::usage;

#[derive(Debug, Subcommand)]
pub(crate) enum HostCommand {
    /// Probe host virtualization across Cloud Hypervisor, QEMU/swtpm, Cede, and Apple Silicon.
    Doctor {
        /// Data directory where ephemeral disk clones and lease state live.
        #[arg(long, default_value = "/var/tmp/gantry")]
        data_dir: PathBuf,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Generate a validated starter `gantry.toml` for one or more repositories.
    Init {
        /// Repositories in `owner/repo` format.
        #[arg(required = true)]
        repos: Vec<String>,
        /// Host name shown in runner labels and telemetry.
        #[arg(long, default_value = "local-host")]
        host_name: String,
        /// Security trust tier (`trusted` for your own machine, `peer` for a borrowed server).
        #[arg(long, value_enum, default_value_t = CliTrustTier::Trusted)]
        trust_tier: CliTrustTier,
        /// Output config file path.
        #[arg(short, long, default_value = "gantry.toml")]
        output: PathBuf,
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Validate a `gantry.toml` configuration file.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Preview strict per-VM `nftables` egress isolation rules for `filtered` networking.
    Firewall {
        #[command(subcommand)]
        action: FirewallAction,
    },
    /// Inspect, create, renew, or reconcile owner-scoped VM leases.
    Lease {
        /// State directory holding durable lease metadata.
        #[arg(long, default_value = "/var/tmp/gantry")]
        state_dir: PathBuf,
        #[command(subcommand)]
        action: LeaseAction,
    },
    /// Run a read-only live probe against GitHub's Runner Scale Set API.
    ProbeScaleset {
        /// Target repository (`owner/repo`) or full GitHub URL.
        target: String,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Verify content-addressed VM templates against their `manifest.json` digests.
    Template {
        #[command(subcommand)]
        action: TemplateAction,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum TemplateAction {
    /// Rehash every manifest-listed file in a template against its `manifest.json` SHA-256 digests.
    Verify {
        /// Template name inside `--templates-dir` (for example `linux-vm` or `windows-vm`).
        name: String,
        /// Directory holding named VM templates. Defaults to `templates` in `--state-dir` /
        /// `GANTRY_STATE_DIR`, or else to `/var/tmp/gantry/templates`.
        #[arg(long)]
        templates_dir: Option<PathBuf>,
        /// State directory whose `templates` subdirectory is used when `--templates-dir` is
        /// omitted. Defaults to `GANTRY_STATE_DIR`, or else to `/var/tmp/gantry`.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliTrustTier {
    Trusted,
    Peer,
}

impl From<CliTrustTier> for TrustTier {
    fn from(value: CliTrustTier) -> Self {
        match value {
            CliTrustTier::Trusted => Self::Trusted,
            CliTrustTier::Peer => Self::UnprivilegedPeer,
        }
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum ConfigAction {
    /// Parse and verify configuration invariants.
    Check {
        /// Print the normalized policy as JSON.
        #[arg(long, alias = "print-configure")]
        print_plan: bool,
        /// Path to `gantry.toml`.
        #[arg(default_value = "gantry.toml")]
        path: PathBuf,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum FirewallAction {
    /// Render the `nftables` ruleset for a single filtered-TAP VM.
    Preview {
        #[arg(long, default_value = "job01")]
        vm_id: String,
        #[arg(long, default_value = "gantry0")]
        tap: String,
        #[arg(long, default_value = "169.254.100.2")]
        guest_ip: Ipv4Addr,
        #[arg(long, default_value = "169.254.100.1")]
        host_ip: Ipv4Addr,
        #[arg(long)]
        cache_port: Option<u16>,
        /// Block all internet egress and DNS, permitting only an optional host cache proxy.
        #[arg(long)]
        offline: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum LeaseAction {
    /// List leases, optionally filtered by logical owner (`run_id`).
    List {
        #[arg(long)]
        owner: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Create or idempotently re-acquire a lease record.
    Create {
        #[arg(long)]
        owner: String,
        #[arg(long)]
        key: Option<String>,
        #[arg(long, value_enum, default_value_t = CliGuestOs::Linux)]
        os: CliGuestOs,
        #[arg(long, default_value_t = 4096)]
        memory_mib: u32,
        #[arg(long, default_value_t = 4)]
        vcpus: u32,
        #[arg(long, default_value_t = 2700)]
        ttl_secs: u64,
        #[arg(long, default_value_t = 600)]
        idle_secs: u64,
        #[arg(long)]
        keep_on_fail_secs: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Mark expired active leases for teardown.
    Reconcile {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Serialize)]
struct DoctorReport {
    readiness: gantry_vm::HostReadiness,
    committed_memory_mib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    committed_memory_error: Option<String>,
    pressure: Option<gantry_policy::HostPressureSample>,
    fallback_capacity: Option<gantry_policy::CapacityDecision>,
}

/// Runs a command that does not need gantryd.
pub(crate) async fn run(command: HostCommand) -> Result<(), DaemonError> {
    let result = match command {
        HostCommand::Doctor { data_dir, json } => run_doctor(&data_dir, json),
        HostCommand::Init {
            repos,
            host_name,
            trust_tier,
            output,
            force,
        } => run_init(&repos, host_name, trust_tier.into(), &output, force),
        HostCommand::Config {
            action:
                ConfigAction::Check {
                    path,
                    json,
                    print_plan,
                },
        } => run_config_check(&path, json, print_plan),
        HostCommand::Firewall {
            action:
                FirewallAction::Preview {
                    vm_id,
                    tap,
                    guest_ip,
                    host_ip,
                    cache_port,
                    offline,
                },
        } => run_firewall_preview(vm_id, tap, guest_ip, host_ip, cache_port, offline),
        HostCommand::Lease { state_dir, action } => run_lease(&state_dir, action),
        HostCommand::ProbeScaleset { target, json } => run_probe_scaleset(&target, json).await,
        HostCommand::Template {
            action:
                TemplateAction::Verify {
                    name,
                    templates_dir,
                    state_dir,
                    json,
                },
        } => {
            let templates_dir = templates_dir.unwrap_or_else(|| {
                DaemonConfig::new(resolve_daemon_target(state_dir.as_deref(), None).0).templates_dir
            });
            run_template_verify(name, templates_dir, json).await
        }
    };
    result.map_err(classify)
}

/// Finds the exit code of an error. Without a more specific cause it is the host that failed.
fn classify(err: anyhow::Error) -> DaemonError {
    err.downcast::<DaemonError>()
        .or_else(|err| err.downcast::<VmError>().map(DaemonError::from))
        .unwrap_or_else(|err| DaemonError::new(GantryExitCode::InfraFailed, format!("{err:#}")))
}

fn read_committed_memory_mib(data_dir: &Path) -> std::result::Result<u64, String> {
    let leases_dir = data_dir.join("leases");
    match fs::symlink_metadata(&leases_dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(err) => Err(format!("cannot inspect {}: {err}", leases_dir.display())),
        Ok(_) => LeaseStore::open_read_only(data_dir)
            .total_committed_memory_mib()
            .map_err(|err| err.to_string()),
    }
}

fn run_doctor(data_dir: &Path, json: bool) -> Result<()> {
    let readiness = probe_host_readiness(data_dir);
    // Keep `doctor` read-only on fresh paths so it never creates state directories as a side effect.
    let (committed_memory_mib, committed_memory_error) = match read_committed_memory_mib(data_dir) {
        Ok(mib) => (Some(mib), None),
        Err(err) => (None, Some(err)),
    };
    let pressure = sample_linux_pressure();
    let fallback_capacity =
        pressure
            .as_ref()
            .zip(committed_memory_mib)
            .map(|(sample, committed)| {
                evaluate_capacity(
                    &PolitenessConfig::default(),
                    sample,
                    false,
                    2,
                    4096,
                    committed,
                )
            });

    if json {
        let report = DoctorReport {
            readiness,
            committed_memory_mib,
            committed_memory_error,
            pressure,
            fallback_capacity,
        };
        return Ok(print_json(&report)?);
    }

    let mut text = String::new();
    writeln!(
        text,
        "Gantry host readiness ({}/{}) — linux: {}, windows: {}, macos: {}",
        readiness.os,
        readiness.arch,
        yes_no(readiness.ready_for_linux_microvms),
        yes_no(readiness.ready_for_windows_desktop),
        yes_no(readiness.ready_for_macos_guests),
    )?;
    for check in &readiness.checks {
        let badge = if check.ok { "OK  " } else { "MISS" };
        writeln!(text, "  [{badge}] {:<18} {}", check.name, check.detail)?;
    }
    if let Some(err) = &committed_memory_error {
        writeln!(text, "  [WARN] {:<18} {}", "lease-ledger", err)?;
    }

    match (pressure, committed_memory_mib, fallback_capacity) {
        (Some(sample), Some(committed), Some(decision)) => {
            writeln!(
                text,
                "  [INFO] live pressure      cpu={:.1}% io={:.1}% mem={:.1}% avail={} MiB committed={} MiB -> {} fallback slot(s) ({})",
                sample.cpu.some_avg10,
                sample.io.some_avg10,
                sample.memory.some_avg10,
                sample.available_memory_mib,
                committed,
                decision.target_slots,
                decision
                    .hold_reason
                    .map_or("admitted", |reason| match reason {
                        gantry_policy::HoldReason::Paused => "hold: paused",
                        gantry_policy::HoldReason::CpuPressure => "hold: cpu_pressure",
                        gantry_policy::HoldReason::IoPressure => "hold: io_pressure",
                        gantry_policy::HoldReason::MemoryPressure => "hold: memory_pressure",
                        gantry_policy::HoldReason::LowMemoryHeadroom => "hold: low_memory_headroom",
                    })
            )?;
        }
        (Some(sample), None, _) => {
            writeln!(
                text,
                "  [INFO] live pressure      cpu={:.1}% io={:.1}% mem={:.1}% avail={} MiB committed=unknown (fallback slots unavailable: lease ledger unreadable)",
                sample.cpu.some_avg10,
                sample.io.some_avg10,
                sample.memory.some_avg10,
                sample.available_memory_mib,
            )?;
        }
        _ => {}
    }

    Ok(print(&text)?)
}

async fn run_template_verify(name: String, templates_dir: PathBuf, json: bool) -> Result<()> {
    let report = tokio::task::spawn_blocking(move || verify_template(&templates_dir, &name))
        .await
        .map_err(|err| {
            DaemonError::new(
                GantryExitCode::InfraFailed,
                format!("template verify task failed: {err}"),
            )
        })??;
    if !report.ok {
        let mismatches: Vec<String> = report
            .files
            .iter()
            .filter(|file| !file.ok)
            .map(|file| {
                format!(
                    "{} (expected {}, got {})",
                    file.path, file.expected_sha256, file.actual_sha256
                )
            })
            .collect();
        return Err(DaemonError::new(
            GantryExitCode::PolicyDenied,
            format!(
                "template `{}` failed SHA-256 verification: {}",
                report.name,
                mismatches.join("; ")
            ),
        )
        .into());
    }
    if json {
        return Ok(print_json(&report)?);
    }
    let mut text = String::new();
    writeln!(
        text,
        "Verified template {} ({:?}, {} file(s), {} B)",
        report.name,
        report.os,
        report.files.len(),
        report.total_bytes
    )?;
    for file in &report.files {
        writeln!(
            text,
            "  [OK  ] {}  sha256:{}  ({} B)",
            file.path, file.actual_sha256, file.bytes
        )?;
    }
    Ok(print(&text)?)
}

fn run_lease(state_dir: &Path, action: LeaseAction) -> Result<()> {
    let store = LeaseStore::open(state_dir)?;
    match action {
        LeaseAction::List { owner, json } => {
            let leases = store.list(owner.as_deref())?;
            if json {
                print_json(&leases)?;
            } else if leases.is_empty() {
                print(&format!("No leases recorded in {}\n", state_dir.display()))?;
            } else {
                let mut text = String::new();
                for lease in leases {
                    writeln!(
                        text,
                        "{}  owner={}  os={:?}  state={:?}  mem={}MiB",
                        lease.lease_id, lease.owner, lease.os, lease.state, lease.memory_mib
                    )?;
                }
                print(&text)?;
            }
        }
        LeaseAction::Create {
            owner,
            key,
            os,
            memory_mib,
            vcpus,
            ttl_secs,
            idle_secs,
            keep_on_fail_secs,
            json,
        } => {
            let guest_os: GuestOs = os.into();
            let backend = match guest_os {
                GuestOs::Linux => "cloud-hypervisor",
                GuestOs::Windows => "qemu-desktop",
                GuestOs::MacOs => "gantry-vz-helper",
            };
            let (lease, created) = store.create_or_get(&CreateLeaseRequest {
                owner,
                idempotency_key: key,
                os: guest_os,
                backend: backend.to_owned(),
                memory_mib,
                vcpus,
                ttl_secs,
                idle_timeout_secs: idle_secs,
                keep_on_fail_secs,
                now_epoch_s: now_epoch_secs(),
            })?;
            if json {
                print_json(&serde_json::json!({
                    "created": created,
                    "lease": lease,
                }))?;
            } else {
                print(&format!(
                    "{} lease {} (owner={}, os={:?}, backend={})\n",
                    if created { "Created" } else { "Reused" },
                    lease.lease_id,
                    lease.owner,
                    lease.os,
                    lease.backend
                ))?;
            }
        }
        LeaseAction::Reconcile { json } => {
            let expired = store.mark_expired_for_reconciliation(now_epoch_secs())?;
            if json {
                print_json(&expired)?;
            } else {
                print(&format!(
                    "Marked {} expired lease(s) for teardown\n",
                    expired.len()
                ))?;
            }
        }
    }
    Ok(())
}

fn run_init(
    repos: &[String],
    host_name: String,
    trust_tier: TrustTier,
    output: &Path,
    force: bool,
) -> Result<()> {
    if output.exists() && !force {
        let shown = output.display();
        bail!(usage(format!(
            "{shown} already exists (pass --force to overwrite)"
        )));
    }
    let config = GantryConfig::starter(host_name, trust_tier, repos)
        .map_err(|err| usage(err.to_string()))?;
    let rendered = config.to_toml_string()?;
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }
    fs::write(output, rendered).with_context(|| format!("writing {}", output.display()))?;
    Ok(print(&format!("Wrote {}\n", output.display()))?)
}

fn run_config_check(path: &Path, json: bool, print_plan: bool) -> Result<()> {
    let shown = path.display();
    let raw = fs::read_to_string(path).map_err(|err| usage(format!("reading {shown}: {err}")))?;
    let cfg = GantryConfig::from_toml_str(&raw).map_err(|err| usage(format!("{shown}: {err}")))?;
    if print_plan {
        let plan = cfg
            .to_plan()
            .map_err(|err| usage(format!("{shown}: {err}")))?;
        print_json(&plan)?;
    } else if json {
        print_json(&cfg)?;
    } else {
        print(&format!(
            "Valid config: host={} admission={:?} trust_tier={:?} slots={} ({} vCPU, {} MiB/slot) repos={}\n",
            cfg.host.name,
            cfg.host.admission_mode,
            cfg.host.trust_tier,
            cfg.host.max_slots,
            cfg.host.vcpus_per_slot,
            cfg.host.memory_mib_per_slot,
            cfg.repositories.len()
        ))?;
    }
    Ok(())
}

fn run_firewall_preview(
    vm_id: String,
    tap_device: String,
    guest_ip: Ipv4Addr,
    host_ip: Ipv4Addr,
    cache_proxy_port: Option<u16>,
    offline: bool,
) -> Result<()> {
    let policy = if offline {
        EgressPolicy::CacheProxyOnly
    } else {
        EgressPolicy::PublicInternetOnly
    };
    let ruleset = render_nftables_ruleset(&FirewallSpec {
        vm_id,
        tap_device,
        guest_ip,
        host_ip,
        cache_proxy_port,
        allow_host_dns: !offline,
        policy,
    })?;
    Ok(print(&ruleset)?)
}

async fn run_probe_scaleset(target: &str, json: bool) -> Result<()> {
    let token = env::var("GH_TOKEN")
        .or_else(|_| env::var("GITHUB_TOKEN"))
        .map_err(|_| {
            usage("set GH_TOKEN or GITHUB_TOKEN (with repo / Administration: write scope)")
        })?;

    // Rejected before anything can repeat the target in an error or send it to a server.
    if target.contains(['?', '#', '@']) {
        return Err(usage(
            "scale set target must be a repository slug or plain URL without credentials, query strings, or fragments",
        )
        .into());
    }
    let config_url = if target.contains("://") {
        GitHubConfigUrl::parse(target)
    } else {
        GitHubConfigUrl::from_repo_slug(target)
    }
    .map_err(|err| usage(err.to_string()))?;

    let failed = |err: ScaleSetError| {
        DaemonError::new(GantryExitCode::InfraFailed, format_scaleset_error(err))
    };
    let client = ScaleSetClient::new(config_url, ScaleSetAuth::PersonalAccessToken(token))
        .map_err(failed)?;
    let probe = client.probe_connectivity().await.map_err(failed)?;

    if json {
        print_json(&probe)?;
    } else {
        print(&format!(
            "Target:                {}\n\
             Actions service host:  {}\n\
             Default runner group:  {}\n\
             Runner groups visible: {}\n\
             Existing scale sets:   {}\n",
            probe.target,
            probe.actions_service_host,
            probe
                .default_runner_group_id
                .map_or_else(|| "none".to_owned(), |id| id.to_string()),
            probe.runner_groups.len(),
            probe.scale_sets.len()
        ))?;
    }
    Ok(())
}

/// Formats a `ScaleSetError` without echoing untrusted HTTP response bodies or raw JSON decode
/// text that could contain server-reflected credentials or escaped/truncated URLs.
fn format_scaleset_error(err: ScaleSetError) -> String {
    match err {
        ScaleSetError::HttpStatus {
            endpoint, status, ..
        } => format!(
            "HTTP {status} from {} (response body omitted)",
            redact_endpoint(&endpoint)
        ),
        ScaleSetError::Decode { endpoint, source } => {
            let kind = match source.classify() {
                serde_json::error::Category::Io => "I/O error",
                serde_json::error::Category::Syntax => "invalid JSON syntax",
                serde_json::error::Category::Data => "invalid JSON schema or value",
                serde_json::error::Category::Eof => "unexpected end of JSON input",
            };
            format!(
                "failed to decode JSON from {}: {kind} at line {}, column {} (response body omitted)",
                redact_endpoint(&endpoint),
                source.line(),
                source.column(),
            )
        }
        ScaleSetError::Transport { endpoint, source } => {
            let chain = anyhow::Error::new(source);
            format!(
                "HTTP request to {} failed: {chain:#}",
                redact_endpoint(&endpoint)
            )
        }
        ScaleSetError::InvalidResponse { endpoint, reason } => {
            format!(
                "incomplete response from {}: {reason}",
                redact_endpoint(&endpoint)
            )
        }
        ScaleSetError::InvalidConfigUrl { reason, .. } => {
            format!("invalid GitHub config URL: {reason}")
        }
        ScaleSetError::InvalidAuth(reason) => {
            format!("invalid authentication configuration: {reason}")
        }
    }
}

/// Reduces an HTTP(S) URL endpoint to `scheme://host[:port]` (omitting userinfo, path, query,
/// and fragment) and fails closed to `<redacted-endpoint>` for any non-HTTP(S) or malformed URL.
fn redact_endpoint(endpoint: &str) -> String {
    let (scheme, rest) = if let Some((prefix, rest)) = endpoint.split_at_checked(8)
        && prefix.eq_ignore_ascii_case("https://")
    {
        ("https", rest)
    } else if let Some((prefix, rest)) = endpoint.split_at_checked(7)
        && prefix.eq_ignore_ascii_case("http://")
    {
        ("http", rest)
    } else if endpoint == "messageQueueUrl" {
        return endpoint.to_owned();
    } else {
        return "<redacted-endpoint>".to_owned();
    };

    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    if !is_valid_host_port(host_port) {
        return "<redacted-endpoint>".to_owned();
    }
    format!("{scheme}://{host_port}")
}

fn is_valid_host_port(host_port: &str) -> bool {
    if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((addr, tail)) = after_open.split_once(']') else {
            return false;
        };
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return tail.is_empty() || tail.strip_prefix(':').is_some_and(is_valid_port);
    }

    let (host, port) = match host_port.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (host_port, None),
    };
    is_valid_host(host) && port.is_none_or(is_valid_port)
}

fn is_valid_host(host: &str) -> bool {
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        last_label = label;
    }
    !last_label.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && !port.starts_with('0')
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

const fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}
