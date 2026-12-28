use std::env;
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use gantry_policy::{
    GantryConfig, PolitenessConfig, TrustTier, evaluate_capacity, sample_linux_pressure,
};
use gantry_scaleset::{GitHubConfigUrl, ScaleSetAuth, ScaleSetClient};
use gantry_vm::{EgressPolicy, FirewallSpec, probe_host_readiness, render_nftables_ruleset};
use serde::Serialize;

#[derive(Debug, Parser)]
#[command(
    name = "gantry",
    version,
    about = "Polite, zero-ingress, microVM-isolated self-hosted CI runner for spare compute"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Probe host virtualization, copy-on-write filesystem, PSI pressure, and firewall readiness.
    Doctor {
        /// Data directory where ephemeral rootfs clones and local cache live.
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
    /// Preview strict per-VM `nftables` egress isolation rules.
    Firewall {
        #[command(subcommand)]
        action: FirewallAction,
    },
    /// Run a read-only live probe against GitHub's Runner Scale Set API.
    ProbeScaleset {
        /// Target repository (`owner/repo`) or full GitHub URL.
        target: String,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliTrustTier {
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
enum ConfigAction {
    /// Parse and verify configuration invariants.
    Check {
        /// Path to `gantry.toml`.
        #[arg(default_value = "gantry.toml")]
        path: PathBuf,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum FirewallAction {
    /// Render the `nftables` ruleset for a single ephemeral VM.
    Preview {
        #[arg(long, default_value = "job01")]
        vm_id: String,
        #[arg(long, default_value = "gantry0")]
        tap: String,
        #[arg(long, default_value = "169.254.100.2")]
        guest_ip: Ipv4Addr,
        #[arg(long, default_value = "169.254.100.1")]
        host_ip: Ipv4Addr,
        #[arg(long, default_value_t = 3000)]
        cache_port: u16,
        /// Block all internet egress and allow only the local cache proxy.
        #[arg(long)]
        offline: bool,
    },
}

#[derive(Debug, Serialize)]
struct DoctorReport {
    readiness: gantry_vm::HostReadiness,
    pressure: Option<gantry_policy::HostPressureSample>,
    suggested_capacity: Option<gantry_policy::CapacityDecision>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Doctor { data_dir, json } => run_doctor(&data_dir, json),
        Commands::Init {
            repos,
            host_name,
            trust_tier,
            output,
            force,
        } => run_init(&repos, host_name, trust_tier.into(), &output, force),
        Commands::Config {
            action: ConfigAction::Check { path, json },
        } => run_config_check(&path, json),
        Commands::Firewall {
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
        Commands::ProbeScaleset { target, json } => run_probe_scaleset(&target, json).await,
    }
}

fn run_doctor(data_dir: &std::path::Path, json: bool) -> Result<()> {
    let readiness = probe_host_readiness(data_dir);
    let pressure = sample_linux_pressure();
    let suggested_capacity = pressure
        .as_ref()
        .map(|sample| evaluate_capacity(&PolitenessConfig::default(), sample, false, 2, 4096));

    if json {
        let report = DoctorReport {
            readiness,
            pressure,
            suggested_capacity,
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!(
        "Gantry host readiness ({}/{}) — microVM ready: {}",
        readiness.os,
        readiness.arch,
        if readiness.ready_for_microvms {
            "yes"
        } else {
            "no"
        }
    );
    for check in &readiness.checks {
        let badge = if check.ok { "OK  " } else { "MISS" };
        println!("  [{badge}] {:<18} {}", check.name, check.detail);
    }

    if let (Some(sample), Some(decision)) = (pressure, suggested_capacity) {
        println!(
            "  [INFO] live pressure      cpu={:.1}% io={:.1}% mem={:.1}% avail={} MiB -> {} slot(s) ({})",
            sample.cpu.some_avg10,
            sample.io.some_avg10,
            sample.memory.some_avg10,
            sample.available_memory_mib,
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
        );
    }

    Ok(())
}

fn run_init(
    repos: &[String],
    host_name: String,
    trust_tier: TrustTier,
    output: &std::path::Path,
    force: bool,
) -> Result<()> {
    if output.exists() && !force {
        bail!(
            "{} already exists (pass --force to overwrite)",
            output.display()
        );
    }
    let config = GantryConfig::starter(host_name, trust_tier, repos)?;
    let rendered = config.to_toml_string()?;
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }
    fs::write(output, rendered).with_context(|| format!("writing {}", output.display()))?;
    println!("Wrote {}", output.display());
    Ok(())
}

fn run_config_check(path: &std::path::Path, json: bool) -> Result<()> {
    let raw = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let cfg = GantryConfig::from_toml_str(&raw)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&cfg)?);
    } else {
        println!(
            "Valid config: host={} trust_tier={:?} slots={} ({} vCPU, {} MiB/slot) repos={}",
            cfg.host.name,
            cfg.host.trust_tier,
            cfg.host.max_slots,
            cfg.host.vcpus_per_slot,
            cfg.host.memory_mib_per_slot,
            cfg.repositories.len()
        );
    }
    Ok(())
}

fn run_firewall_preview(
    vm_id: String,
    tap_device: String,
    guest_ip: Ipv4Addr,
    host_ip: Ipv4Addr,
    cache_proxy_port: u16,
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
        policy,
    })?;
    print!("{ruleset}");
    Ok(())
}

async fn run_probe_scaleset(target: &str, json: bool) -> Result<()> {
    let token = env::var("GH_TOKEN")
        .or_else(|_| env::var("GITHUB_TOKEN"))
        .context("set GH_TOKEN or GITHUB_TOKEN (with repo / Administration: write scope)")?;

    let config_url = if target.contains("://") {
        GitHubConfigUrl::parse(target)?
    } else {
        GitHubConfigUrl::from_repo_slug(target)?
    };

    let client = ScaleSetClient::new(config_url, ScaleSetAuth::PersonalAccessToken(token))?;
    let probe = client.probe_connectivity().await?;

    if json {
        println!("{}", serde_json::to_string_pretty(&probe)?);
    } else {
        println!("Target:                {}", probe.target);
        println!("Actions service host:  {}", probe.actions_service_host);
        println!(
            "Default runner group:  {}",
            probe
                .default_runner_group_id
                .map_or_else(|| "none".to_owned(), |id| id.to_string())
        );
        println!("Runner groups visible: {}", probe.runner_groups.len());
        println!("Existing scale sets:   {}", probe.scale_sets.len());
    }
    Ok(())
}
