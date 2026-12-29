#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, ValueEnum};
use gantry_daemon::{
    Backends, DaemonConfig, DaemonError, DaemonServer, LeaseManager, SocketConnector,
};
use gantry_policy::{AdmissionMode, GantryConfig};
use gantry_vm::{CloudHypervisorBackend, GantryExitCode, QemuDesktopBackend};
use tokio::signal::unix::{SignalKind, signal};

/// Local daemon that owns Gantry VM leases and serves `gantry.daemon/v1` on a private Unix socket.
#[derive(Parser)]
#[command(name = "gantryd", version)]
struct Args {
    /// Directory for leases, VM disks and artifacts. Must be private to you.
    #[arg(long, default_value = "/var/tmp/gantry")]
    state_dir: PathBuf,
    /// Socket path. Defaults to `gantryd.sock` in the state directory.
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Directory of VM templates. Defaults to `templates` in the state directory.
    #[arg(long)]
    templates_dir: Option<PathBuf>,
    /// `gantry.toml` to take the admission mode, slot limit and pressure limits from.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Who decides whether the host can afford a VM. Defaults to the config file, or else to Cede if
    /// it is installed.
    #[arg(long, value_enum)]
    admission: Option<Admission>,
    /// Name or path of the `cede` program.
    #[arg(long, default_value = "cede")]
    cede_bin: PathBuf,
}

#[derive(Clone, Copy, ValueEnum)]
enum Admission {
    Cede,
    /// Start VMs directly, if Gantry finds enough free memory and low pressure.
    #[value(alias = "direct")]
    FallbackHost,
}

#[tokio::main]
async fn main() -> ExitCode {
    match serve(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("gantryd: {err}");
            ExitCode::from(err.exit_code as u8)
        }
    }
}

async fn serve(args: Args) -> Result<(), DaemonError> {
    let usage = |message| DaemonError::new(GantryExitCode::Usage, message);
    let mut config = DaemonConfig::new(std::path::absolute(&args.state_dir)?);
    if let Some(dir) = args.templates_dir {
        config.templates_dir = dir;
    }
    config.admission = if is_installed(&args.cede_bin) {
        AdmissionMode::Cede
    } else {
        AdmissionMode::FallbackHost
    };
    if let Some(path) = &args.config {
        let in_file = |err: &dyn std::fmt::Display| usage(format!("{}: {err}", path.display()));
        let text = fs::read_to_string(path).map_err(|err| in_file(&err))?;
        let file = GantryConfig::from_toml_str(&text).map_err(|err| in_file(&err))?;
        config.admission = file.host.admission_mode;
        config.max_slots = file.host.max_slots;
        config.politeness = file.politeness;
    }
    match args.admission {
        Some(Admission::Cede) => config.admission = AdmissionMode::Cede,
        Some(Admission::FallbackHost) => config.admission = AdmissionMode::FallbackHost,
        None => {}
    }
    config.cede_bin.clone_from(&args.cede_bin);
    let backends = Backends {
        linux_direct: Arc::new(CloudHypervisorBackend::default().with_cede_binary(&args.cede_bin)),
        qemu_uefi: Arc::new(QemuDesktopBackend::default().with_cede_binary(&args.cede_bin)),
    };
    let socket = args
        .socket
        .unwrap_or_else(|| config.state_dir.join("gantryd.sock"));
    let admission = config.admission;
    // Before the leases are opened, so that a signal cannot end the process during a teardown.
    let (mut interrupt, mut terminate) = (
        signal(SignalKind::interrupt())?,
        signal(SignalKind::terminate())?,
    );
    let manager = LeaseManager::open(config, backends, Arc::new(SocketConnector)).await?;
    let server = DaemonServer::bind(&socket, Arc::clone(&manager)).await?;
    eprintln!(
        "gantryd: listening on {} with {admission:?} admission",
        socket.display()
    );
    tokio::spawn(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
        manager.request_shutdown();
    });
    server.run().await;
    Ok(())
}

fn is_installed(program: &Path) -> bool {
    if program.components().count() > 1 {
        return program.is_file();
    }
    env::var_os("PATH")
        .is_some_and(|path| env::split_paths(&path).any(|dir| dir.join(program).is_file()))
}
