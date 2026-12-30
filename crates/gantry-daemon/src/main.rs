#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, ValueEnum};
use gantry_daemon::{
    Backends, DaemonError, DaemonServeInputs, DaemonServer, LeaseManager, SocketConnector,
    resolve_daemon_plan, resolve_daemon_target,
};
use gantry_policy::AdmissionMode;
use gantry_vm::{CloudHypervisorBackend, QemuDesktopBackend};
use tokio::signal::unix::{SignalKind, signal};

/// Local daemon that owns Gantry VM leases and serves `gantry.daemon/v1` on a private Unix socket.
#[derive(Parser)]
#[command(name = "gantryd", version)]
struct Args {
    /// Print the resolved daemon settings as JSON and exit without starting gantryd.
    #[arg(long, alias = "print-configure")]
    print_plan: bool,
    /// Private directory for leases, VM disks and artifacts. Defaults to `GANTRY_STATE_DIR`
    /// or `/var/tmp/gantry`.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Socket path. Defaults to `gantryd.sock` in the state directory. `GANTRY_SOCKET`
    /// overrides this default unless you pass `--state-dir`.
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
    let (state_dir, socket) =
        resolve_daemon_target(args.state_dir.as_deref(), args.socket.as_deref());
    let inputs = DaemonServeInputs {
        state_dir,
        socket: Some(socket),
        templates_dir: args.templates_dir,
        config: args.config,
        admission: args.admission.map(|mode| match mode {
            Admission::Cede => AdmissionMode::Cede,
            Admission::FallbackHost => AdmissionMode::FallbackHost,
        }),
        cede_bin: args.cede_bin,
    };
    let (config, socket, plan) = resolve_daemon_plan(&inputs)?;
    if args.print_plan {
        let json = serde_json::to_string_pretty(&plan).map_err(io::Error::from)?;
        writeln!(io::stdout().lock(), "{json}")?;
        return Ok(());
    }
    let backends = Backends {
        linux_direct: Arc::new(
            CloudHypervisorBackend::default().with_cede_binary(&config.cede_bin),
        ),
        qemu_uefi: Arc::new(QemuDesktopBackend::default().with_cede_binary(&config.cede_bin)),
    };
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
