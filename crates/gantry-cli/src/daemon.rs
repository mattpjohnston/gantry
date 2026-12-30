//! Runs gantryd, or talks to the one that is running.

use std::env;
use std::fs;
use std::num::NonZeroU16;
use std::path::{Path, absolute};
use std::sync::Arc;

use gantry_daemon::{
    Backends, DaemonClient, DaemonConfig, DaemonError, DaemonRequest, DaemonResponse, DaemonServer,
    LeaseManager, SocketConnector,
};
use gantry_policy::{AdmissionMode, GantryConfig};
use gantry_vm::{CloudHypervisorBackend, GantryExitCode, QemuDesktopBackend};
use tokio::net::UnixStream;
use tokio::signal::unix::{SignalKind, signal};

use crate::args::{Admission, DaemonTarget, ServeArgs};
use crate::format::note;
use crate::request::usage;

/// Sends one request. Never starts a daemon.
pub(crate) async fn call(
    target: &DaemonTarget,
    request: &DaemonRequest,
) -> Result<DaemonResponse, DaemonError> {
    let socket = target.socket();
    let mut result = DaemonClient::new(&socket).request(request).await;
    if let Err(err) = &mut result {
        add_daemon_hint(err, &socket).await;
    }
    result
}

/// Opens a raw byte stream forwarded to `guest_port` inside the guest.
pub(crate) async fn tcp_forward(
    target: &DaemonTarget,
    lease_id: &str,
    owner: &str,
    guest_port: NonZeroU16,
) -> Result<UnixStream, DaemonError> {
    let socket = target.socket();
    let mut result = DaemonClient::new(&socket)
        .tcp_forward(lease_id, owner, guest_port)
        .await;
    if let Err(err) = &mut result {
        add_daemon_hint(err, &socket).await;
    }
    result
}

async fn add_daemon_hint(err: &mut DaemonError, socket: &Path) {
    if err.exit_code == GantryExitCode::InfraFailed && UnixStream::connect(socket).await.is_err() {
        err.message.push_str(
            "; if gantryd is not running, start it with `gantry daemon serve` and the same \
             --state-dir and --socket",
        );
    }
}

/// Does what the `gantryd` program does.
pub(crate) async fn serve(args: ServeArgs) -> Result<(), DaemonError> {
    let mut config = DaemonConfig::new(absolute(args.target.state_dir())?);
    let socket = absolute(args.target.socket())?;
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
    let admission = config.admission;
    // Before the leases are opened, so that a signal cannot end the process during a teardown.
    let (mut interrupt, mut terminate) = (
        signal(SignalKind::interrupt())?,
        signal(SignalKind::terminate())?,
    );
    let manager = LeaseManager::open(config, backends, Arc::new(SocketConnector)).await?;
    let server = DaemonServer::bind(&socket, Arc::clone(&manager)).await?;
    note(format_args!(
        "gantryd: listening on {} with {admission:?} admission",
        socket.display()
    ));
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
