//! Runs gantryd, or talks to the one that is running.

use std::num::NonZeroU16;
use std::path::Path;
use std::sync::Arc;

use gantry_daemon::{
    Backends, DaemonClient, DaemonError, DaemonRequest, DaemonResponse, DaemonServeInputs,
    DaemonServer, LeaseManager, SocketConnector, resolve_daemon_plan,
};
use gantry_policy::AdmissionMode;
use gantry_vm::{CloudHypervisorBackend, GantryExitCode, QemuDesktopBackend};
use tokio::net::UnixStream;
use tokio::signal::unix::{SignalKind, signal};

use crate::args::{Admission, DaemonTarget, ServeArgs};
use crate::format::{note, print_json};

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
    let (state_dir, socket) = args.target.resolve();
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
        print_json(&plan)?;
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
