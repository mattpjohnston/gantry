//! Session 0. The installer registers `GantryGuestAgent` as a single-service
//! process, so the SCM dispatcher does not take a service name.
use crate::{
    AgentServer, ShutdownHook,
    session_broker::{BootToken, SessionBroker},
    windows_command::{SessionChangeAction, filter_session_change},
};
use async_trait::async_trait;
use clap::Parser;
use gantry_guest_protocol::{AsyncIo, GuestTransport, ProtocolError};
use std::{
    fs::File,
    io,
    os::windows::io::AsRawHandle,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions},
    process::Command,
    runtime::{Builder, Runtime},
    time::sleep,
};
use win_custody::{active_console_session_id, session_processes};
use windows_acl::acl::{ACL, AceType};
use windows_services::{Command as Control, Service};
use winsafe::{HEVENTLOG, co::EVENTLOG};

pub(crate) const PIPE: &str = r"\\.\pipe\GantryGuestAgent";
const RETRY: Duration = Duration::from_millis(250);

const EVENT_SOURCE: &str = "GantryGuestAgent";
const EVENT_SERVICE_STARTED: u32 = 1001;
const EVENT_SERVICE_START_FAILED: u32 = 1002;
const EVENT_SERVICE_STOPPED: u32 = 1003;
const EVENT_TRANSPORT_ERROR: u32 = 1004;
const EVENT_PIPE_ERROR: u32 = 1005;

/// Best-effort entry in the Windows Application Event Log. Callers must never
/// include boot tokens, secrets, or raw command arguments in `message`.
pub(crate) fn log_event(source: &str, event_type: EVENTLOG, event_id: u32, message: &str) {
    let Ok(log) = HEVENTLOG::RegisterEventSource(None, source) else {
        return;
    };
    let _ = log.ReportEvent(event_type, 0, event_id, None, &[message], &[]);
}

fn log_on_change(
    last_error: &mut Option<String>,
    event_type: EVENTLOG,
    event_id: u32,
    detail: String,
) {
    if last_error.as_deref() != Some(detail.as_str()) {
        log_event(EVENT_SOURCE, event_type, event_id, &detail);
        *last_error = Some(detail);
    }
}

#[derive(Parser)]
struct Args {
    #[arg(long)]
    boot_token_file: PathBuf,
    #[arg(long)]
    console: bool,
}

struct VirtioSerial;

#[async_trait]
impl GuestTransport for VirtioSerial {
    async fn connect(&self) -> Result<Box<dyn AsyncIo>, ProtocolError> {
        // Byte mode opens the device with FILE_FLAG_OVERLAPPED. A synchronous
        // file would block replies behind the next outstanding read.
        Ok(Box::new(
            ClientOptions::new().open(r"\\.\Global\org.gantry.agent.0")?,
        ))
    }
}

struct PowerOff;

#[async_trait]
impl ShutdownHook for PowerOff {
    async fn shutdown(&self, force: bool) -> io::Result<()> {
        let mut command = Command::new("shutdown.exe");
        command.args(["/s", "/t", "0"]);
        if force {
            command.arg("/f");
        }
        if command.status().await?.success() {
            Ok(())
        } else {
            Err(io::Error::other("shutdown failed"))
        }
    }
}

fn win_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code.cast_signed())
}

fn open_pipe(path: &Path) -> io::Result<NamedPipeServer> {
    let pipe = ServerOptions::new()
        .reject_remote_clients(true)
        .first_pipe_instance(true)
        .max_instances(1)
        .write_dac(true)
        .create(PIPE)?;
    // LocalSystem's default pipe ACL only gives other users read access.
    // Mirror the installer's local desktop account grant on this instance.
    let file = File::open(path)?;
    let entries = ACL::from_file_handle(file.as_raw_handle().cast(), false)
        .and_then(|acl| acl.all())
        .map_err(win_error)?;
    let mut acl = ACL::from_object_handle(pipe.as_raw_handle().cast(), false).map_err(win_error)?;
    let mut granted = false;
    for entry in entries {
        if entry.entry_type == AceType::AccessAllow && entry.string_sid.starts_with("S-1-5-21-") {
            let mut sid = entry.sid.ok_or(io::ErrorKind::InvalidData)?;
            // FILE_GENERIC_READ | FILE_GENERIC_WRITE, as requested by Tokio.
            granted |= acl
                .allow(sid.as_mut_ptr().cast(), false, 0x0012_019f)
                .map_err(win_error)?;
        }
    }
    if !granted {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "boot-token file has no S-1-5-21- allow entry for the desktop helper",
        ));
    }
    Ok(pipe)
}

// The signed viosock driver can supply a ViosockTransport here.
async fn host(broker: SessionBroker, transport: impl GuestTransport) {
    let server = AgentServer::new(PowerOff).with_desktop(broker);
    let mut last_error = None;
    loop {
        match transport.connect().await {
            Ok(io) => match server.serve_persistent(io).await {
                Ok(()) => last_error = None,
                Err(err) => {
                    log_on_change(
                        &mut last_error,
                        EVENTLOG::WARNING_TYPE,
                        EVENT_TRANSPORT_ERROR,
                        format!("virtio-serial host session failed: {err}"),
                    );
                }
            },
            Err(err) => {
                log_on_change(
                    &mut last_error,
                    EVENTLOG::WARNING_TYPE,
                    EVENT_TRANSPORT_ERROR,
                    format!("virtio-serial transport connect failed: {err}"),
                );
            }
        }
        sleep(RETRY).await;
    }
}

fn handle_session_change(broker: &SessionBroker, event_type: u32) {
    // `windows-services` exposes `WTSSESSION_NOTIFICATION` only via a raw
    // `*const c_void` on `event.data`; dereferencing it is disallowed under
    // `#![forbid(unsafe_code)]`. Correlate SCM session changes safely using
    // the tracked helper session, active console session, and WTS processes.
    let process_list = session_processes().ok();
    let process_refs: Option<Vec<(u32, &str)>> = process_list.as_ref().map(|list| {
        list.iter()
            .filter_map(|p| p.name.as_deref().map(|name| (p.session_id, name)))
            .collect()
    });
    match filter_session_change(
        event_type,
        broker.active_session(),
        active_console_session_id(),
        process_refs.as_deref(),
    ) {
        SessionChangeAction::Ignore => {}
        SessionChangeAction::Lock {
            session_id: Some(sid),
            authoritative: true,
        } => broker.set_locked_for_session(sid, true),
        SessionChangeAction::Lock {
            session_id: None,
            authoritative: true,
        } => broker.set_locked(true),
        SessionChangeAction::Lock {
            session_id,
            authoritative: false,
        } => broker.set_inferred_locked_for_session(session_id),
        SessionChangeAction::Unlock { session_id } => broker.unlock_from_scm(session_id),
        SessionChangeAction::DisconnectSession(sid) => broker.disconnect_session(sid),
        SessionChangeAction::DisconnectAll => broker.disconnect(),
    }
}

fn start(path: &Path, broker: SessionBroker) -> io::Result<Runtime> {
    let token = BootToken::generate()?;
    token.write_in_place(path)?;
    let runtime = Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let mut pipe = {
        let _entered = runtime.enter();
        open_pipe(path)?
    };
    broker.service_ready();
    runtime.spawn(host(broker.clone(), VirtioSerial));
    runtime.spawn(async move {
        let mut last_error = None;
        loop {
            match pipe.connect().await {
                Ok(()) => match broker.serve(&mut pipe, &token).await {
                    Ok(()) => last_error = None,
                    Err(err) => {
                        log_on_change(
                            &mut last_error,
                            EVENTLOG::WARNING_TYPE,
                            EVENT_PIPE_ERROR,
                            format!("desktop helper pipe session failed: {err}"),
                        );
                    }
                },
                Err(err) => {
                    log_on_change(
                        &mut last_error,
                        EVENTLOG::WARNING_TYPE,
                        EVENT_PIPE_ERROR,
                        format!("desktop helper pipe accept failed: {err}"),
                    );
                    sleep(RETRY).await;
                }
            }
            let _ = pipe.disconnect();
        }
    });
    Ok(runtime)
}

pub fn run() -> io::Result<()> {
    const STOP_LIMIT: Duration = Duration::from_secs(3);
    const ACCEPT_SESSION_CHANGE: u32 = 0x80;
    const SESSION_CHANGE: u32 = 14;
    let args = Args::parse();
    let broker = SessionBroker::new();
    if args.console {
        let runtime = start(&args.boot_token_file, broker)?;
        let result = runtime.block_on(tokio::signal::ctrl_c());
        runtime.shutdown_timeout(STOP_LIMIT);
        return result;
    }
    let mut runtime = None;
    Service::new()
        .can_stop()
        .can_accept(ACCEPT_SESSION_CHANGE)
        .run(|_, command| match command {
            Control::Start => match start(&args.boot_token_file, broker.clone()) {
                Ok(worker) => {
                    runtime = Some(worker);
                    log_event(
                        EVENT_SOURCE,
                        EVENTLOG::INFORMATION_TYPE,
                        EVENT_SERVICE_STARTED,
                        "GantryGuestAgent started",
                    );
                }
                // Returning from Start advertises Running to SCM.
                Err(error) => {
                    let message = format!("GantryGuestAgent could not start: {error}");
                    log_event(
                        EVENT_SOURCE,
                        EVENTLOG::ERROR_TYPE,
                        EVENT_SERVICE_START_FAILED,
                        &message,
                    );
                    eprintln!("{message}");
                    std::process::exit(1);
                }
            },
            Control::Stop => {
                if let Some(worker) = runtime.take() {
                    worker.shutdown_timeout(STOP_LIMIT);
                }
                log_event(
                    EVENT_SOURCE,
                    EVENTLOG::INFORMATION_TYPE,
                    EVENT_SERVICE_STOPPED,
                    "GantryGuestAgent stopped",
                );
            }
            Control::Extended(event) if event.control == SESSION_CHANGE => {
                handle_session_change(&broker, event.ty);
            }
            _ => {}
        })
        .map_err(io::Error::other)
}
