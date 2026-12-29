//! Session 0. The installer registers `GantryGuestAgent` as a single-service
//! process, so the SCM dispatcher does not take a service name.
use crate::{
    AgentServer, ShutdownHook,
    session_broker::{BootToken, SessionBroker},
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
use windows_acl::acl::{ACL, AceType};
use windows_services::{Command as Control, Service};

pub(crate) const PIPE: &str = r"\\.\pipe\GantryGuestAgent";
const RETRY: Duration = Duration::from_millis(250);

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
    loop {
        if let Ok(io) = transport.connect().await {
            let _ = server.serve_persistent(io).await;
        }
        sleep(RETRY).await;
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
        loop {
            if pipe.connect().await.is_ok() {
                let _ = broker.serve(&mut pipe, &token).await;
            } else {
                sleep(RETRY).await;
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
                Ok(worker) => runtime = Some(worker),
                // Returning from Start advertises Running to SCM.
                Err(error) => {
                    eprintln!("GantryGuestAgent could not start: {error}");
                    std::process::exit(1);
                }
            },
            Control::Stop => {
                if let Some(worker) = runtime.take() {
                    worker.shutdown_timeout(STOP_LIMIT);
                }
            }
            Control::Extended(event) if event.control == SESSION_CHANGE => match event.ty {
                5 | 8 => broker.set_locked(false), // logon / unlock
                6 => broker.disconnect(),          // logoff
                7 => broker.set_locked(true),
                _ => {}
            },
            _ => {}
        })
        .map_err(io::Error::other)
}
