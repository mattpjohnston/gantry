#![forbid(unsafe_code)]

#[cfg(unix)]
use async_trait::async_trait;
use clap::{Parser, ValueEnum};
#[cfg(unix)]
use gantry_guest_agent::{AgentServer, ShutdownHook};
use std::{io, path::PathBuf};
#[cfg(unix)]
use std::{
    pin::{Pin, pin},
    task::{Context, Poll, ready},
    time::Duration,
};
#[cfg(unix)]
use tokio::process::Command;
#[cfg(unix)]
use tokio::{
    io::{AsyncRead, Interest, ReadBuf},
    net::unix::pipe::{Receiver, Sender},
};

#[derive(Clone, ValueEnum)]
enum Transport {
    Vsock,
    VirtioSerial,
    Unix,
}

#[derive(Parser)]
struct Args {
    #[arg(long, value_enum, default_value = "vsock")]
    transport: Transport,
    #[arg(long, default_value_t = 52000)]
    port: u32,
    #[arg(long, default_value = "/dev/virtio-ports/org.gantry.agent.0")]
    device: PathBuf,
    #[arg(long, required_if_eq("transport", "unix"))]
    socket: Option<PathBuf>,
}

#[cfg(unix)]
struct PowerOff;

#[cfg(unix)]
#[async_trait]
impl ShutdownHook for PowerOff {
    async fn shutdown(&self, force: bool) -> io::Result<()> {
        let mut cmd = Command::new("/sbin/poweroff");
        if force {
            cmd.arg("-f");
        }
        if cmd.status().await?.success() {
            Ok(())
        } else {
            Err(io::Error::other("poweroff failed"))
        }
    }
}

#[cfg(unix)]
async fn listen<T: gantry_guest_protocol::AsyncIo + 'static>(
    accept: impl AsyncFn() -> io::Result<T>,
) -> ! {
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    let mut failing = false;
    loop {
        let stream = match accept().await {
            Ok(stream) => stream,
            Err(e) => {
                // Exiting would drop every session over, say, a full descriptor
                // table. Report only the first of a run of failures.
                if !failing {
                    eprintln!("accept failed, retrying: {e}");
                }
                failing = true;
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        failing = false;
        if let Ok(slot) = slots.clone().try_acquire_owned() {
            tokio::spawn(async move {
                let _slot = slot;
                let _ = AgentServer::new(PowerOff).serve(stream).await;
            });
        }
    }
}

#[cfg(unix)]
struct PortReader(Receiver);

#[cfg(unix)]
impl AsyncRead for PortReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            // This keeps the waker, which `ready` drops along with its future.
            ready!(self.0.poll_read_ready(cx))?;
            let Poll::Ready(state) = pin!(self.0.ready(Interest::READABLE)).poll(cx) else {
                continue;
            };
            // HUP stays ready even if a new host has connected and read
            // would block. Leave any new bytes for the next session.
            if state?.is_read_closed() {
                return Poll::Ready(Ok(()));
            }
            match self.0.try_read(buf.initialize_unfilled()) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                read => {
                    buf.advance(read?);
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

#[tokio::main(worker_threads = 2)]
async fn main() -> io::Result<()> {
    let args = Args::parse();
    match args.transport {
        #[cfg(target_os = "linux")]
        Transport::Vsock => {
            use tokio_vsock::{VMADDR_CID_ANY, VMADDR_CID_HOST, VsockAddr, VsockListener};
            let listener = VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, args.port))?;
            listen(async || {
                loop {
                    let (stream, peer) = listener.accept().await?;
                    if peer.cid() == VMADDR_CID_HOST {
                        return Ok(stream);
                    }
                }
            })
            .await
        }
        #[cfg(unix)]
        Transport::Unix => {
            use std::{
                fs,
                os::unix::fs::{FileTypeExt, PermissionsExt},
            };
            use tokio::net::{UnixListener, UnixStream};
            let path = args.socket.ok_or(io::ErrorKind::InvalidInput)?;
            if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_socket())
                && UnixStream::connect(&path)
                    .await
                    .is_err_and(|e| e.kind() == io::ErrorKind::ConnectionRefused)
            {
                fs::remove_file(&path)?;
            }
            let listener = UnixListener::bind(&path)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            listen(async || Ok(listener.accept().await?.0)).await
        }
        #[cfg(unix)]
        Transport::VirtioSerial => {
            use rustix::fs::{Mode, OFlags, open};
            use tokio::time::sleep;
            let retry = Duration::from_millis(100);
            let flags = OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
            // Closing the last descriptor discards queued host requests.
            let port = loop {
                match open(&args.device, flags, Mode::empty()) {
                    Ok(fd) => break fd,
                    Err(rustix::io::Errno::BUSY | rustix::io::Errno::NOENT) => sleep(retry).await,
                    Err(e) => return Err(e.into()),
                }
            };
            loop {
                let rx = PortReader(Receiver::from_owned_fd_unchecked(port.try_clone()?)?);
                let tx = Sender::from_owned_fd_unchecked(port.try_clone()?)?;
                let _ = AgentServer::new(PowerOff)
                    .serve_persistent(tokio::io::join(rx, tx))
                    .await;
                sleep(retry).await;
            }
        }
        #[cfg(not(target_os = "linux"))]
        _ => Err(io::ErrorKind::Unsupported.into()),
    }
}
