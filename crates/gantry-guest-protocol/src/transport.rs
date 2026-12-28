//! Host adapters for opening a fresh guest-protocol connection.

use crate::ProtocolError;
use async_trait::async_trait;
use std::sync::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, duplex};

pub trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIo for T {}

#[async_trait]
pub trait GuestTransport: Send + Sync {
    async fn connect(&self) -> Result<Box<dyn AsyncIo>, ProtocolError>;
}

/// A single connection with the peer exposed for tests and in-process bridges.
#[derive(Debug)]
pub struct DuplexTransport(Mutex<Option<DuplexStream>>);

impl DuplexTransport {
    pub fn pair(capacity: usize) -> (Self, DuplexStream) {
        let (host, guest) = duplex(capacity);
        (Self(Mutex::new(Some(host))), guest)
    }
}

#[async_trait]
impl GuestTransport for DuplexTransport {
    async fn connect(&self) -> Result<Box<dyn AsyncIo>, ProtocolError> {
        let mut slot = self.0.lock().map_err(|_| ProtocolError::Disconnected)?;
        Ok(Box::new(slot.take().ok_or(ProtocolError::Disconnected)?))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ViosockHostConfig {
    pub cid: u32,
    pub port: u32,
}

/// Platform-specific Windows connector. Implementations own their dial deadline.
#[async_trait]
pub trait ViosockDialer: Send + Sync {
    async fn dial(&self, config: ViosockHostConfig) -> Result<Box<dyn AsyncIo>, ProtocolError>;
}

#[derive(Debug)]
pub struct ViosockTransport<D> {
    pub config: ViosockHostConfig,
    pub dialer: D,
}

#[async_trait]
impl<D: ViosockDialer> GuestTransport for ViosockTransport<D> {
    async fn connect(&self) -> Result<Box<dyn AsyncIo>, ProtocolError> {
        self.dialer.dial(self.config).await
    }
}

#[cfg(unix)]
pub use unix::{CloudHypervisorVsockTransport, UnixSocketTransport, VirtioSerialHostTransport};

#[cfg(unix)]
mod unix {
    use std::{
        io::ErrorKind::{
            BrokenPipe, ConnectionRefused, ConnectionReset, NotFound, UnexpectedEof, WouldBlock,
        },
        path::{Path, PathBuf},
        time::Duration,
    };

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixStream,
        time::{sleep, timeout},
    };

    use super::{AsyncIo, GuestTransport, ProtocolError, async_trait};

    #[derive(Debug, Clone)]
    pub struct UnixSocketTransport {
        pub socket_path: PathBuf,
        pub timeout: Duration,
    }

    /// QEMU exposes its virtio-serial chardev as a reconnectable Unix socket.
    pub type VirtioSerialHostTransport = UnixSocketTransport;

    #[async_trait]
    impl GuestTransport for UnixSocketTransport {
        async fn connect(&self) -> Result<Box<dyn AsyncIo>, ProtocolError> {
            connect(&self.socket_path, None, self.timeout).await
        }
    }

    #[derive(Debug, Clone)]
    pub struct CloudHypervisorVsockTransport {
        pub socket_path: PathBuf,
        pub port: u32,
        pub timeout: Duration,
    }

    #[async_trait]
    impl GuestTransport for CloudHypervisorVsockTransport {
        async fn connect(&self) -> Result<Box<dyn AsyncIo>, ProtocolError> {
            connect(&self.socket_path, Some(self.port), self.timeout).await
        }
    }

    async fn connect(
        path: &Path,
        port: Option<u32>,
        limit: Duration,
    ) -> Result<Box<dyn AsyncIo>, ProtocolError> {
        let transient = [
            NotFound,
            ConnectionRefused,
            ConnectionReset,
            BrokenPipe,
            UnexpectedEof,
            WouldBlock,
        ];
        timeout(limit, async {
            let mut delay = Duration::from_millis(10);
            loop {
                match dial(path, port).await {
                    // The muxer can accept the socket before the guest listens.
                    Err(ProtocolError::Io(e)) if transient.contains(&e.kind()) => {
                        sleep(delay).await;
                        delay = (delay * 2).min(Duration::from_millis(200));
                    }
                    result => return result,
                }
            }
        })
        .await
        .map_err(|_| ProtocolError::Timeout)?
    }

    async fn dial(path: &Path, port: Option<u32>) -> Result<Box<dyn AsyncIo>, ProtocolError> {
        let mut stream = UnixStream::connect(path).await?;
        let Some(port) = port else {
            return Ok(Box::new(stream));
        };
        stream
            .write_all(format!("CONNECT {port}\n").as_bytes())
            .await?;
        // Do not read ahead into the guest's first frame.
        let mut line = [0; 14]; // "OK ", ten decimal digits, newline
        for end in 0..line.len() {
            line[end] = stream.read_u8().await?;
            if line[end] == b'\n' {
                let digits = line[..end]
                    .strip_prefix(b"OK ")
                    .ok_or(ProtocolError::Handshake)?;
                let port = std::str::from_utf8(digits).map_err(|_| ProtocolError::Handshake)?;
                if !port.starts_with('+') && port.parse::<u32>().is_ok() {
                    return Ok(Box::new(stream));
                }
                break;
            }
        }
        Err(ProtocolError::Handshake)
    }
}
