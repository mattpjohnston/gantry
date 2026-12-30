use std::{fmt, io, sync::Arc};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

pub const PROTOCOL_VERSION: u8 = 1;
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
type Result<T> = std::result::Result<T, ProtocolError>;
const MAGIC: &[u8; 4] = b"GNTR";

#[derive(Debug, Clone, thiserror::Error)]
pub enum ProtocolError {
    #[error("invalid frame magic")]
    BadMagic,
    #[error("unsupported guest protocol version {0}")]
    Version(u8),
    #[error("unknown frame kind {0}")]
    UnknownKind(u8),
    #[error("truncated frame {0}")]
    Truncated(&'static str),
    #[error("payload exceeds 4 MiB")]
    Oversized,
    #[error("invalid stream frame or control envelope")]
    Invalid,
    #[error("invalid window credit")]
    Credit,
    #[error("connection capacity exhausted")]
    Busy,
    /// This stream has ended. The connection still works.
    #[error("stream is closed")]
    StreamClosed,
    #[error("guest disconnected")]
    Disconnected,
    #[error("guest operation timed out")]
    Timeout,
    #[error("invalid vsock handshake")]
    Handshake,
    #[error(transparent)]
    Io(Arc<io::Error>),
}

impl From<io::Error> for ProtocolError {
    fn from(error: io::Error) -> Self {
        Self::Io(Arc::new(error))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    Control = 1,
    ExecStdin = 2,
    ExecStdout = 3,
    ExecStderr = 4,
    CopyData = 5,
    StreamData = 6,
    WindowUpdate = 7,
    StreamClose = 8,
}

impl TryFrom<u8> for FrameKind {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Control),
            2 => Ok(Self::ExecStdin),
            3 => Ok(Self::ExecStdout),
            4 => Ok(Self::ExecStderr),
            5 => Ok(Self::CopyData),
            6 => Ok(Self::StreamData),
            7 => Ok(Self::WindowUpdate),
            8 => Ok(Self::StreamClose),
            _ => Err(ProtocolError::UnknownKind(value)),
        }
    }
}

#[derive(PartialEq, Eq)]
pub struct Frame {
    pub kind: FrameKind,
    pub flags: u16,
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Frame")
            .field("kind", &self.kind)
            .field("flags", &self.flags)
            .field("stream_id", &self.stream_id)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

impl Frame {
    pub fn new(kind: FrameKind, stream_id: u32, payload: Vec<u8>) -> Self {
        Self {
            kind,
            flags: 0,
            stream_id,
            payload,
        }
    }

    pub(crate) fn payload_len(&self) -> Result<u32> {
        length(self.payload.len())
    }

    pub fn control(body: &impl serde::Serialize) -> Result<Self> {
        let payload = serde_json::to_vec(body).map_err(|_| ProtocolError::Invalid)?;
        length(payload.len())?;
        Ok(Self::new(FrameKind::Control, 0, payload))
    }

    /// `WindowUpdate` carries exactly one big-endian u32 byte increment.
    pub fn window_update(stream_id: u32, increment: u32) -> Self {
        let bytes = increment.to_be_bytes();
        Self::new(FrameKind::WindowUpdate, stream_id, bytes.to_vec())
    }
}

fn length(size: usize) -> Result<u32> {
    if size > MAX_FRAME_BYTES {
        return Err(ProtocolError::Oversized);
    }
    u32::try_from(size).map_err(|_| ProtocolError::Oversized)
}

async fn fill(
    reader: &mut (impl AsyncRead + Unpin + ?Sized),
    buf: &mut [u8],
    part: &'static str,
) -> Result<()> {
    match reader.read_exact(buf).await {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(ProtocolError::Truncated(part)),
        Err(e) => Err(e.into()),
        Ok(_) => Ok(()),
    }
}

pub async fn read_frame(reader: &mut (impl AsyncRead + Unpin + ?Sized)) -> Result<Frame> {
    let mut header = [0; 16];
    let n = reader.read(&mut header).await?;
    if n == 0 {
        return Err(ProtocolError::Disconnected);
    }
    fill(reader, &mut header[n..], "header").await?;
    if &header[..4] != MAGIC {
        return Err(ProtocolError::BadMagic);
    }
    if header[4] != PROTOCOL_VERSION {
        return Err(ProtocolError::Version(header[4]));
    }
    let kind = FrameKind::try_from(header[5])?;
    if header[6..8] != [0, 0] {
        return Err(ProtocolError::Invalid);
    }
    let stream_id = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
    let size = u32::from_be_bytes([header[12], header[13], header[14], header[15]]) as usize;
    length(size)?;
    let mut frame = Frame::new(kind, stream_id, vec![0; size]);
    fill(reader, &mut frame.payload, "payload").await?;
    Ok(frame)
}

pub async fn write_frame(
    writer: &mut (impl AsyncWrite + Unpin + ?Sized),
    frame: &Frame,
) -> Result<()> {
    if frame.flags != 0 {
        return Err(ProtocolError::Invalid);
    }
    let mut header = [0; 16];
    header[..4].copy_from_slice(MAGIC);
    header[4] = PROTOCOL_VERSION;
    header[5] = frame.kind as u8;
    header[8..12].copy_from_slice(&frame.stream_id.to_be_bytes());
    header[12..].copy_from_slice(&frame.payload_len()?.to_be_bytes());
    writer.write_all(&header).await?;
    writer.write_all(&frame.payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Byte credit for one direction. Closing wakes all blocked producers.
#[derive(Debug, Clone)]
pub struct WindowTracker(watch::Sender<Option<u32>>);

impl WindowTracker {
    pub fn new(initial: u32) -> Self {
        Self(watch::Sender::new(Some(initial)))
    }

    fn change(&self, amount: u32, op: fn(u32, u32) -> Option<u32>) -> Result<()> {
        if amount == 0 {
            return Err(ProtocolError::Credit);
        }
        let mut closed = false;
        let modified = self.0.send_if_modified(|credit| {
            let Some(current) = *credit else {
                closed = true;
                return false;
            };
            let Some(next) = op(current, amount) else {
                return false;
            };
            *credit = Some(next);
            true
        });
        if modified {
            Ok(())
        } else if closed {
            Err(ProtocolError::StreamClosed)
        } else {
            Err(ProtocolError::Credit)
        }
    }

    pub fn update(&self, increment: u32) -> Result<()> {
        self.change(increment, u32::checked_add)
    }

    pub fn try_consume(&self, bytes: u32) -> Result<()> {
        self.change(bytes, u32::checked_sub)
    }

    pub async fn available(&self) -> Result<u32> {
        let mut rx = self.0.subscribe();
        let credit = rx
            .wait_for(|v| *v != Some(0))
            .await
            .map_err(|_| ProtocolError::Disconnected)?;
        credit.ok_or(ProtocolError::Disconnected)
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.0.borrow().is_none()
    }

    pub(crate) async fn closed(&self) {
        let mut rx = self.0.subscribe();
        let _ = rx.wait_for(Option::is_none).await;
    }

    pub fn close(&self) {
        self.0.send_replace(None);
    }
}
