use gantry_guest_protocol::{
    Frame, FrameKind, MAX_FRAME_BYTES, PROTOCOL_VERSION, ProtocolError as Error, read_frame,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    time::{Duration, Instant, timeout_at},
};

#[derive(Default)]
pub(crate) struct Decoder {
    bytes: Vec<u8>,
    used: usize,
}

const PREFIX: &[u8] = &[b'G', b'N', b'T', b'R', PROTOCOL_VERSION];

impl Decoder {
    // Keep the failed candidate until JSON validation succeeds. A short
    // header can otherwise consume the beginning of the next connection.
    pub(crate) fn resync(&mut self) {
        self.used = self
            .bytes
            .windows(PREFIX.len())
            .enumerate()
            .skip(1)
            .find_map(|(i, w)| (w == PREFIX).then_some(i))
            .unwrap_or_else(|| self.bytes.len().saturating_sub(PREFIX.len() - 1));
    }

    pub(crate) async fn read(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
        persistent: bool,
    ) -> Result<Frame, Error> {
        if !persistent {
            return read_frame(reader).await;
        }
        self.bytes.drain(..self.used);
        self.used = 0;
        let mut checked = 0;
        let mut deadline = None;
        loop {
            if self.bytes.len() >= PREFIX.len() && !self.bytes.starts_with(PREFIX) {
                return Err(Error::BadMagic);
            }
            if self.bytes.len() >= 16 {
                let header = &self.bytes[..16];
                let kind = FrameKind::try_from(header[5])?;
                if header[6..8] != [0, 0] {
                    return Err(Error::Invalid);
                }
                let size = u32::from_be_bytes(header[12..].try_into().map_err(|_| Error::Invalid)?)
                    as usize;
                if size > MAX_FRAME_BYTES {
                    return Err(Error::Oversized);
                }
                // An unescaped version byte cannot occur in JSON. Never
                // reinterpret magic inside opaque binary data as a command.
                if kind == FrameKind::Control
                    && self.bytes[checked.max(1)..self.bytes.len().min(16 + size)]
                        .windows(PREFIX.len())
                        .any(|w| w == PREFIX)
                {
                    return Err(Error::Truncated("control"));
                }
                checked = self.bytes.len().saturating_sub(PREFIX.len() - 1);
                if self.bytes.len() >= 16 + size {
                    self.used = 16 + size;
                    return read_frame(&mut &self.bytes[..self.used]).await;
                }
                // A host can disappear mid-payload without a visible hangup.
                // Later bytes must not extend the abandoned frame's lifetime.
                deadline.get_or_insert_with(|| Instant::now() + Duration::from_secs(2));
            }
            let mut buf = [0; 8192];
            let read = reader.read(&mut buf);
            let n = match deadline {
                Some(end) => timeout_at(end, read).await.map_err(|_| Error::Timeout)??,
                None => read.await?,
            };
            if n == 0 {
                return Err(Error::Disconnected);
            }
            self.bytes.extend_from_slice(&buf[..n]);
        }
    }
}
