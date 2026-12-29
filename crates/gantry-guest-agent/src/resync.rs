use gantry_guest_protocol::{
    Frame, FrameKind, MAX_FRAME_BYTES, PROTOCOL_VERSION, ProtocolError as Error, read_frame,
};
use std::collections::VecDeque;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    time::{Duration, Instant, timeout_at},
};

/// How long a persistent port waits for the rest of a frame, counted from the
/// frame's first byte. Later bytes do not extend it.
pub const PARTIAL_FRAME_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Default)]
pub(crate) struct Decoder {
    bytes: Vec<u8>,
    used: usize,
    /// `(byte_count, arrival_time)` chunks covering `bytes` in order.
    arrivals: VecDeque<(usize, Instant)>,
}

const PREFIX: &[u8] = &[b'G', b'N', b'T', b'R', PROTOCOL_VERSION];

impl Decoder {
    // Keep the failed candidate until JSON validation succeeds. A short
    // header can otherwise consume the beginning of the next connection.
    // Skip to the next whole or cut-off prefix, or drop everything.
    pub(crate) fn resync(&mut self) {
        let len = self.bytes.len();
        self.used = (1..len)
            .find(|&i| {
                let rest = &self.bytes[i..];
                rest.starts_with(PREFIX) || PREFIX.starts_with(rest)
            })
            .unwrap_or(len);
    }

    fn drop_front(&mut self, mut n: usize) {
        self.bytes.drain(..n);
        while n > 0 {
            let Some((count, _)) = self.arrivals.front_mut() else {
                break;
            };
            if *count <= n {
                n -= *count;
                self.arrivals.pop_front();
            } else {
                *count -= n;
                n = 0;
            }
        }
    }

    pub(crate) async fn read(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
        persistent: bool,
    ) -> Result<Frame, Error> {
        if !persistent {
            return read_frame(reader).await;
        }
        if self.used > 0 {
            let n = std::mem::take(&mut self.used);
            self.drop_front(n);
        }
        let mut checked = 0;
        // Each retained candidate keeps the arrival time of its own first byte.
        let mut deadline = self
            .arrivals
            .front()
            .map(|(_, at)| *at + PARTIAL_FRAME_TIMEOUT);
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
            }
            if deadline.is_some_and(|end| Instant::now() >= end) {
                return Err(Error::Timeout);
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
            // A host can disappear mid-frame without a visible hangup, even
            // inside the header.
            let now = Instant::now();
            self.arrivals.push_back((n, now));
            deadline.get_or_insert(now + PARTIAL_FRAME_TIMEOUT);
        }
    }
}
