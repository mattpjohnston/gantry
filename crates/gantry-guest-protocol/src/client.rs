//! Concurrent RPC and full-duplex streams. The guest grants host send credit
//! in the start reply. Each guest-to-host stream starts with `RECEIVE_WINDOW`
//! bytes shared across data kinds. Data must be nonempty and consumes its length.
//! Only draining a chunk returns that credit. Control and close cost nothing.
use crate::AgentRequest::{
    CopyInStart, CopyOutStart, ExecStart, ScreenshotRequest, TcpForwardStart,
};
use crate::ProtocolError::{Disconnected, Invalid};
use crate::{
    AgentRequest, AgentResponse, AsyncIo, Frame, FrameKind, ProtocolError, RpcRequest, RpcResponse,
    WindowTracker, read_frame, write_frame,
};
use std::collections::{HashMap, hash_map::Entry};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::{io::split, time::timeout};

pub const RECEIVE_WINDOW: u32 = 32 * 1024;
const MAX_ACTIVE: usize = 16;
type Result<T> = std::result::Result<T, ProtocolError>;
#[derive(Debug, Default)]
struct Pending {
    calls: HashMap<u64, (bool, oneshot::Sender<Result<Reply>>)>,
    routes: HashMap<u32, Route>,
}

#[derive(Clone, Debug)]
pub struct GuestClient(Arc<Connection>);

#[derive(Debug)]
struct Connection {
    out: mpsc::Sender<Frame>,
    next: AtomicU64,
    pending: Mutex<Option<Pending>>,
}

#[derive(Debug)]
pub struct Reply {
    pub body: AgentResponse,
    pub stream: Option<ExecHandle>,
}

/// Shared by exec, copy, screenshot and TCP. The two halves can run independently.
#[derive(Debug)]
pub struct ExecHandle {
    pub input: StreamInput,
    pub output: StreamOutput,
}

#[derive(Debug)]
pub struct StreamInput {
    client: GuestClient,
    id: u32,
    kind: Option<FrameKind>,
    credit: WindowTracker,
}

#[derive(Debug)]
pub struct StreamOutput {
    client: GuestClient,
    events: mpsc::Receiver<StreamEvent>,
    credit: WindowTracker,
    ack: Option<(u32, u32)>,
}

#[derive(Debug)]
pub enum StreamEvent {
    Data(Frame),
    Finished(AgentResponse),
    Closed,
}

impl StreamInput {
    /// Queues up to the available credit. Cancel-safe even while blocked.
    pub async fn send(&mut self, bytes: &[u8]) -> Result<usize> {
        let kind = self.kind.ok_or(Invalid)?;
        if bytes.is_empty() {
            return Ok(0);
        }
        let count = bytes
            .len()
            .min(self.credit.available().await? as usize)
            .min(crate::MAX_FRAME_BYTES);
        let slot = self.client.reserve().await?;
        self.credit
            .try_consume(u32::try_from(count).map_err(|_| ProtocolError::Oversized)?)?;
        slot.send(Frame::new(kind, self.id, bytes[..count].to_vec()));
        Ok(count)
    }

    pub async fn close(&mut self) -> Result<()> {
        let slot = self.client.reserve().await?;
        slot.send(Frame::new(FrameKind::StreamClose, self.id, Vec::new()));
        self.kind = None;
        Ok(())
    }

    pub async fn cancel(&self, limit: Duration) -> Result<Reply> {
        let request = AgentRequest::ExecCancel { stream_id: self.id };
        self.client.call(request, limit).await
    }
}

impl StreamOutput {
    /// Acknowledge the previous chunk on the next read so cancellation cannot
    /// lose an event or return credit for bytes still held in the queue.
    pub async fn recv(&mut self) -> Result<StreamEvent> {
        if let Some((id, bytes)) = self.ack {
            if let Ok(slot) = self.client.reserve().await {
                self.credit.update(bytes)?;
                slot.send(Frame::window_update(id, bytes));
            }
            self.ack = None;
        }
        let event = self.events.recv().await.ok_or(Disconnected)?;
        if let StreamEvent::Data(frame) = &event {
            self.ack = Some((frame.stream_id, frame.payload_len()?));
        }
        Ok(event)
    }
}

#[derive(Debug)]
struct Route {
    request: u64,
    events: mpsc::Sender<StreamEvent>,
    send: WindowTracker,
    receive: WindowTracker,
    kind: FrameKind,
}

impl Route {
    fn active(&self) -> bool {
        !self.events.is_closed() || self.send.is_shared()
    }
}

impl Drop for Route {
    fn drop(&mut self) {
        self.send.close();
    }
}

impl GuestClient {
    pub fn new(io: impl AsyncIo + 'static) -> Self {
        let (out, mut queue) = mpsc::channel(8);
        let client = Self(Arc::new(Connection {
            out,
            next: AtomicU64::new(1),
            pending: Mutex::new(Some(Pending::default())),
        }));
        let weak = Arc::downgrade(&client.0);
        tokio::spawn(async move {
            let (mut reader, mut writer) = split(io);
            let read = async {
                while let Ok(frame) = read_frame(&mut reader).await {
                    let client = Self(weak.upgrade().ok_or(Disconnected)?);
                    client.dispatch(frame)?;
                }
                Ok::<(), ProtocolError>(())
            };
            let write = async {
                while let Some(frame) = queue.recv().await {
                    write_frame(&mut writer, &frame).await?;
                }
                Ok::<(), ProtocolError>(())
            };
            tokio::pin!(read);
            tokio::select! {
                _ = &mut read => (),
                result = write => if result.is_err() {
                    // A peer can close its input while the final reply is in flight.
                    queue.close();
                    let _ = timeout(Duration::from_millis(250), read).await;
                },
            }
            if let Some(client) = weak.upgrade()
                && let Ok(mut calls) = client.pending.lock()
            {
                *calls = None;
            }
        });
        client
    }

    async fn reserve(&self) -> Result<mpsc::Permit<'_, Frame>> {
        self.0.out.reserve().await.map_err(|_| Disconnected)
    }

    fn pending(&self) -> Result<MutexGuard<'_, Option<Pending>>> {
        self.0.pending.lock().map_err(|_| Disconnected)
    }

    pub async fn call(&self, body: AgentRequest, limit: Duration) -> Result<Reply> {
        timeout(limit, async {
            let slot = self.reserve().await?;
            let id = self.0.next.fetch_add(1, Ordering::Relaxed);
            let start = matches!(
                body,
                ExecStart { .. }
                    | CopyInStart { .. }
                    | CopyOutStart { .. }
                    | TcpForwardStart { .. }
                    | ScreenshotRequest { .. }
            );
            let frame = Frame::control(&RpcRequest { id, body })?;
            let (tx, rx) = oneshot::channel();
            {
                let mut guard = self.pending()?;
                let Pending { calls, routes } = guard.as_mut().ok_or(Disconnected)?;
                calls.retain(|_, (_, call)| !call.is_closed());
                routes.retain(|_, route| route.active());
                let reserved = calls.values().filter(|(opens, _)| *opens).count();
                if calls.len() >= MAX_ACTIVE || (start && routes.len() + reserved >= MAX_ACTIVE) {
                    return Err(ProtocolError::Busy);
                }
                calls.insert(id, (start, tx));
            }
            slot.send(frame);
            rx.await.map_err(|_| Disconnected)?
        })
        .await
        .map_err(|_| ProtocolError::Timeout)?
    }

    fn dispatch(&self, frame: Frame) -> Result<()> {
        let mut guard = self.pending()?;
        let Pending { calls, routes } = guard.as_mut().ok_or(Disconnected)?;
        if frame.kind != FrameKind::Control {
            let id = frame.stream_id;
            let Some(route) = routes.get(&id) else {
                return Ok(());
            };
            match frame.kind {
                FrameKind::WindowUpdate => {
                    let increment = frame.payload.try_into().map_err(|_| Invalid)?;
                    return route.send.update(u32::from_be_bytes(increment));
                }
                FrameKind::StreamClose if frame.payload.is_empty() => {
                    let _ = route.events.try_send(StreamEvent::Closed);
                    routes.remove(&id);
                }
                kind if kind == route.kind
                    || (kind == FrameKind::ExecStderr && route.kind == FrameKind::ExecStdout) =>
                {
                    route.receive.try_consume(frame.payload_len()?)?;
                    let _ = route.events.try_send(StreamEvent::Data(frame));
                }
                _ => return Err(Invalid),
            }
            return Ok(());
        }
        if frame.stream_id != 0 {
            return Err(Invalid);
        }
        let RpcResponse { id, body } =
            serde_json::from_slice(&frame.payload).map_err(|_| Invalid)?;
        if let Some((start, call)) = calls.remove(&id) {
            let stream = self.open(routes, id, &body, start);
            let _ = call.send(stream.map(|stream| Reply { body, stream }));
        } else if let AgentResponse::ExecExit { stream_id, .. }
        | AgentResponse::CopyDone { stream_id, .. } = body
            && routes.get(&stream_id).is_some_and(|r| r.request == id)
            && let Some(route) = routes.remove(&stream_id)
        {
            let _ = route.events.try_send(StreamEvent::Finished(body));
        }
        Ok(())
    }

    fn open(
        &self,
        routes: &mut HashMap<u32, Route>,
        request: u64,
        body: &AgentResponse,
        reserved: bool,
    ) -> Result<Option<ExecHandle>> {
        use AgentResponse::{CopyAccepted, ExecStarted, ScreenshotReply, TcpForwardStarted};
        use FrameKind::{CopyData, ExecStdin, ExecStdout, StreamData};
        let (id, window, input, kind) = match *body {
            ExecStarted {
                stream_id,
                initial_window,
            } => (stream_id, initial_window, Some(ExecStdin), ExecStdout),
            CopyAccepted {
                stream_id,
                initial_window,
            } => (stream_id, initial_window, Some(CopyData), CopyData),
            TcpForwardStarted {
                stream_id,
                initial_window,
            } => (stream_id, initial_window, Some(StreamData), StreamData),
            ScreenshotReply { stream_id, .. } => (stream_id, 0, None, CopyData),
            _ => return Ok(None),
        };
        if !reserved || id == 0 {
            return Err(Invalid);
        }
        let Entry::Vacant(slot) = routes.entry(id) else {
            return Err(Invalid);
        };
        // Even one-byte chunks fit, plus one terminal event. Never await a slow
        // consumer in the reader, which must keep servicing unrelated calls.
        let (events, rx) = mpsc::channel(RECEIVE_WINDOW as usize + 1);
        let route = slot.insert(Route {
            request,
            events,
            send: WindowTracker::new(window),
            receive: WindowTracker::new(RECEIVE_WINDOW),
            kind,
        });
        Ok(Some(ExecHandle {
            input: StreamInput {
                client: self.clone(),
                id,
                kind: input,
                credit: route.send.clone(),
            },
            output: StreamOutput {
                client: self.clone(),
                events: rx,
                credit: route.receive.clone(),
                ack: None,
            },
        }))
    }
}
