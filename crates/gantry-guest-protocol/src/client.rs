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
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::{io::split, time::timeout};

pub const RECEIVE_WINDOW: u32 = 32 * 1024;
const MAX_ACTIVE: usize = 16;
type Result<T> = std::result::Result<T, ProtocolError>;
type Call = (bool, oneshot::Sender<Result<Reply>>);

#[derive(Debug, Default)]
struct Pending {
    calls: HashMap<u64, Call>,
    routes: HashMap<u32, Route>,
}

#[derive(Clone, Debug)]
pub struct GuestClient(Arc<Connection>);

#[derive(Debug)]
struct Connection {
    out: mpsc::Sender<Frame>,
    cancels: mpsc::UnboundedSender<RpcRequest>,
    next: AtomicU64,
    pending: Mutex<Option<Pending>>,
    failure: OnceLock<ProtocolError>,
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
    stream: Arc<Stream>,
    kind: Option<FrameKind>,
}

#[derive(Debug)]
pub struct StreamOutput {
    stream: Arc<Stream>,
    events: mpsc::Receiver<StreamEvent>,
    credit: WindowTracker,
    ack: Option<u32>,
}

// Only the two public halves own this guard. A terminal reply removes the
// route first, so dropping a finished stream never cancels guest work.
#[derive(Debug)]
struct Stream {
    client: GuestClient,
    id: u32,
    request: u64,
    send: WindowTracker,
}

impl Stream {
    async fn reserve(&self) -> Result<mpsc::Permit<'_, Frame>> {
        tokio::select! {
            biased;
            () = self.send.closed() => Err(self.client.failure()),
            slot = self.client.reserve() => slot,
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.client.pending()
            && let Some(pending) = guard.as_mut()
            && pending
                .routes
                .get(&self.id)
                .is_some_and(|r| r.request == self.request)
        {
            pending.routes.remove(&self.id);
            self.client.enqueue_cancel(self.id);
        }
    }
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
        let available = self
            .stream
            .send
            .available()
            .await
            .map_err(|_| self.stream.client.failure())?;
        let count = bytes
            .len()
            .min(available as usize)
            .min(crate::MAX_FRAME_BYTES);
        let slot = self.stream.reserve().await?;
        // Only this half consumes credit. It can shrink here only on close.
        self.stream
            .send
            .try_consume(u32::try_from(count).map_err(|_| ProtocolError::Oversized)?)
            .map_err(|_| self.stream.client.failure())?;
        slot.send(Frame::new(kind, self.stream.id, bytes[..count].to_vec()));
        Ok(count)
    }

    pub async fn close(&mut self) -> Result<()> {
        let slot = self.stream.reserve().await?;
        slot.send(Frame::new(
            FrameKind::StreamClose,
            self.stream.id,
            Vec::new(),
        ));
        self.kind = None;
        Ok(())
    }

    pub async fn cancel(&self, limit: Duration) -> Result<Reply> {
        let request = AgentRequest::ExecCancel {
            stream_id: self.stream.id,
        };
        self.stream.client.call(request, limit).await
    }
}

impl StreamOutput {
    /// Acknowledge the previous chunk on the next read so cancellation cannot
    /// lose an event or return credit for bytes still held in the queue.
    pub async fn recv(&mut self) -> Result<StreamEvent> {
        if let Some(bytes) = self.ack {
            if let Ok(slot) = self.stream.reserve().await {
                self.credit.update(bytes)?;
                slot.send(Frame::window_update(self.stream.id, bytes));
            }
            self.ack = None;
        }
        let event = self
            .events
            .recv()
            .await
            .ok_or_else(|| self.stream.client.failure())?;
        if let StreamEvent::Data(frame) = &event {
            self.ack = Some(frame.payload_len()?);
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
    accepts_close: bool,
}

impl Drop for Route {
    fn drop(&mut self) {
        self.send.close();
    }
}

impl GuestClient {
    pub fn new(io: impl AsyncIo + 'static) -> Self {
        let (out, mut queue) = mpsc::channel(8);
        let (cancels, mut cancel_queue) = mpsc::unbounded_channel();
        let client = Self(Arc::new(Connection {
            out,
            cancels,
            next: AtomicU64::new(1),
            pending: Mutex::new(Some(Pending::default())),
            failure: OnceLock::new(),
        }));
        let weak = Arc::downgrade(&client.0);
        tokio::spawn(async move {
            let (mut reader, mut writer) = split(io);
            let read = async {
                loop {
                    let frame = read_frame(&mut reader).await?;
                    let Some(client) = weak.upgrade() else {
                        // Let the writer drain the last handle's queued cancel.
                        return std::future::pending::<Result<()>>().await;
                    };
                    Self(client).dispatch(frame)?;
                }
            };
            let write = async {
                loop {
                    let frame = tokio::select! {
                        biased;
                        Some(cancel) = cancel_queue.recv() => Frame::control(&cancel)?,
                        Some(frame) = queue.recv() => frame,
                        else => return Ok(()),
                    };
                    write_frame(&mut writer, &frame).await?;
                }
            };
            tokio::pin!(read);
            let (result, write_failed) = tokio::select! {
                result = &mut read => (result, false),
                result = write => (result, true),
            };
            if let Some(client) = weak.upgrade() {
                if let Err(error) = result {
                    let _ = client.failure.set(error);
                }
                if write_failed {
                    // A peer can close its input while the final reply is in flight.
                    queue.close();
                    let _ = timeout(Duration::from_millis(250), read).await;
                }
                if let Ok(mut pending) = client.pending.lock() {
                    *pending = None;
                }
            }
        });
        client
    }

    async fn reserve(&self) -> Result<mpsc::Permit<'_, Frame>> {
        self.0.out.reserve().await.map_err(|_| self.failure())
    }

    fn failure(&self) -> ProtocolError {
        self.0.failure.get().cloned().unwrap_or(Disconnected)
    }

    fn pending(&self) -> Result<MutexGuard<'_, Option<Pending>>> {
        self.0.pending.lock().map_err(|_| Disconnected)
    }

    fn enqueue_cancel(&self, stream_id: u32) {
        let id = self.0.next.fetch_add(1, Ordering::Relaxed);
        let body = AgentRequest::ExecCancel { stream_id };
        let _ = self.0.cancels.send(RpcRequest { id, body });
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
                let Pending { calls, routes } = guard.as_mut().ok_or_else(|| self.failure())?;
                calls.retain(|_, (_, call)| !call.is_closed());
                let reserved = calls.values().filter(|(opens, _)| *opens).count();
                if calls.len() >= MAX_ACTIVE || (start && routes.len() + reserved >= MAX_ACTIVE) {
                    return Err(ProtocolError::Busy);
                }
                calls.insert(id, (start, tx));
            }
            slot.send(frame);
            rx.await.map_err(|_| self.failure())?
        })
        .await
        .map_err(|_| ProtocolError::Timeout)?
    }

    fn dispatch(&self, frame: Frame) -> Result<()> {
        let mut guard = self.pending()?;
        let Pending { calls, routes } = guard.as_mut().ok_or_else(|| self.failure())?;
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
                FrameKind::StreamClose if route.accepts_close && frame.payload.is_empty() => {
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
        let caller = calls.remove(&id).filter(|(_, call)| !call.is_closed());
        let stream = self.open(routes, id, &body, caller.as_ref());
        if let Some((_, call)) = caller {
            // A failed handoff drops the handle, which locks pending to cancel.
            drop(guard);
            let _ = call.send(stream.map(|stream| Reply { body, stream }));
            return Ok(());
        }
        let stream_id = match body {
            AgentResponse::ExecExit { stream_id, .. }
            | AgentResponse::CopyDone { stream_id, .. } => Some(stream_id),
            AgentResponse::ErrorReply { .. } => routes
                .iter()
                .find_map(|(&stream_id, r)| (r.request == id).then_some(stream_id)),
            _ => None,
        };
        if let Some(stream_id) = stream_id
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
        caller: Option<&Call>,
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
        if id == 0 || matches!(caller, Some((false, _))) {
            return Err(Invalid);
        }
        let Entry::Vacant(slot) = routes.entry(id) else {
            return Err(Invalid);
        };
        if caller.is_none() {
            self.enqueue_cancel(id);
            return Ok(None);
        }
        // Even one-byte chunks fit, plus one terminal event. Never await a slow
        // consumer in the reader, which must keep servicing unrelated calls.
        let (events, rx) = mpsc::channel(RECEIVE_WINDOW as usize + 1);
        let route = slot.insert(Route {
            request,
            events,
            send: WindowTracker::new(window),
            receive: WindowTracker::new(RECEIVE_WINDOW),
            kind,
            accepts_close: input.is_none() || kind == StreamData,
        });
        let stream = Arc::new(Stream {
            client: self.clone(),
            id,
            request,
            send: route.send.clone(),
        });
        Ok(Some(ExecHandle {
            input: StreamInput {
                stream: stream.clone(),
                kind: input,
            },
            output: StreamOutput {
                stream,
                events: rx,
                credit: route.receive.clone(),
                ack: None,
            },
        }))
    }
}
