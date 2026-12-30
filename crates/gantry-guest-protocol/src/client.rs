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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::{io::split, runtime::Handle, time::timeout};

pub const RECEIVE_WINDOW: u32 = 32 * 1024;
const MAX_ACTIVE: usize = 16;
const MAX_PENDING: usize = MAX_ACTIVE * 4;
// Every abandoned start can be answered late while every open stream is dropped.
const MAX_PENDING_CANCELS: usize = MAX_PENDING + MAX_ACTIVE;
const DRAIN_TIMEOUT: Duration = Duration::from_millis(250);
type Result<T> = std::result::Result<T, ProtocolError>;
type Call = (bool, oneshot::Sender<Reply>);

#[derive(Debug)]
struct Pending {
    cancels: mpsc::Sender<RpcRequest>,
    // Dropping pending state wakes the driver even during a blocked write.
    _shutdown: oneshot::Sender<()>,
    calls: HashMap<u64, Call>,
    routes: HashMap<u32, Route>,
}

#[derive(Clone, Debug)]
pub struct GuestClient(Arc<Connection>);

#[derive(Debug)]
struct Connection {
    // Lets a half be dropped on a thread outside the runtime.
    runtime: Handle,
    out: mpsc::Sender<Frame>,
    next: AtomicU64,
    pending: Mutex<Option<Pending>>,
    failure: OnceLock<ProtocolError>,
    // Set by `close`. Shared with the driver, which can outlive the last client.
    closed: Arc<AtomicBool>,
    // Set before dropping `Pending` so reentrant or concurrent stream ops fail immediately
    // even while `calls` drops ahead of `routes`.
    disconnected: AtomicBool,
}

impl Connection {
    fn clear_pending(&self) {
        self.disconnected.store(true, Ordering::Release);
        // Drop `Pending` outside the mutex: dropping calls and routes wakes waiters inline.
        let dropped = {
            let Ok(mut guard) = self.pending.lock() else {
                return;
            };
            guard.take()
        };
        drop(dropped);
    }
}

#[derive(Debug)]
pub struct Reply {
    pub body: AgentResponse,
    pub stream: Option<ExecHandle>,
}

/// Shared by exec, copy, screenshot and TCP. The two halves can run independently.
/// Dropping both cancels the stream if it is still running.
#[derive(Debug)]
pub struct ExecHandle {
    // Fields drop in this order. With the output gone first, dropping the whole
    // handle cancels the stream without also reporting a normal end of input.
    pub output: StreamOutput,
    pub input: StreamInput,
}

/// Dropping this half while the output is still held sends EOF, as `close` does.
/// The guest treats that as the complete input, so call `cancel` to abandon a copy.
#[derive(Debug)]
pub struct StreamInput {
    stream: Arc<Stream>,
    /// `None` if the host cannot send data on this stream.
    kind: Option<FrameKind>,
    closed: bool,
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
    /// Why the send window closed: this stream ended, or the connection did.
    fn failure(&self) -> ProtocolError {
        if self.client.0.disconnected.load(Ordering::Acquire) {
            return self.client.failure();
        }
        match self.client.pending() {
            Ok(pending) if pending.is_some() => ProtocolError::StreamClosed,
            _ => self.client.failure(),
        }
    }

    fn ensure_connected(&self) -> Result<()> {
        if self.client.0.disconnected.load(Ordering::Acquire) {
            return Err(self.client.failure());
        }
        Ok(())
    }

    fn eof(&self) -> Frame {
        Frame::new(FrameKind::StreamClose, self.id, Vec::new())
    }

    async fn reserve(&self) -> Result<mpsc::Permit<'_, Frame>> {
        tokio::select! {
            biased;
            () = self.send.closed() => Err(self.failure()),
            slot = self.client.reserve() => slot,
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let dropped = if let Ok(mut guard) = self.client.pending()
            && let Some(pending) = guard.as_mut()
            && pending
                .routes
                .get(&self.id)
                .is_some_and(|r| r.request == self.request)
        {
            let route = pending.routes.remove(&self.id);
            let taken = if let Err(error) = self.client.enqueue_cancel(pending, self.id) {
                let _ = self.client.0.failure.set(error);
                self.client.0.disconnected.store(true, Ordering::Release);
                guard.take()
            } else {
                None
            };
            Some((route, taken))
        } else {
            None
        };
        // Drop `Route` and `Pending` outside the mutex: both wake waiters inline.
        drop(dropped);
    }
}

#[derive(Debug)]
pub enum StreamEvent {
    Data(Frame),
    Finished(AgentResponse),
    Closed,
}

impl StreamInput {
    /// Queues up to the available credit. Cancel-safe even while blocked. Fails with
    /// `StreamClosed` once this half is closed or the guest has ended the stream.
    pub async fn send(&mut self, bytes: &[u8]) -> Result<usize> {
        if self.closed {
            return Err(ProtocolError::StreamClosed);
        }
        let kind = self.kind.ok_or(Invalid)?;
        self.stream.ensure_connected()?;
        if self.stream.send.is_closed() {
            return Err(self.stream.failure());
        }
        if bytes.is_empty() {
            return Ok(0);
        }
        let available = self
            .stream
            .send
            .available()
            .await
            .map_err(|_| self.stream.failure())?;
        self.stream.ensure_connected()?;
        let count = bytes
            .len()
            .min(available as usize)
            .min(crate::MAX_FRAME_BYTES);
        let slot = self.stream.reserve().await?;
        self.stream.ensure_connected()?;
        // Only this half consumes credit. It can shrink here only on close.
        self.stream
            .send
            .try_consume(u32::try_from(count).map_err(|_| ProtocolError::Oversized)?)
            .map_err(|_| self.stream.failure())?;
        slot.send(Frame::new(kind, self.stream.id, bytes[..count].to_vec()));
        Ok(count)
    }

    /// Sends EOF. Closing again does nothing.
    pub async fn close(&mut self) -> Result<()> {
        if !self.closed {
            self.stream.ensure_connected()?;
            let slot = self.stream.reserve().await?;
            self.stream.ensure_connected()?;
            slot.send(self.stream.eof());
            self.closed = true;
        }
        Ok(())
    }

    /// The ID of this stream, for an `ExecCancel` with other limits than `cancel` has.
    pub fn stream_id(&self) -> u32 {
        self.stream.id
    }

    pub async fn cancel(&self, limit: Duration) -> Result<Reply> {
        let request = AgentRequest::ExecCancel {
            stream_id: self.stream.id,
        };
        self.stream.client.call(request, limit).await
    }
}

impl Drop for StreamInput {
    fn drop(&mut self) {
        // The last half to go cancels the stream instead.
        if self.closed || self.kind.is_none() || Arc::strong_count(&self.stream) == 1 {
            return;
        }
        let connection = &self.stream.client.0;
        // Queue behind the data already sent. Hold neither the client nor the
        // stream meanwhile, so that dropping those still ends them.
        let (out, send, eof) = (
            connection.out.clone(),
            self.stream.send.clone(),
            self.stream.eof(),
        );
        connection.runtime.spawn(async move {
            tokio::select! {
                biased;
                () = send.closed() => {}
                _ = out.send(eof) => {}
            }
        });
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

impl Route {
    /// Ends the stream. Closes the send window first, so that whoever sees `event` can no longer
    /// write with leftover credit.
    fn finish(self, event: StreamEvent) {
        self.send.close();
        let _ = self.events.try_send(event);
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
        let (cancels, mut cancel_queue) = mpsc::channel(MAX_PENDING_CANCELS);
        let (shutdown, mut stopped) = oneshot::channel();
        let closed = Arc::new(AtomicBool::new(false));
        let client = Self(Arc::new(Connection {
            runtime: Handle::current(),
            out,
            next: AtomicU64::new(1),
            pending: Mutex::new(Some(Pending {
                calls: HashMap::new(),
                routes: HashMap::new(),
                cancels,
                _shutdown: shutdown,
            })),
            failure: OnceLock::new(),
            closed: Arc::clone(&closed),
            disconnected: AtomicBool::new(false),
        }));
        let weak = Arc::downgrade(&client.0);
        tokio::spawn(async move {
            let (mut reader, mut writer) = split(io);
            let read = async {
                loop {
                    let frame = tokio::select! {
                        biased;
                        _ = &mut stopped => return Ok(()),
                        frame = read_frame(&mut reader) => frame?,
                    };
                    let Some(client) = weak.upgrade() else {
                        return Ok(());
                    };
                    Self(client).dispatch(frame)?;
                }
            };
            let write = async {
                loop {
                    let frame = tokio::select! {
                        biased;
                        cancel = cancel_queue.recv() => match cancel {
                            Some(cancel) => Frame::control(&cancel)?,
                            None => return Ok(()),
                        },
                        Some(frame) = queue.recv() => frame,
                    };
                    write_frame(&mut writer, &frame).await?;
                }
            };
            tokio::pin!(read);
            let result: Result<()> = {
                tokio::pin!(write);
                tokio::select! {
                    result = &mut read => {
                        if let Some(client) = weak.upgrade() {
                            if let Err(error) = result {
                                let _ = client.failure.set(error);
                            }
                            client.clear_pending();
                        }
                        // Only queued cancels remain eligible after pending drops.
                        if !closed.load(Ordering::Acquire) {
                            let _ = timeout(DRAIN_TIMEOUT, write).await;
                        }
                        return;
                    }
                    result = &mut write => result,
                }
            };
            if let Some(client) = weak.upgrade() {
                if let Err(error) = result {
                    let _ = client.failure.set(error);
                    // Mark disconnected before closing the queue so stream sends fail at once
                    // while the reader drains any in-flight reply.
                    client.disconnected.store(true, Ordering::Release);
                    // A peer can close its input while the final reply is in flight.
                    queue.close();
                    let _ = timeout(DRAIN_TIMEOUT, read).await;
                }
                client.clear_pending();
            }
        });
        client
    }

    /// Closes the connection immediately for all callers and active streams.
    pub fn close(&self) {
        self.0.closed.store(true, Ordering::Release);
        let _ = self.0.failure.set(Disconnected);
        self.0.clear_pending();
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

    fn enqueue_cancel(&self, pending: &Pending, stream_id: u32) -> Result<()> {
        let id = self.0.next.fetch_add(1, Ordering::Relaxed);
        let body = AgentRequest::ExecCancel { stream_id };
        pending
            .cancels
            .try_send(RpcRequest { id, body })
            .map_err(|_| Invalid)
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
                let Pending { calls, routes, .. } = guard.as_mut().ok_or_else(|| self.failure())?;
                // Retain abandoned starts until their one reply, without
                // reserving a live stream slot for a caller that has gone.
                calls.retain(|_, (opens, call)| *opens || !call.is_closed());
                let live = calls.values().filter(|(_, call)| !call.is_closed());
                let reserved = live.clone().filter(|(opens, _)| *opens).count();
                if calls.len() >= MAX_PENDING
                    || live.count() >= MAX_ACTIVE
                    || (start && routes.len() + reserved >= MAX_ACTIVE)
                {
                    return Err(ProtocolError::Busy);
                }
                calls.insert(id, (start, tx));
            }
            slot.send(frame);
            rx.await.map_err(|_| self.failure())
        })
        .await
        .map_err(|_| ProtocolError::Timeout)?
    }

    fn dispatch(&self, frame: Frame) -> Result<()> {
        let mut guard = self.pending()?;
        let pending = guard.as_mut().ok_or_else(|| self.failure())?;
        if frame.kind != FrameKind::Control {
            let routes = &mut pending.routes;
            let id = frame.stream_id;
            let Some(route) = routes.get(&id) else {
                return Ok(());
            };
            match frame.kind {
                FrameKind::WindowUpdate => {
                    let increment = frame.payload.try_into().map_err(|_| Invalid)?;
                    let send = route.send.clone();
                    // `send.update` wakes blocked producers inline, which may re-enter `pending()`.
                    drop(guard);
                    return match send.update(u32::from_be_bytes(increment)) {
                        Ok(()) | Err(ProtocolError::StreamClosed) => Ok(()),
                        Err(error) => Err(error),
                    };
                }
                FrameKind::StreamClose if route.accepts_close && frame.payload.is_empty() => {
                    if let Some(route) = routes.remove(&id) {
                        // A receiver waker can run inline and re-enter `pending()`.
                        drop(guard);
                        route.finish(StreamEvent::Closed);
                        return Ok(());
                    }
                }
                kind if kind == route.kind
                    || (kind == FrameKind::ExecStderr && route.kind == FrameKind::ExecStdout) =>
                {
                    route.receive.try_consume(frame.payload_len()?)?;
                    let events = route.events.clone();
                    // `try_send` wakes the output receiver inline, which may re-enter `pending()`.
                    drop(guard);
                    let _ = events.try_send(StreamEvent::Data(frame));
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
        let stream = self.open(pending, id, &body)?;
        if let Some((_, call)) = pending.calls.remove(&id) {
            // A failed handoff drops the handle, which locks pending to cancel.
            drop(guard);
            let _ = call.send(Reply { body, stream });
            return Ok(());
        }
        let routes = &mut pending.routes;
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
            // A receiver waker can run inline and re-enter `pending()`.
            drop(guard);
            route.finish(StreamEvent::Finished(body));
        }
        Ok(())
    }

    fn open(
        &self,
        pending: &mut Pending,
        request: u64,
        body: &AgentResponse,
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
        let Some((true, call)) = pending.calls.get(&request) else {
            return Err(Invalid);
        };
        if id == 0 {
            return Err(Invalid);
        }
        let Entry::Vacant(slot) = pending.routes.entry(id) else {
            return Err(Invalid);
        };
        if call.is_closed() {
            self.enqueue_cancel(pending, id)?;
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
            output: StreamOutput {
                stream: stream.clone(),
                events: rx,
                credit: route.receive.clone(),
                ack: None,
            },
            input: StreamInput {
                stream,
                kind: input,
                closed: false,
            },
        }))
    }
}
