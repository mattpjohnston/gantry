use crate::{archive, exec, resync::Decoder, session_broker::SessionBroker};
use async_trait::async_trait;
use gantry_guest_protocol::{
    AgentRequest as Request, AgentResponse as Response, AsyncIo, DesktopState, ExecSession, Frame,
    FrameKind, PROTOCOL_VERSION, ProtocolError as Error, ProtocolErrorCode as Code, RECEIVE_WINDOW,
    RpcRequest, RpcResponse, WindowTracker, write_frame,
};
use std::{
    collections::HashMap,
    env, io,
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU16,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split},
    net::TcpStream,
    sync::{mpsc, oneshot, watch},
    task::JoinSet,
    time::sleep,
};

type Result<T> = std::result::Result<T, Error>;
type Output = mpsc::Sender<Frame>;
pub(crate) type Input = mpsc::Receiver<Vec<u8>>;

const MAX_ACTIVE: usize = 16;
/// How long a half-closed TCP forward waits for more host bytes, or for the
/// service to take the ones it has.
const HALF_CLOSE_IDLE: Duration = Duration::from_millis(500);

#[async_trait]
pub trait ShutdownHook: Send + Sync {
    /// Runs apart from the connection, which keeps serving requests meanwhile.
    /// The reply waits for the result, but a disconnect does not stop the hook.
    async fn shutdown(&self, force: bool) -> io::Result<()>;
}

#[derive(Debug)]
pub struct AgentServer<H> {
    hook: Arc<H>,
    broker: Option<SessionBroker>,
}

impl<H: ShutdownHook + 'static> AgentServer<H> {
    pub fn new(hook: H) -> Self {
        Self {
            hook: Arc::new(hook),
            broker: None,
        }
    }

    #[must_use]
    pub fn with_desktop(mut self, broker: SessionBroker) -> Self {
        self.broker = Some(broker);
        self
    }

    fn ready(&self, state: DesktopState) -> Response {
        Response::Ready {
            protocol_version: PROTOCOL_VERSION,
            os: env::consts::OS.into(),
            arch: env::consts::ARCH.into(),
            agent_version: env!("CARGO_PKG_VERSION").into(),
            desktop_state: state,
            capabilities: "exec copy_in copy_out tcp_forward desktop_state gui_launch shutdown"
                .split_ascii_whitespace()
                .chain(self.broker.as_ref().map(|_| "screenshot"))
                .map(String::from)
                .collect(),
        }
    }

    pub async fn serve(&self, io: impl AsyncIo) -> Result<()> {
        self.run(io, false).await
    }

    /// Recover framing on an open port. On EOF renew the I/O registrations.
    ///
    /// Each new host must first send `Ping` as RPC request ID 1 on control stream
    /// ID 0, which ends the old session. `GuestClient` counts its requests from
    /// 1, so `Ping` must be its first call.
    ///
    /// The old host may have left mid-frame without a visible hangup, and that
    /// frame would swallow the start of the `Ping`. The guest discards a frame
    /// that is unfinished [`PARTIAL_FRAME_TIMEOUT`](crate::PARTIAL_FRAME_TIMEOUT)
    /// after its first byte. So a reconnecting host must either send nothing for
    /// longer than that before its `Ping`, or repeat the `Ping` after that time
    /// if no `Ready` arrives. The repeat must also be RPC request ID 1, which
    /// takes a new `GuestClient`.
    ///
    /// That time also passes while the guest is blocked on replies the host is not
    /// reading. When dispatch resumes, a partial frame past its deadline is
    /// discarded before anything more is read, and unsent replies go with it.
    pub async fn serve_persistent(&self, io: impl AsyncIo) -> Result<()> {
        self.run(io, true).await
    }

    async fn run(&self, io: impl AsyncIo, persistent: bool) -> Result<()> {
        let (mut reader, mut writer) = split(io);
        let mut decoder = Decoder::default();
        let mut awaiting_ping = false;
        loop {
            let (out, mut queue) = mpsc::channel::<Frame>(32);
            let mut session = Session::default();
            let read = async {
                loop {
                    // Completing a stream must never discard a partial read.
                    let next = decoder.read(&mut reader, persistent);
                    tokio::pin!(next);
                    let frame = loop {
                        tokio::select! {
                            frame = &mut next => break frame?,
                            Some(done) = session.jobs.join_next() => {
                                session.finish(done.map_err(|_| Error::Disconnected)?, &out).await?;
                            }
                        }
                    };
                    if frame.kind == FrameKind::Control {
                        if frame.stream_id != 0 {
                            return Err(Error::Invalid);
                        }
                        let rpc: RpcRequest =
                            serde_json::from_slice(&frame.payload).map_err(|_| Error::Invalid)?;
                        if persistent && rpc.body == Request::Ping {
                            awaiting_ping = false;
                            // A new GuestClient starts at one, even when a fast
                            // reconnect hid the hangup from the guest.
                            if rpc.id == 1 {
                                session.reset().await;
                            }
                        } else if awaiting_ping {
                            return Err(Error::Invalid);
                        }
                        session.request(rpc, &out, self).await?;
                    } else if let Some(route) = session.routes.get_mut(&frame.stream_id)
                        && route.accept(frame).is_err()
                    {
                        route.failure = Some(error(Code::InvalidRequest, "invalid stream frame"));
                        route.cancel.take();
                    }
                }
            };
            let write = async {
                while let Some(frame) = queue.recv().await {
                    write_frame(&mut writer, &frame).await?;
                }
                Ok(())
            };
            let result = tokio::select! { r = read => r, r = write => r };
            session.reset().await;
            match result {
                Err(Error::Disconnected) => return Ok(()),
                Err(Error::Io(e)) => return Err(Error::Io(e)),
                Err(e) if persistent => {
                    // Don't dispatch commands embedded in abandoned binary data.
                    awaiting_ping |= matches!(e, Error::Timeout);
                    decoder.resync();
                }
                other => return other,
            }
        }
    }
}

fn desktop() -> DesktopState {
    if ["DISPLAY", "WAYLAND_DISPLAY"]
        .iter()
        .any(|k| env::var_os(k).is_some_and(|s| !s.is_empty()))
    {
        DesktopState::DesktopReady
    } else {
        DesktopState::ServiceReady
    }
}

pub(crate) fn error(code: Code, message: &str) -> Response {
    Response::ErrorReply {
        code,
        message: message.into(),
    }
}

async fn send(out: &Output, frame: Frame) -> Result<()> {
    out.send(frame).await.map_err(|_| Error::Disconnected)
}

async fn reply(out: &Output, id: u64, body: Response) -> Result<()> {
    send(out, Frame::control(&RpcResponse { id, body })?).await
}

struct Route {
    request: u64,
    input: Option<mpsc::Sender<Vec<u8>>>,
    kind: FrameKind,
    receive: WindowTracker,
    transmit: WindowTracker,
    bytes: u64,
    cancel: Option<oneshot::Sender<()>>,
    acks: Vec<u64>,
    failure: Option<Response>,
}

type Completion = (u32, Result<Option<Response>>);

#[derive(Default)]
struct Session {
    next: u32,
    routes: HashMap<u32, Route>,
    jobs: JoinSet<Completion>,
    replies: JoinSet<()>,
    launched: Option<SessionBroker>,
}

impl Route {
    fn accept(&mut self, frame: Frame) -> Result<()> {
        let data = frame.payload;
        match frame.kind {
            FrameKind::WindowUpdate => {
                let n = u32::from_be_bytes(data.try_into().map_err(|_| Error::Invalid)?);
                self.transmit.update(n)?;
            }
            FrameKind::StreamClose if data.is_empty() => self.input = None,
            kind if kind == self.kind => {
                let n = u32::try_from(data.len()).map_err(|_| Error::Oversized)?;
                self.receive.try_consume(n)?;
                self.bytes += u64::from(n);
                let _ = self.input.as_ref().ok_or(Error::Invalid)?.try_send(data);
            }
            _ => return Err(Error::Invalid),
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(broker) = self.launched.take() {
            broker.disconnect();
        }
    }
}

impl Session {
    async fn reset(&mut self) {
        // A late reply could match a request ID the next host has reused.
        self.replies.shutdown().await;
        self.jobs.shutdown().await;
        self.routes.clear();
        if let Some(broker) = self.launched.take() {
            broker.disconnect();
        }
    }

    /// Answer without holding up the requests that follow.
    fn defer(
        &mut self,
        id: u64,
        out: &Output,
        body: impl Future<Output = Response> + Send + 'static,
    ) {
        let out = out.clone();
        self.replies.spawn(async move {
            let _ = reply(&out, id, body.await).await;
        });
    }

    async fn finish(&mut self, (id, result): Completion, out: &Output) -> Result<()> {
        let route = self.routes.remove(&id).ok_or(Error::Invalid)?;
        let response = route.failure.or_else(|| match result {
            Ok(body) => body,
            Err(Error::Oversized) => Some(error(Code::QuotaExceeded, "copy limit exceeded")),
            Err(Error::Invalid) => Some(error(Code::InvalidRequest, "invalid stream request")),
            Err(Error::Io(e)) => Some(error(Code::Internal, &e.kind().to_string())),
            Err(_) => Some(error(Code::Internal, "stream cancelled")),
        });
        for ack in route.acks {
            let body = response
                .clone()
                .unwrap_or_else(|| error(Code::NotFound, "stream already closed"));
            reply(out, ack, body).await?;
        }
        if let Some(body) = response {
            reply(out, route.request, body).await
        } else {
            send(out, Frame::new(FrameKind::StreamClose, id, Vec::new())).await
        }
    }

    async fn request(
        &mut self,
        rpc: RpcRequest,
        out: &Output,
        server: &AgentServer<impl ShutdownHook + 'static>,
    ) -> Result<()> {
        let RpcRequest { id, body } = rpc;
        while self.replies.try_join_next().is_some() {}
        let state = server
            .broker
            .as_ref()
            .map_or_else(desktop, SessionBroker::state);
        let response = match body {
            Request::Ping => server.ready(state),
            Request::DesktopStateQuery => Response::DesktopStateReply {
                state,
                detail: None,
                active_user: None,
            },
            Request::GuiLaunch { .. } | Request::ShutdownRequest { .. }
                if self.replies.len() >= MAX_ACTIVE =>
            {
                error(Code::QuotaExceeded, "too many unanswered requests")
            }
            Request::GuiLaunch { .. } if server.broker.is_some() => {
                let broker = server.broker.clone().ok_or(Error::Invalid)?;
                self.launched = Some(broker.clone());
                self.defer(id, out, async move { broker.call(body).await.body });
                return Ok(());
            }
            Request::GuiLaunch {
                argv,
                cwd,
                mut env,
                secret_env,
                wait_ms,
            } => {
                // As in exec, a secret replaces a plain variable of the same name.
                env.extend(secret_env.0);
                self.defer(id, out, exec::launch(argv, cwd, env, wait_ms, state));
                return Ok(());
            }
            Request::ScreenshotRequest { .. } if server.broker.is_none() => {
                error(Code::Unsupported, "guest screenshot unavailable")
            }
            Request::ShutdownRequest { force } => {
                let hook = Arc::clone(&server.hook);
                let task = tokio::spawn(async move { hook.shutdown(force).await });
                self.defer(id, out, async move {
                    Response::ShutdownReply {
                        accepted: matches!(task.await, Ok(Ok(()))),
                    }
                });
                return Ok(());
            }
            Request::ExecCancel { stream_id } | Request::CopyDone { stream_id, .. } => {
                let Some(route) = self
                    .routes
                    .get_mut(&stream_id)
                    .filter(|r| r.cancel.is_some())
                else {
                    return reply(out, id, error(Code::NotFound, "no active stream")).await;
                };
                if let Request::CopyDone {
                    bytes_transferred, ..
                } = body
                {
                    if route.kind != FrameKind::CopyData || route.input.is_none() {
                        return reply(out, id, error(Code::InvalidRequest, "not receiving a copy"))
                            .await;
                    }
                    if route.bytes != bytes_transferred {
                        route.failure = Some(error(Code::InvalidRequest, "copy length mismatch"));
                        route.cancel.take();
                    }
                    route.input = None;
                } else {
                    route.cancel.take();
                }
                route.acks.push(id);
                return Ok(());
            }
            Request::ExecStart {
                ref argv,
                timeout_ms,
                ..
            } if !exec::valid(argv) || timeout_ms == 0 => error(
                Code::InvalidRequest,
                "exec requires a program and positive timeout",
            ),
            // With a desktop, every exec already inherits the agent's session.
            Request::ExecStart {
                session: ExecSession::Interactive,
                ..
            } if server.broker.is_some() || state != DesktopState::DesktopReady => {
                error(Code::Unsupported, "no graphical session")
            }
            _ if self.routes.len() >= MAX_ACTIVE => {
                error(Code::QuotaExceeded, "too many active streams")
            }
            _ => return self.start(id, body, out, server.broker.clone()).await,
        };
        reply(out, id, response).await
    }

    async fn start(
        &mut self,
        request: u64,
        body: Request,
        out: &Output,
        broker: Option<SessionBroker>,
    ) -> Result<()> {
        use Response::{CopyAccepted, ExecStarted, TcpForwardStarted};
        self.next = self.next.checked_add(1).ok_or(Error::Busy)?;
        let stream_id = self.next;
        let initial_window = if matches!(
            body,
            Request::CopyOutStart { .. } | Request::ScreenshotRequest { .. }
        ) {
            0
        } else {
            RECEIVE_WINDOW
        };
        let (kind, response) = match body {
            Request::ExecStart { .. } => (
                FrameKind::ExecStdin,
                Some(ExecStarted {
                    stream_id,
                    initial_window,
                }),
            ),
            Request::TcpForwardStart { .. } => (
                FrameKind::StreamData,
                Some(TcpForwardStarted {
                    stream_id,
                    initial_window,
                }),
            ),
            Request::CopyInStart { .. } | Request::CopyOutStart { .. } => (
                FrameKind::CopyData,
                Some(CopyAccepted {
                    stream_id,
                    initial_window,
                }),
            ),
            Request::ScreenshotRequest { .. } => (FrameKind::CopyData, None),
            _ => return Err(Error::Invalid),
        };
        if let Some(response) = response {
            reply(out, request, response).await?;
        }
        // Even a full window of single-byte frames must fit without blocking dispatch.
        let (input, rx) = mpsc::channel(RECEIVE_WINDOW as usize);
        let (cancel, stop) = oneshot::channel();
        let stream = Stream {
            id: stream_id,
            out: out.clone(),
            receive: WindowTracker::new(initial_window),
            transmit: WindowTracker::new(RECEIVE_WINDOW),
        };
        self.routes.insert(
            stream_id,
            Route {
                request,
                input: (initial_window != 0).then_some(input),
                kind,
                receive: stream.receive.clone(),
                transmit: stream.transmit.clone(),
                bytes: 0,
                cancel: Some(cancel),
                acks: Vec::new(),
                failure: None,
            },
        );
        self.jobs.spawn(async move {
            let result = if matches!(body, Request::ScreenshotRequest { .. }) {
                tokio::select! {
                    _ = stop => Err(Error::Disconnected),
                    result = stream.screenshot(request, body, broker) => result,
                }
            } else {
                stream.run(body, rx, stop).await
            };
            (stream_id, result)
        });
        Ok(())
    }
}

/// Connects strictly to IPv4 loopback (`127.0.0.1:port`) with no name resolution
/// and verifies the connected peer address is loopback.
async fn connect_loopback(port: NonZeroU16) -> Result<TcpStream> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port.get()));
    let socket = TcpStream::connect(addr).await?;
    if !socket.peer_addr()?.ip().is_loopback() {
        return Err(Error::Invalid);
    }
    Ok(socket)
}

/// Never completes while the peer can still send, or if there is no peer to watch.
async fn half_close_idle(peer_closed: &mut Option<watch::Receiver<bool>>) {
    match peer_closed {
        Some(closed) => {
            let _ = closed.wait_for(|c| *c).await;
        }
        None => std::future::pending().await,
    }
    sleep(HALF_CLOSE_IDLE).await;
}

pub(crate) struct Stream {
    pub id: u32,
    out: Output,
    transmit: WindowTracker,
    receive: WindowTracker,
}

impl Stream {
    async fn screenshot(
        &self,
        request: u64,
        body: Request,
        broker: Option<SessionBroker>,
    ) -> Result<Option<Response>> {
        let mut shot = broker.ok_or(Error::Invalid)?.call(body).await;
        let Response::ScreenshotReply { stream_id, .. } = &mut shot.body else {
            return Ok(Some(shot.body));
        };
        *stream_id = self.id;
        reply(&self.out, request, shot.body).await?;
        self.data(FrameKind::CopyData, &shot.png).await?;
        Ok(None)
    }

    async fn run(
        &self,
        body: Request,
        input: Input,
        stop: oneshot::Receiver<()>,
    ) -> Result<Option<Response>> {
        let done = |bytes_transferred| {
            Some(Response::CopyDone {
                stream_id: self.id,
                bytes_transferred,
            })
        };
        // These two clean up after a cancel before they return.
        match body {
            Request::ExecStart { .. } => return exec::run(self, body, input, stop).await.map(Some),
            Request::CopyInStart {
                dest_path,
                max_bytes,
            } => {
                return archive::copy_in(self, &dest_path, max_bytes, input, stop)
                    .await
                    .map(done);
            }
            _ => {}
        }
        tokio::select! {
            biased;
            _ = stop => Err(Error::Disconnected),
            result = async {
                match body {
                    Request::TcpForwardStart { port } => {
                        let socket = connect_loopback(port).await?;
                        self.forward(input, socket).await.map(|()| None)
                    }
                    Request::CopyOutStart { src_path, max_bytes } => {
                        archive::copy_out(self, &src_path, max_bytes).await.map(done)
                    }
                    _ => Err(Error::Invalid),
                }
            } => result,
        }
    }

    /// `StreamClose` from the guest ends both directions on the host, so it can
    /// be sent only once the host has finished too. A guest service that closes
    /// fully looks the same as one that still reads, so an idle host counts as
    /// finished. Otherwise a host waiting for that close would wait forever.
    async fn forward(&self, input: Input, socket: TcpStream) -> Result<()> {
        let (mut reader, writer) = socket.into_split();
        let (eof, closed) = watch::channel(false);
        let download = async {
            self.drain(&mut reader, FrameKind::StreamData).await?;
            eof.send_replace(true);
            Ok(())
        };
        tokio::try_join!(self.feed(input, writer, Some(closed)), download)?;
        Ok(())
    }

    /// Relay host bytes until the host closes, the reader goes away or, once
    /// `peer_closed` is true, the host falls idle. A peer that has closed and
    /// also stops accepting bytes is an error, because some were not delivered.
    pub(crate) async fn feed(
        &self,
        mut input: Input,
        mut writer: impl AsyncWrite + Unpin,
        mut peer_closed: Option<watch::Receiver<bool>>,
    ) -> Result<()> {
        let relay = async {
            loop {
                let chunk = tokio::select! {
                    biased;
                    chunk = input.recv() => chunk,
                    () = half_close_idle(&mut peer_closed) => None,
                };
                let Some(chunk) = chunk else {
                    return Ok(writer.shutdown().await?);
                };
                let mut rest = chunk.as_slice();
                while !rest.is_empty() {
                    // Each write that makes progress restarts the wait.
                    let n = tokio::select! {
                        biased;
                        n = writer.write(rest) => n?,
                        () = half_close_idle(&mut peer_closed) => {
                            return Err(io::Error::from(io::ErrorKind::TimedOut).into());
                        }
                    };
                    if n == 0 {
                        return Err(io::Error::from(io::ErrorKind::WriteZero).into());
                    }
                    rest = &rest[n..];
                }
                self.consumed(chunk.len()).await?;
            }
        };
        match relay.await {
            // A program or service can stop reading and keep producing output.
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            other => other,
        }
    }

    pub(crate) async fn consumed(&self, len: usize) -> Result<()> {
        let n = u32::try_from(len).map_err(|_| Error::Oversized)?;
        self.receive.update(n)?;
        send(&self.out, Frame::window_update(self.id, n)).await
    }

    pub(crate) async fn drain(
        &self,
        reader: &mut (impl AsyncRead + Unpin),
        kind: FrameKind,
    ) -> Result<()> {
        let mut buf = vec![0; 16384];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }
            self.data(kind, &buf[..n]).await?;
        }
    }

    pub(crate) async fn data(&self, kind: FrameKind, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let n = data.len().min(self.transmit.available().await? as usize);
            self.transmit
                .try_consume(u32::try_from(n).map_err(|_| Error::Oversized)?)?;
            send(&self.out, Frame::new(kind, self.id, data[..n].to_vec())).await?;
            data = &data[n..];
        }
        Ok(())
    }
}
