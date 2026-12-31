//! One authenticated, disposable desktop per service. The helper pushes probes
//! even during a launch. Only one command can be outstanding, so cancellation
//! can close the pipe without ever misattributing a late reply.
use async_trait::async_trait;
use gantry_guest_protocol::{
    AgentRequest as Request, AgentResponse as Response, AsyncIo, DesktopState, Frame, FrameKind,
    ProtocolErrorCode as Code, read_frame, write_frame,
};
use std::{
    collections::BTreeMap,
    fmt,
    fs::OpenOptions,
    io::{self, Write},
    path::Path,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split},
    sync::{mpsc, oneshot},
    time::{interval, timeout},
};

const IO_LIMIT: Duration = Duration::from_secs(5);
pub const MAX_PNG_BYTES: usize = 32 * 1024 * 1024;
const BAD: io::ErrorKind = io::ErrorKind::InvalidData;
const TOKEN_HEX_LEN: u32 = 64;
const TOKEN_WITH_SESSION_LEN: u32 = 68;

pub struct BootToken([u8; 32]);

impl fmt::Debug for BootToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BootToken([redacted])")
    }
}

impl BootToken {
    pub fn generate() -> io::Result<Self> {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).map_err(io::Error::other)?;
        Ok(Self(bytes))
    }

    pub fn encode(&self) -> String {
        base16ct::lower::encode_string(&self.0)
    }

    pub fn parse(input: &[u8]) -> io::Result<Self> {
        let mut bytes = [0; 32];
        if input.len() != 64 {
            return Err(BAD.into());
        }
        base16ct::lower::decode(input, &mut bytes).map_err(|_| BAD)?;
        Ok(Self(bytes))
    }

    pub fn verify(&self, input: &[u8]) -> bool {
        Self::parse(input).is_ok_and(|other| bool::from(self.0.ct_eq(&other.0)))
    }

    /// Only the installer may create this file and assign its ACL.
    pub fn write_in_place(&self, path: &Path) -> io::Result<()> {
        let mut file = OpenOptions::new().write(true).truncate(true).open(path)?;
        file.write_all(self.encode().as_bytes())?;
        file.sync_all()
    }
}

#[derive(Debug)]
pub struct DesktopReply {
    pub body: Response,
    pub png: Vec<u8>,
}

impl From<Response> for DesktopReply {
    fn from(body: Response) -> Self {
        Self {
            body,
            png: Vec::new(),
        }
    }
}

#[async_trait]
pub trait Desktop: Send + Sync {
    fn session_id(&self) -> Option<u32> {
        None
    }
    fn probe(&self) -> DesktopState;
    async fn handle(&self, request: Request) -> DesktopReply;
}

type Call = (Request, oneshot::Sender<DesktopReply>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockStrength {
    Inferred,
    Authoritative,
}

#[derive(Debug)]
struct Status {
    state: DesktopState,
    calls: Option<mpsc::Sender<Call>>,
    stop: Option<oneshot::Sender<()>>,
    locked: Option<LockStrength>,
    legacy_locked: Option<LockStrength>,
    session_id: Option<u32>,
    locked_sessions: BTreeMap<u32, LockStrength>,
}

impl Status {
    fn is_locked(&self) -> bool {
        self.locked.is_some()
            || self.legacy_locked.is_some()
            || self
                .session_id
                .is_some_and(|sid| self.locked_sessions.contains_key(&sid))
    }

    fn has_authoritative_lock(&self) -> bool {
        self.locked == Some(LockStrength::Authoritative)
            || self.legacy_locked == Some(LockStrength::Authoritative)
            || self.session_id.is_some_and(|sid| {
                self.locked_sessions.get(&sid) == Some(&LockStrength::Authoritative)
            })
    }

    fn matches_session(&self, session_id: u32) -> bool {
        // Legacy 64-byte helpers omit their session ID, so console-targeted
        // events apply to them while 68-byte helpers stay isolated per session.
        self.session_id == Some(session_id) || self.session_id.is_none()
    }
}

#[derive(Debug, Clone)]
pub struct SessionBroker(Arc<Mutex<Status>>);

impl Default for SessionBroker {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(Status {
            state: DesktopState::Booting,
            calls: None,
            stop: None,
            locked: None,
            legacy_locked: None,
            session_id: None,
            locked_sessions: BTreeMap::new(),
        })))
    }
}

struct Connection<'a>(&'a SessionBroker);

impl Drop for Connection<'_> {
    fn drop(&mut self) {
        let mut status = self.0.status();
        status.calls = None;
        status.stop = None;
        status.legacy_locked = None;
        status.session_id = None;
        status.state = DesktopState::ServiceReady;
    }
}

impl SessionBroker {
    pub fn new() -> Self {
        Self::default()
    }

    fn status(&self) -> MutexGuard<'_, Status> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn state(&self) -> DesktopState {
        self.status().state
    }

    pub fn active_session(&self) -> Option<u32> {
        self.status().session_id
    }

    pub fn service_ready(&self) {
        let mut status = self.status();
        if status.state == DesktopState::Booting {
            status.state = DesktopState::ServiceReady;
        }
    }

    /// A lock notification overrides probes until Windows reports unlock.
    pub fn set_locked(&self, locked: bool) {
        let mut status = self.status();
        status.locked = locked.then_some(LockStrength::Authoritative);
        if status.stop.is_some() {
            status.state = if status.is_locked() {
                DesktopState::DesktopLocked
            } else {
                DesktopState::UserLoggedOn
            };
        }
    }

    /// Records lock state for one Windows session without disturbing helpers
    /// connected from other sessions.
    pub fn set_locked_for_session(&self, session_id: u32, locked: bool) {
        let mut status = self.status();
        if locked {
            status
                .locked_sessions
                .insert(session_id, LockStrength::Authoritative);
        } else {
            status.locked_sessions.remove(&session_id);
        }
        if status.stop.is_some() && status.session_id.is_none() {
            status.legacy_locked = locked.then_some(LockStrength::Authoritative);
        }
        if status.stop.is_some() && status.matches_session(session_id) {
            status.state = if status.is_locked() {
                DesktopState::DesktopLocked
            } else {
                DesktopState::UserLoggedOn
            };
        }
    }

    /// Records a fail-closed lock inferred without confirming `LogonUI.exe` in
    /// the target session. Never downgrades an authoritative lock, and clears
    /// automatically on a fresh `DesktopReady` probe from the active console.
    pub fn set_inferred_locked_for_session(&self, session_id: Option<u32>) {
        let mut status = self.status();
        if let Some(sid) = session_id {
            status
                .locked_sessions
                .entry(sid)
                .or_insert(LockStrength::Inferred);
            if status.stop.is_some() && status.session_id.is_none() {
                status.legacy_locked.get_or_insert(LockStrength::Inferred);
            }
            if status.stop.is_some() && status.matches_session(sid) {
                status.state = DesktopState::DesktopLocked;
            }
        } else {
            status.locked.get_or_insert(LockStrength::Inferred);
            if status.stop.is_some() {
                status.state = DesktopState::DesktopLocked;
            }
        }
    }

    /// Clears global and matching session locks on SCM logon/unlock so a
    /// pre-console global lock cannot remain stuck after a session unlocks.
    pub fn unlock_from_scm(&self, session_id: Option<u32>) {
        let mut status = self.status();
        status.locked = None;
        if let Some(sid) = session_id {
            status.locked_sessions.remove(&sid);
        }
        if session_id.is_none() || status.session_id.is_none() {
            status.legacy_locked = None;
        }
        let applies =
            status.stop.is_some() && session_id.is_none_or(|sid| status.matches_session(sid));
        if applies {
            status.state = if status.is_locked() {
                DesktopState::DesktopLocked
            } else {
                DesktopState::UserLoggedOn
            };
        }
    }

    pub fn disconnect(&self) {
        let mut status = self.status();
        status.stop.take();
        status.legacy_locked = None;
        status.session_id = None;
        status.state = DesktopState::ServiceReady;
    }

    /// Disconnects the active helper if it belongs to `session_id` or uses the
    /// legacy 64-byte handshake without a session ID.
    pub fn disconnect_session(&self, session_id: u32) {
        let mut status = self.status();
        if status.stop.is_some() && status.matches_session(session_id) {
            status.stop.take();
            status.legacy_locked = None;
            status.session_id = None;
            status.state = DesktopState::ServiceReady;
        }
    }

    fn update(&self, state: DesktopState) -> io::Result<()> {
        if matches!(state, DesktopState::Booting | DesktopState::ServiceReady) {
            return Err(BAD.into());
        }
        let mut status = self.status();
        if status.stop.is_some() {
            if state == DesktopState::DesktopReady && !status.has_authoritative_lock() {
                if status.locked == Some(LockStrength::Inferred) {
                    status.locked = None;
                }
                if status.legacy_locked == Some(LockStrength::Inferred) {
                    status.legacy_locked = None;
                }
                if let Some(sid) = status.session_id
                    && status.locked_sessions.get(&sid) == Some(&LockStrength::Inferred)
                {
                    status.locked_sessions.remove(&sid);
                }
            }
            if !status.is_locked() {
                status.state = state;
            }
        }
        Ok(())
    }

    pub(crate) async fn call(&self, request: Request) -> DesktopReply {
        let (tx, rx) = oneshot::channel();
        {
            let status = self.status();
            if status.state != DesktopState::DesktopReady {
                return unavailable(status.state).into();
            }
            let Some(calls) = &status.calls else {
                return unavailable(status.state).into();
            };
            if calls.try_send((request, tx)).is_err() {
                return crate::server::error(Code::QuotaExceeded, "desktop busy").into();
            }
        }
        rx.await
            .unwrap_or_else(|_| unavailable(DesktopState::ServiceReady).into())
    }

    pub async fn serve(&self, mut io: impl AsyncIo, token: &BootToken) -> io::Result<()> {
        let session_id = timeout(IO_LIMIT, async {
            let len = io.read_u32().await?;
            if len != TOKEN_HEX_LEN && len != TOKEN_WITH_SESSION_LEN {
                return Err(BAD.into());
            }
            let mut input = [0; 64];
            io.read_exact(&mut input).await?;
            if !token.verify(&input) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let session_id = if len == TOKEN_WITH_SESSION_LEN {
                let mut raw = [0; 4];
                io.read_exact(&mut raw).await?;
                Some(u32::from_be_bytes(raw))
            } else {
                None
            };
            Ok::<_, io::Error>(session_id)
        })
        .await??;
        let (tx, mut calls) = mpsc::channel(1);
        let (stop, stopped) = oneshot::channel();
        {
            let mut status = self.status();
            if status.state != DesktopState::ServiceReady || status.calls.is_some() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            status.calls = Some(tx);
            status.stop = Some(stop);
            status.session_id = session_id;
            status.state = if status.is_locked() {
                DesktopState::DesktopLocked
            } else {
                DesktopState::UserLoggedOn
            };
        }
        let _connection = Connection(self);
        timeout(IO_LIMIT, async {
            io.write_u8(1).await?;
            io.flush().await
        })
        .await??;
        tokio::select! {
            _ = stopped => Ok(()),
            result = self.relay(io, &mut calls) => result,
        }
    }

    async fn receive_reply(
        &self,
        reader: &mut (impl AsyncRead + Unpin),
    ) -> io::Result<DesktopReply> {
        loop {
            let frame = timeout(IO_LIMIT, receive(reader)).await??;
            let body = serde_json::from_slice(&frame.payload).map_err(|_| BAD)?;
            match body {
                Response::DesktopStateReply { state, .. } => self.update(state)?,
                Response::GuiLaunchReply { desktop_state, .. } => {
                    self.update(desktop_state)?;
                    return Ok(body.into());
                }
                Response::ScreenshotReply { desktop_state, .. } => {
                    self.update(desktop_state)?;
                    let len = timeout(IO_LIMIT, reader.read_u32()).await?? as usize;
                    if len > MAX_PNG_BYTES {
                        return Err(BAD.into());
                    }
                    let mut png = vec![0; len];
                    timeout(IO_LIMIT, reader.read_exact(&mut png)).await??;
                    if !png.starts_with(b"\x89PNG\r\n\x1a\n") {
                        return Err(BAD.into());
                    }
                    return Ok(DesktopReply { body, png });
                }
                Response::ErrorReply { .. } => return Ok(body.into()),
                _ => return Err(BAD.into()),
            }
        }
    }

    async fn relay(&self, io: impl AsyncIo, calls: &mut mpsc::Receiver<Call>) -> io::Result<()> {
        let (mut reader, mut writer) = split(io);
        loop {
            // Keep consuming probes while idle and while the launch is pending.
            let incoming = self.receive_reply(&mut reader);
            tokio::pin!(incoming);
            let (request, mut reply) = tokio::select! {
                _ = &mut incoming => return Err(BAD.into()),
                Some(call) = calls.recv() => call,
            };
            if reply.is_closed() {
                return Ok(());
            }
            let wait = match request {
                Request::GuiLaunch { wait_ms, .. } => crate::exec::millis(wait_ms),
                _ => Duration::ZERO,
            };
            let exchange = async {
                send(&mut writer, Frame::control(&request).map_err(|_| BAD)?).await?;
                let response = incoming.await?;
                match (request, &response.body) {
                    (Request::GuiLaunch { .. }, Response::GuiLaunchReply { .. })
                    | (Request::ScreenshotRequest { .. }, Response::ScreenshotReply { .. })
                    | (_, Response::ErrorReply { .. }) => Ok(response),
                    _ => Err(io::Error::from(BAD)),
                }
            };
            tokio::select! {
                () = reply.closed() => return Ok(()),
                result = timeout(wait + IO_LIMIT * 2, exchange) => {
                    let _ = reply.send(result??);
                }
            }
        }
    }
}

pub(crate) fn unavailable(state: DesktopState) -> Response {
    let code = match state {
        DesktopState::DesktopLocked => Code::DesktopLocked,
        DesktopState::SecureDesktopActive => Code::SecureDesktopActive,
        _ => Code::Unsupported,
    };
    crate::server::error(code, "interactive desktop unavailable")
}

async fn receive(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Frame> {
    let frame = read_frame(reader).await.map_err(|_| BAD)?;
    if frame.kind != FrameKind::Control || frame.stream_id != 0 {
        return Err(BAD.into());
    }
    Ok(frame)
}

async fn send(writer: &mut (impl AsyncWrite + Unpin), frame: Frame) -> io::Result<()> {
    timeout(IO_LIMIT, write_frame(writer, &frame))
        .await?
        .map_err(|_| BAD.into())
}

pub async fn serve_helper(
    mut io: impl AsyncIo,
    token: &BootToken,
    desktop: impl Desktop,
) -> io::Result<()> {
    let session_id = desktop.session_id();
    timeout(IO_LIMIT, async {
        let encoded = token.encode();
        if let Some(session_id) = session_id {
            io.write_u32(TOKEN_WITH_SESSION_LEN).await?;
            io.write_all(encoded.as_bytes()).await?;
            io.write_all(&session_id.to_be_bytes()).await?;
        } else {
            io.write_u32(TOKEN_HEX_LEN).await?;
            io.write_all(encoded.as_bytes()).await?;
        }
        io.flush().await?;
        if io.read_u8().await? != 1 {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        Ok(())
    })
    .await??;
    let (mut reader, mut writer) = split(io);
    let mut tick = interval(Duration::from_secs(1));
    loop {
        let request = {
            let read = async {
                // Idle is unbounded, a partial command is not.
                let first = [reader.read_u8().await?];
                let frame =
                    timeout(IO_LIMIT, receive(&mut first.as_slice().chain(&mut reader))).await??;
                serde_json::from_slice::<Request>(&frame.payload).map_err(|_| io::Error::from(BAD))
            };
            tokio::pin!(read);
            loop {
                tokio::select! {
                    _ = tick.tick() => probe(&desktop, &mut writer).await?,
                    result = &mut read => break result?,
                }
            }
        };
        if !matches!(
            request,
            Request::GuiLaunch { .. } | Request::ScreenshotRequest { .. }
        ) {
            return Err(BAD.into());
        }
        let action = desktop.handle(request);
        tokio::pin!(action);
        let reply = loop {
            tokio::select! {
                _ = reader.read_u8() => return Err(BAD.into()),
                _ = tick.tick() => probe(&desktop, &mut writer).await?,
                reply = &mut action => break reply,
            }
        };
        if reply.png.len() > MAX_PNG_BYTES {
            return Err(BAD.into());
        }
        send(&mut writer, Frame::control(&reply.body).map_err(|_| BAD)?).await?;
        if matches!(reply.body, Response::ScreenshotReply { .. }) {
            timeout(IO_LIMIT, async {
                writer
                    .write_u32(u32::try_from(reply.png.len()).map_err(|_| BAD)?)
                    .await?;
                writer.write_all(&reply.png).await?;
                writer.flush().await
            })
            .await??;
        }
    }
}

async fn probe(desktop: &impl Desktop, writer: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
    let body = Response::DesktopStateReply {
        state: desktop.probe(),
        detail: None,
        active_user: None,
    };
    send(writer, Frame::control(&body).map_err(|_| BAD)?).await
}
