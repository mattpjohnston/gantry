#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use gantry_guest_agent::{
    AgentServer, ShutdownHook,
    session_broker::{BootToken, Desktop, DesktopReply, SessionBroker, serve_helper},
};
use gantry_guest_protocol::{
    AgentRequest as Request, AgentResponse as Response, DesktopState as State, FrameKind,
    GuestClient, MAX_FRAME_BYTES, PROTOCOL_VERSION, ProtocolErrorCode, ScreenshotFormat, SecretEnv,
    StreamEvent,
};
use std::{collections::BTreeMap, future::pending, io, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time::{sleep, timeout},
};

const LIMIT: Duration = Duration::from_secs(5);
const SCREENSHOT: Request = Request::ScreenshotRequest {
    format: ScreenshotFormat::Png,
};
const WAIT_FOR_DISCONNECT_MS: u64 = 60_000;

struct Power;

#[async_trait]
impl ShutdownHook for Power {
    async fn shutdown(&self, _: bool) -> io::Result<()> {
        Ok(())
    }
}

// A 1x1 grayscale PNG with a tEXt chunk larger than the initial stream window.
fn png() -> Vec<u8> {
    let mut image =
        b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\0\0\0\0:~\x9bU".to_vec();
    image.extend(b"\0\x01\0\x05tEXtNote\0");
    image.resize(image.len() + 65_536, b'a');
    image.extend(b"\xbb\xc0%o\0\0\0\nIDATx\x9cc\xf8\x0f\0\x01\x01\x01\0\xb18\xf6\x14\0\0\0\0IEND\xaeB\x60\x82");
    image
}

struct DesktopStub {
    session_id: Option<u32>,
    state: watch::Receiver<State>,
    launches: mpsc::UnboundedSender<(Request, oneshot::Receiver<()>)>,
}

#[async_trait]
impl Desktop for DesktopStub {
    fn session_id(&self) -> Option<u32> {
        self.session_id
    }

    fn probe(&self) -> State {
        *self.state.borrow()
    }

    async fn handle(&self, request: Request) -> DesktopReply {
        let (body, png) = match request {
            launch @ Request::GuiLaunch { wait_ms, .. } => {
                let (_active, stopped) = oneshot::channel();
                let _ = self.launches.send((launch, stopped));
                if wait_ms == WAIT_FOR_DISCONNECT_MS {
                    pending::<()>().await;
                }
                (
                    Response::GuiLaunchReply {
                        pid: Some(42),
                        launched: true,
                        desktop_state: self.probe(),
                        detail: None,
                    },
                    Vec::new(),
                )
            }
            Request::ScreenshotRequest { .. } => (
                Response::ScreenshotReply {
                    stream_id: 0,
                    width: 1,
                    height: 1,
                    backend: "fixture".into(),
                    desktop_state: self.probe(),
                },
                png(),
            ),
            _ => (
                Response::DesktopStateReply {
                    state: self.probe(),
                    detail: None,
                    active_user: None,
                },
                Vec::new(),
            ),
        };
        DesktopReply { body, png }
    }
}

type BrokerTask = JoinHandle<io::Result<()>>;

fn pipe(broker: &SessionBroker) -> Result<(DuplexStream, BootToken, BrokerTask)> {
    let token = BootToken::generate()?;
    let helper_token = BootToken::parse(token.encode().as_bytes())?;
    let (service, helper) = duplex(4096);
    let broker = broker.clone();
    let task = tokio::spawn(async move { broker.serve(service, &token).await });
    Ok((helper, helper_token, task))
}

async fn write_token(peer: &mut DuplexStream, token: &[u8]) -> Result<()> {
    peer.write_u32(u32::try_from(token.len())?).await?;
    peer.write_all(token).await?;
    Ok(())
}

async fn wait_for_state(host: &GuestClient, expected: State) -> Result<()> {
    timeout(LIMIT, async {
        loop {
            if matches!(
                host.call(Request::DesktopStateQuery, LIMIT).await?.body,
                Response::DesktopStateReply { state, .. } if state == expected
            ) {
                return Ok(());
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await?
}

fn launch(wait_ms: u64) -> Request {
    Request::GuiLaunch {
        argv: vec!["paint.exe".into(), "canvas.png".into()],
        cwd: Some(r"C:\Gantry".into()),
        env: BTreeMap::from([("FIXTURE".into(), "plain".into())]),
        secret_env: SecretEnv(BTreeMap::from([(
            "FIXTURE".into(),
            "fixture-secret".into(),
        )])),
        wait_ms,
    }
}

#[test]
#[cfg(unix)]
fn token_replaces_contents_without_replacing_the_file() -> Result<()> {
    use std::{fs, os::unix::fs::MetadataExt};

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("token");
    fs::write(&path, [b'a'; 256])?;
    let inode = fs::metadata(&path)?.ino();
    let token = BootToken::generate()?;
    token.write_in_place(&path)?;
    let bytes = fs::read(&path)?;
    assert_eq!(fs::metadata(&path)?.ino(), inode);
    assert_eq!(bytes.len(), 64);
    assert!(token.verify(&bytes));
    assert!(BootToken::parse(&bytes)?.verify(&bytes));
    assert!(!format!("{token:?}").contains(&token.encode()));
    assert!(token.write_in_place(&dir.path().join("missing")).is_err());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn rejects_wrong_truncated_and_empty_tokens() -> Result<()> {
    let broker = SessionBroker::new();
    broker.service_ready();
    for (advertised, supplied, error) in [
        (64, 64, io::ErrorKind::PermissionDenied),
        (64, 17, io::ErrorKind::UnexpectedEof),
        (0, 0, io::ErrorKind::InvalidData),
    ] {
        let (mut peer, token, task) = pipe(&broker)?;
        let mut wrong = token.encode().into_bytes();
        wrong[0] = if wrong[0] == b'a' { b'b' } else { b'a' };
        wrong.truncate(supplied);
        assert!(!token.verify(&wrong));
        peer.write_u32(advertised).await?;
        peer.write_all(&wrong).await?;
        peer.shutdown().await?;
        assert!(matches!(timeout(LIMIT, task).await??, Err(e) if e.kind() == error));
        assert_eq!(broker.state(), State::ServiceReady);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn authenticates_before_rejecting_an_oversized_frame() -> Result<()> {
    let broker = SessionBroker::new();
    broker.service_ready();
    let (mut peer, token, task) = pipe(&broker)?;
    write_token(&mut peer, token.encode().as_bytes()).await?;
    assert_eq!(timeout(LIMIT, peer.read_u8()).await??, 1);
    assert_eq!(broker.state(), State::UserLoggedOn);

    peer.write_all(b"GNTR").await?;
    peer.write_all(&[PROTOCOL_VERSION, FrameKind::Control as u8, 0, 0])
        .await?;
    peer.write_u32(0).await?;
    peer.write_u32(u32::try_from(MAX_FRAME_BYTES + 1)?).await?;
    assert!(timeout(LIMIT, task).await??.is_err());
    assert_eq!(broker.state(), State::ServiceReady);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn persistent_host_observes_state_launches_and_streams_screenshots() -> Result<()> {
    let broker = SessionBroker::new();
    let server = AgentServer::new(Power).with_desktop(broker.clone());
    let (host, guest) = duplex(4096);
    let host = GuestClient::new(host);
    let agent = tokio::spawn(async move { server.serve_persistent(guest).await });
    assert!(matches!(
        host.call(Request::Ping, LIMIT).await?.body,
        Response::Ready {
            desktop_state: State::Booting,
            ..
        }
    ));
    broker.service_ready();
    wait_for_state(&host, State::ServiceReady).await?;

    let (helper, token, service) = pipe(&broker)?;
    let (probe, state) = watch::channel(State::DesktopReady);
    let (launches, mut started) = mpsc::unbounded_channel();
    let desktop = DesktopStub {
        session_id: None,
        state,
        launches,
    };
    let helper = tokio::spawn(async move { serve_helper(helper, &token, desktop).await });
    wait_for_state(&host, State::DesktopReady).await?;

    let launch_reply = host.call(launch(37), LIMIT).await?;
    assert!(matches!(
        launch_reply.body,
        Response::GuiLaunchReply {
            pid: Some(42),
            launched: true,
            ..
        }
    ));
    let (forwarded, _) = timeout(LIMIT, started.recv())
        .await?
        .context("launch did not reach helper")?;
    assert_eq!(forwarded, launch(37));

    check_screenshots(&host).await?;
    broker.set_locked(true);
    wait_for_state(&host, State::DesktopLocked).await?;
    for (state, code) in [
        (State::DesktopLocked, ProtocolErrorCode::DesktopLocked),
        (
            State::SecureDesktopActive,
            ProtocolErrorCode::SecureDesktopActive,
        ),
    ] {
        if state == State::SecureDesktopActive {
            probe.send(state)?;
            broker.set_locked(false);
            wait_for_state(&host, state).await?;
        }
        for command in [SCREENSHOT, launch(0)] {
            assert!(matches!(
                host.call(command, LIMIT).await?.body,
                Response::ErrorReply { code: actual, .. } if actual == code
            ));
        }
    }
    probe.send(State::DesktopReady)?;
    wait_for_state(&host, State::DesktopReady).await?;

    let request = {
        let host = host.clone();
        tokio::spawn(async move { host.call(launch(WAIT_FOR_DISCONNECT_MS), LIMIT).await })
    };
    let (_, stopped) = timeout(LIMIT, started.recv())
        .await?
        .context("launch did not start")?;
    request.abort();
    assert!(request.await.is_err_and(|e| e.is_cancelled()));
    drop(host);
    timeout(LIMIT, agent).await???;
    assert!(timeout(LIMIT, stopped).await?.is_err());
    timeout(LIMIT, service).await???;
    let _ = timeout(LIMIT, helper).await??;
    assert_eq!(broker.state(), State::ServiceReady);

    let (mut peer, token, service) = pipe(&broker)?;
    write_token(&mut peer, token.encode().as_bytes()).await?;
    assert_eq!(timeout(LIMIT, peer.read_u8()).await??, 1);
    assert_eq!(broker.state(), State::UserLoggedOn);
    drop(peer);
    let _ = timeout(LIMIT, service).await??;
    assert_eq!(broker.state(), State::ServiceReady);
    Ok(())
}

async fn check_screenshots(host: &GuestClient) -> Result<()> {
    let shot = host.call(SCREENSHOT, LIMIT).await?;
    assert!(matches!(
        shot.body,
        Response::ScreenshotReply { width: 1, height: 1, backend, .. } if backend == "fixture"
    ));
    let mut stream = shot.stream.context("screenshot stream was missing")?;
    let bytes = timeout(LIMIT, async {
        let mut bytes = Vec::new();
        loop {
            match stream.output.recv().await? {
                StreamEvent::Data(frame) => {
                    assert_eq!(frame.kind, FrameKind::CopyData);
                    bytes.extend(frame.payload);
                }
                StreamEvent::Closed => return Ok(bytes),
                StreamEvent::Finished(body) => bail!("screenshot ended with {body:?}"),
            }
        }
    })
    .await??;
    assert!(bytes == png(), "screenshot bytes changed");
    drop(stream);

    let shot = host.call(SCREENSHOT, LIMIT).await?;
    let stalled = shot.stream.context("screenshot stream was missing")?;
    assert!(matches!(
        stalled.input.cancel(LIMIT).await?.body,
        Response::ErrorReply {
            code: ProtocolErrorCode::Internal,
            ..
        }
    ));
    drop(stalled);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn rejects_unexpected_handshake_lengths_and_truncated_session_id() -> Result<()> {
    let broker = SessionBroker::new();
    broker.service_ready();

    for advertised in [65_u32, 67_u32] {
        let (mut peer, token, task) = pipe(&broker)?;
        peer.write_u32(advertised).await?;
        peer.write_all(token.encode().as_bytes()).await?;
        peer.shutdown().await?;
        assert!(matches!(
            timeout(LIMIT, task).await??,
            Err(e) if e.kind() == io::ErrorKind::InvalidData
        ));
        assert_eq!(broker.state(), State::ServiceReady);
        assert_eq!(broker.active_session(), None);
    }

    // 68-byte handshake still checks token in constant time before trusting session ID.
    let (mut peer, token, task) = pipe(&broker)?;
    let mut wrong = token.encode().into_bytes();
    wrong[0] = if wrong[0] == b'a' { b'b' } else { b'a' };
    peer.write_u32(68).await?;
    peer.write_all(&wrong).await?;
    peer.write_all(&1_u32.to_be_bytes()).await?;
    peer.shutdown().await?;
    assert!(matches!(
        timeout(LIMIT, task).await??,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied
    ));
    assert_eq!(broker.active_session(), None);

    // 68-byte handshake with valid token but truncated session ID fails cleanly.
    let (mut peer, token, task) = pipe(&broker)?;
    peer.write_u32(68).await?;
    peer.write_all(token.encode().as_bytes()).await?;
    peer.write_all(&[0, 1]).await?;
    peer.shutdown().await?;
    assert!(matches!(
        timeout(LIMIT, task).await??,
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof
    ));
    assert_eq!(broker.active_session(), None);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn session_scoped_lock_and_disconnect_isolate_sessions() -> Result<()> {
    let broker = SessionBroker::new();
    broker.service_ready();
    let server = AgentServer::new(Power).with_desktop(broker.clone());
    let (host, guest) = duplex(4096);
    let host = GuestClient::new(host);
    let agent = tokio::spawn(async move { server.serve_persistent(guest).await });

    // Pre-connect lock on Session 2 must not lock Session 1 when Session 1 connects.
    broker.set_locked_for_session(2, true);
    let (helper_io, token, service) = pipe(&broker)?;
    let (_probe, state) = watch::channel(State::DesktopReady);
    let (launches, _started) = mpsc::unbounded_channel();
    let desktop = DesktopStub {
        session_id: Some(1),
        state,
        launches,
    };
    let helper = tokio::spawn(async move { serve_helper(helper_io, &token, desktop).await });
    wait_for_state(&host, State::DesktopReady).await?;
    assert_eq!(broker.active_session(), Some(1));

    // Lock and disconnect events targeting Session 2 must not disturb Session 1.
    broker.set_locked_for_session(2, true);
    broker.disconnect_session(2);
    sleep(Duration::from_millis(1200)).await;
    assert_eq!(broker.active_session(), Some(1));
    assert_eq!(broker.state(), State::DesktopReady);

    // Lock targeting Session 1 overrides helper probes until Session 1 unlocks.
    broker.set_locked_for_session(1, true);
    wait_for_state(&host, State::DesktopLocked).await?;
    sleep(Duration::from_millis(1500)).await;
    assert_eq!(broker.state(), State::DesktopLocked);

    broker.set_locked_for_session(1, false);
    wait_for_state(&host, State::DesktopReady).await?;

    // Global lock still overrides a session-specific unlock until global unlock arrives.
    broker.set_locked(true);
    wait_for_state(&host, State::DesktopLocked).await?;
    broker.set_locked_for_session(1, false);
    sleep(Duration::from_millis(1500)).await;
    assert_eq!(broker.state(), State::DesktopLocked);
    broker.set_locked(false);
    wait_for_state(&host, State::DesktopReady).await?;

    // Disconnect targeting Session 1 tears down Session 1 cleanly.
    broker.disconnect_session(1);
    timeout(LIMIT, service).await???;
    let _ = timeout(LIMIT, helper).await??;
    assert_eq!(broker.active_session(), None);
    assert_eq!(broker.state(), State::ServiceReady);

    // Pre-connect lock on Session 1 starts Session 1 locked on connect.
    broker.set_locked_for_session(1, true);
    let (helper_io, token, service) = pipe(&broker)?;
    let (_probe, state) = watch::channel(State::DesktopReady);
    let (launches, _started) = mpsc::unbounded_channel();
    let desktop = DesktopStub {
        session_id: Some(1),
        state,
        launches,
    };
    let helper = tokio::spawn(async move { serve_helper(helper_io, &token, desktop).await });
    timeout(LIMIT, async {
        while broker.active_session() != Some(1) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    sleep(Duration::from_millis(1500)).await;
    assert_eq!(broker.state(), State::DesktopLocked);

    broker.set_locked_for_session(1, false);
    wait_for_state(&host, State::DesktopReady).await?;

    broker.disconnect_session(1);
    timeout(LIMIT, service).await???;
    let _ = timeout(LIMIT, helper).await??;
    assert_eq!(broker.active_session(), None);
    assert_eq!(broker.state(), State::ServiceReady);

    drop(host);
    timeout(LIMIT, agent).await???;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn inferred_locks_and_lingering_logon_ui_unlocks_recover_and_legacy_helpers_follow_console()
-> Result<()> {
    use gantry_guest_agent::windows_command::{SessionChangeAction, filter_session_change};

    const LOCK: u32 = 7;
    const UNLOCK: u32 = 8;

    let broker = SessionBroker::new();
    broker.service_ready();
    let server = AgentServer::new(Power).with_desktop(broker.clone());
    let (host, guest) = duplex(4096);
    let host = GuestClient::new(host);
    let agent = tokio::spawn(async move { server.serve_persistent(guest).await });

    // 1. Pre-console global lock followed by session-scoped unlock clears the global lock.
    assert_eq!(
        filter_session_change(LOCK, None, None, None),
        SessionChangeAction::Lock {
            session_id: None,
            authoritative: false,
        }
    );
    broker.set_inferred_locked_for_session(None);

    let (helper_io, token, service) = pipe(&broker)?;
    let (_probe, state) = watch::channel(State::DesktopReady);
    let (launches, _started) = mpsc::unbounded_channel();
    let desktop = DesktopStub {
        session_id: Some(1),
        state,
        launches,
    };
    let helper = tokio::spawn(async move { serve_helper(helper_io, &token, desktop).await });
    timeout(LIMIT, async {
        while broker.active_session() != Some(1) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    // Inferred lock clears on the helper's fresh DesktopReady probe.
    wait_for_state(&host, State::DesktopReady).await?;

    // 2. Authoritative global lock followed by session-scoped SCM unlock clears global lock too.
    broker.set_locked(true);
    wait_for_state(&host, State::DesktopLocked).await?;
    sleep(Duration::from_millis(1500)).await;
    assert_eq!(broker.state(), State::DesktopLocked);

    let lingering = [(1, "LogonUI.exe")];
    let SessionChangeAction::Unlock { session_id } =
        filter_session_change(UNLOCK, Some(1), Some(1), Some(&lingering))
    else {
        bail!("expected Unlock even while LogonUI.exe lingers");
    };
    assert_eq!(session_id, Some(1));
    broker.unlock_from_scm(session_id);
    wait_for_state(&host, State::DesktopReady).await?;

    // 3. Inferred session lock fails closed immediately, then clears on next DesktopReady probe.
    let SessionChangeAction::Lock {
        session_id,
        authoritative,
    } = filter_session_change(LOCK, Some(1), Some(1), None)
    else {
        bail!("expected inferred Lock when WTS snapshot is missing");
    };
    assert_eq!((session_id, authoritative), (Some(1), false));
    broker.set_inferred_locked_for_session(session_id);
    assert_eq!(broker.state(), State::DesktopLocked);
    wait_for_state(&host, State::DesktopReady).await?;

    // 4. Authoritative session lock does NOT clear on DesktopReady probes, and does NOT downgrade.
    broker.set_locked_for_session(1, true);
    broker.set_inferred_locked_for_session(Some(1));
    wait_for_state(&host, State::DesktopLocked).await?;
    sleep(Duration::from_millis(1500)).await;
    assert_eq!(broker.state(), State::DesktopLocked);
    broker.unlock_from_scm(Some(1));
    wait_for_state(&host, State::DesktopReady).await?;

    broker.disconnect_session(1);
    timeout(LIMIT, service).await???;
    let _ = timeout(LIMIT, helper).await??;
    assert_eq!(broker.state(), State::ServiceReady);

    // 5. Legacy 64-byte helper (session_id == None) still receives console-targeted lock/unlock/disconnect.
    let (legacy_io, token, legacy_service) = pipe(&broker)?;
    let (_probe, state) = watch::channel(State::DesktopReady);
    let (launches, _started) = mpsc::unbounded_channel();
    let legacy = DesktopStub {
        session_id: None,
        state,
        launches,
    };
    let legacy_helper = tokio::spawn(async move { serve_helper(legacy_io, &token, legacy).await });
    wait_for_state(&host, State::DesktopReady).await?;
    assert_eq!(broker.active_session(), None);

    broker.set_locked_for_session(1, true);
    wait_for_state(&host, State::DesktopLocked).await?;
    broker.unlock_from_scm(Some(1));
    wait_for_state(&host, State::DesktopReady).await?;
    broker.disconnect_session(1);
    timeout(LIMIT, legacy_service).await???;
    let _ = timeout(LIMIT, legacy_helper).await??;
    assert_eq!(broker.state(), State::ServiceReady);

    drop(host);
    timeout(LIMIT, agent).await???;
    Ok(())
}
