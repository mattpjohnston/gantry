#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail};
use gantry_guest_agent::{AgentServer, PARTIAL_FRAME_TIMEOUT, ShutdownHook};
use gantry_guest_protocol::{
    AgentRequest as Request, AgentResponse as Response, DesktopState, ExecHandle, ExecSession,
    Frame, FrameKind, GuestClient, PROTOCOL_VERSION, ProtocolError, ProtocolErrorCode,
    RECEIVE_WINDOW, RpcRequest, RpcResponse, ScreenshotFormat, SecretEnv, StreamEvent, StreamInput,
    StreamOutput, UnixSocketTransport, read_frame, write_frame,
};
use rustix::fs::{CWD, Mode, RenameFlags, mkfifoat, renameat_with};
use std::{
    collections::BTreeMap,
    fs, io,
    net::Ipv4Addr,
    os::unix::fs::symlink,
    path::Path,
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, UNIX_EPOCH},
};
use tar::{Archive, Builder, EntryType, Header};
use tempfile::{TempDir, tempdir};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex},
    net::{TcpListener, UnixStream},
    process::{Child, Command},
    sync::{Semaphore, mpsc},
    time::{sleep, timeout},
};

const AGENT: &str = env!("CARGO_BIN_EXE_gantry-guest-agent");
const LIMIT: Duration = Duration::from_secs(5);
const CHILD_SCRIPT: &str = "sleep 60 & child=$!; printf '%s\n' \"$child\"; wait \"$child\"";
const CANARY: &str = "gantry-fixture-secret";

struct Agent {
    dir: TempDir,
    process: Child,
}

impl Agent {
    fn start() -> Result<Self> {
        let mut command = Command::new(AGENT);
        command.env_remove("DISPLAY").env_remove("WAYLAND_DISPLAY");
        Self::launch(command)
    }

    fn launch(mut command: Command) -> Result<Self> {
        let dir = tempdir()?;
        let process = command
            .args(["--transport", "unix", "--socket"])
            .arg(dir.path().join("agent.sock"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(fs::File::create(dir.path().join("agent.stderr"))?)
            .kill_on_drop(true)
            .spawn()?;
        Ok(Self { dir, process })
    }

    async fn connect(&self) -> Result<GuestClient> {
        use gantry_guest_protocol::GuestTransport;
        let socket_path = self.dir.path().join("agent.sock");
        let transport = UnixSocketTransport {
            socket_path,
            timeout: LIMIT,
        };
        Ok(GuestClient::new(transport.connect().await?))
    }
}

fn shell(script: &str, timeout_ms: u64) -> Request {
    Request::ExecStart {
        argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
        cwd: None,
        env: BTreeMap::new(),
        secret_env: SecretEnv::default(),
        timeout_ms,
        session: ExecSession::Headless,
        max_output_bytes: 1024 * 1024,
    }
}

async fn open(client: &GuestClient, request: Request) -> Result<(Response, ExecHandle)> {
    let reply = client.call(request, LIMIT).await?;
    let handle = reply
        .stream
        .with_context(|| format!("stream did not open: {:?}", reply.body))?;
    Ok((reply.body, handle))
}

async fn send_all(input: &mut StreamInput, mut bytes: &[u8]) -> Result<()> {
    while !bytes.is_empty() {
        let sent = input.send(bytes).await?;
        anyhow::ensure!(sent > 0, "stream stopped sending before all input was sent");
        bytes = &bytes[sent..];
    }
    Ok(())
}

async fn drain_exec(output: &mut StreamOutput) -> Result<(Vec<u8>, Vec<u8>, Response)> {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    loop {
        match output.recv().await? {
            StreamEvent::Data(frame) if frame.kind == FrameKind::ExecStdout => {
                stdout.extend(frame.payload);
            }
            StreamEvent::Data(frame) if frame.kind == FrameKind::ExecStderr => {
                stderr.extend(frame.payload);
            }
            StreamEvent::Finished(status) => return Ok((stdout, stderr, status)),
            other => bail!("unexpected exec event: {other:?}"),
        }
    }
}

#[tokio::test]
async fn ping_replies_on_two_connections_and_headless_features_report_their_state() -> Result<()> {
    let agent = Agent::start()?;
    let first = agent.connect().await?;
    let ping = first.call(Request::Ping, LIMIT).await?;
    assert!(matches!(
        ping.body,
        Response::Ready {
            protocol_version: PROTOCOL_VERSION,
            ref os,
            ref arch,
            ref agent_version,
            desktop_state: DesktopState::ServiceReady,
            ..
        } if os == "linux" && arch == std::env::consts::ARCH && !agent_version.is_empty()
    ));

    let second = agent.connect().await?;
    assert!(matches!(
        second.call(Request::Ping, LIMIT).await?.body,
        Response::Ready { .. }
    ));
    assert!(matches!(
        second.call(Request::DesktopStateQuery, LIMIT).await?.body,
        Response::DesktopStateReply {
            state: DesktopState::ServiceReady,
            ..
        }
    ));
    let screenshot = second
        .call(
            Request::ScreenshotRequest {
                format: ScreenshotFormat::Png,
            },
            LIMIT,
        )
        .await?;
    assert!(matches!(
        screenshot.body,
        Response::ErrorReply {
            code: ProtocolErrorCode::Unsupported,
            ..
        }
    ));
    assert!(screenshot.stream.is_none());

    let launch = second
        .call(
            Request::GuiLaunch {
                argv: vec!["/bin/true".into()],
                cwd: None,
                env: BTreeMap::new(),
                secret_env: SecretEnv::default(),
                wait_ms: 0,
            },
            LIMIT,
        )
        .await?;
    assert!(matches!(
        launch.body,
        Response::GuiLaunchReply {
            launched: false,
            pid: None,
            desktop_state: DesktopState::ServiceReady,
            detail: Some(ref detail),
        } if !detail.is_empty()
    ));
    let mut request = shell("true", 1_000);
    if let Request::ExecStart { session, .. } = &mut request {
        *session = ExecSession::Interactive;
    }
    let interactive = second.call(request, LIMIT).await?;
    assert!(interactive.stream.is_none());
    assert!(matches!(
        interactive.body,
        Response::ErrorReply {
            code: ProtocolErrorCode::Unsupported,
            ..
        }
    ));
    drop(first);
    Ok(())
}

fn gui(script: &str, wait_ms: u64) -> Request {
    Request::GuiLaunch {
        argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
        cwd: None,
        env: BTreeMap::new(),
        secret_env: SecretEnv::default(),
        wait_ms,
    }
}

#[tokio::test]
async fn desktop_runs_interactive_exec_and_gui_launch_honours_wait_ms() -> Result<()> {
    let mut command = Command::new(AGENT);
    command.env("DISPLAY", ":fixture");
    let agent = Agent::launch(command)?;
    let client = agent.connect().await?;
    let mut request = shell("printf %s \"$DISPLAY\"", 4_000);
    if let Request::ExecStart { session, .. } = &mut request {
        *session = ExecSession::Interactive;
    }
    let (_, mut handle) = open(&client, request).await?;
    let (stdout, _, _) = timeout(LIMIT, drain_exec(&mut handle.output)).await??;
    assert_eq!(stdout, b":fixture");

    let start = Instant::now();
    let (launched, pinged) = tokio::try_join!(
        async {
            let reply = client.call(gui("exec sleep 2", 600), LIMIT).await?;
            Ok::<_, ProtocolError>((reply.body, start.elapsed()))
        },
        async {
            client.call(Request::Ping, LIMIT).await?;
            Ok(start.elapsed())
        }
    )?;
    assert!(matches!(
        launched.0,
        Response::GuiLaunchReply {
            launched: true,
            pid: Some(_),
            desktop_state: DesktopState::DesktopReady,
            detail: None,
        }
    ));
    assert!(launched.1 >= Duration::from_millis(600));
    assert!(pinged < launched.1, "wait_ms held up an unrelated request");

    // The program gets its secrets, and the reply does not repeat them.
    let secret = agent.dir.path().join("gui-secret");
    let script = format!(
        "printf %s \"$GANTRY_CANARY\" > '{}'; exit 3",
        secret.display()
    );
    let mut request = gui(&script, 60_000);
    if let Request::GuiLaunch {
        env, secret_env, ..
    } = &mut request
    {
        env.insert("GANTRY_CANARY".into(), "plain".into());
        secret_env.0.insert("GANTRY_CANARY".into(), CANARY.into());
    }
    let reply = client.call(request, LIMIT).await?;
    assert_eq!(fs::read_to_string(secret)?, CANARY);
    assert!(!format!("{:?}", reply.body).contains(CANARY));
    assert!(!fs::read_to_string(agent.dir.path().join("agent.stderr"))?.contains(CANARY));

    // A failing program answers early instead of sitting out the whole wait.
    let failed = client.call(gui("exit 3", 60_000), LIMIT).await?;
    assert!(matches!(
        failed.body,
        Response::GuiLaunchReply {
            launched: false,
            pid: None,
            detail: Some(_),
            ..
        }
    ));
    Ok(())
}

#[tokio::test]
async fn exec_streams_binary_stdin_and_both_outputs_until_eof() -> Result<()> {
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    let mut request = shell(
        "printf %s \"$GANTRY_CANARY\" > secret; printf %s \"$GREETING\"; \
         cat; printf 'eof'; printf 'stderr' >&2; exit 7",
        4_000,
    );
    if let Request::ExecStart {
        cwd,
        env,
        secret_env,
        ..
    } = &mut request
    {
        *cwd = Some(agent.dir.path().to_string_lossy().into_owned());
        env.insert("GREETING".into(), "stdout".into());
        secret_env.0.insert("GANTRY_CANARY".into(), CANARY.into());
    }
    let (
        Response::ExecStarted { stream_id, .. },
        ExecHandle {
            mut input,
            mut output,
        },
    ) = open(&client, request).await?
    else {
        bail!("expected ExecStarted");
    };
    let bytes = [0, 0xff, 0x41, 0x0a].repeat(RECEIVE_WINDOW as usize);
    let ((), (stdout, stderr, exit)) = timeout(LIMIT, async {
        tokio::try_join!(
            async {
                send_all(&mut input, &bytes).await?;
                input.close().await?;
                Ok::<_, anyhow::Error>(())
            },
            drain_exec(&mut output)
        )
    })
    .await??;
    assert_eq!(stdout, [b"stdout", bytes.as_slice(), b"eof"].concat());
    assert_eq!(stderr, b"stderr");
    assert_eq!(
        exit,
        Response::ExecExit {
            stream_id,
            code: Some(7),
            signal: None,
            timed_out: false,
            truncated: false,
        }
    );
    assert_eq!(
        fs::read(agent.dir.path().join("secret"))?,
        CANARY.as_bytes()
    );
    let mut request = shell("", 1_000);
    if let Request::ExecStart {
        argv, secret_env, ..
    } = &mut request
    {
        *argv = vec![
            agent
                .dir
                .path()
                .join("missing")
                .to_string_lossy()
                .into_owned(),
        ];
        secret_env.0.insert("GANTRY_CANARY".into(), CANARY.into());
    }
    let (_, mut missing) = open(&client, request).await?;
    let StreamEvent::Finished(Response::ErrorReply { message, .. }) =
        timeout(LIMIT, missing.output.recv()).await??
    else {
        bail!("starting a missing executable did not fail");
    };
    assert!(!message.contains(CANARY));
    assert!(!fs::read_to_string(agent.dir.path().join("agent.stderr"))?.contains(CANARY));
    Ok(())
}

#[tokio::test]
async fn dropping_exec_input_early_ends_stdin_and_keeps_the_output() -> Result<()> {
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    let (_, mut handle) = open(&client, shell("cat; printf eof; exit 7", 30_000)).await?;
    send_all(&mut handle.input, b"data ").await?;
    drop(handle.input);
    let (stdout, _, status) = timeout(LIMIT, drain_exec(&mut handle.output)).await??;
    assert_eq!(stdout, b"data eof");
    assert!(matches!(status, Response::ExecExit { code: Some(7), .. }));
    Ok(())
}

#[tokio::test]
async fn exec_truncates_combined_output_and_drains_child_pipes() -> Result<()> {
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    let mut request = shell(
        "printf 'out'; printf 'err' >&2; head -c 262144 /dev/zero; \
         head -c 262144 /dev/zero >&2",
        4_000,
    );
    if let Request::ExecStart {
        max_output_bytes, ..
    } = &mut request
    {
        *max_output_bytes = 100;
    }
    let (_, mut handle) = open(&client, request).await?;
    let (stdout, stderr, status) = timeout(LIMIT, drain_exec(&mut handle.output)).await??;
    assert_eq!(stdout.len() + stderr.len(), 100);
    assert!(matches!(
        status,
        Response::ExecExit {
            code: Some(0),
            timed_out: false,
            truncated: true,
            ..
        }
    ));
    Ok(())
}

async fn read_pid(output: &mut StreamOutput) -> Result<u32> {
    let mut line = Vec::new();
    loop {
        let StreamEvent::Data(frame) = output.recv().await? else {
            bail!("exec ended before reporting grandchild PID");
        };
        assert_eq!(frame.kind, FrameKind::ExecStdout);
        line.extend(frame.payload);
        if line.ends_with(b"\n") {
            return Ok(std::str::from_utf8(&line)?.trim().parse()?);
        }
    }
}

async fn wait_until_dead(pid: u32) -> Result<()> {
    let path = format!("/proc/{pid}/stat");
    timeout(LIMIT, async {
        loop {
            match fs::read_to_string(&path) {
                // ESRCH: it was reaped between the open and the read.
                Err(error)
                    if error.kind() == io::ErrorKind::NotFound
                        || error.raw_os_error() == Some(3) =>
                {
                    return Ok(());
                }
                Err(error) => return Err(error),
                Ok(stat) => {
                    // Linux may briefly retain an exited process before PID 1 reaps it.
                    if stat
                        .rsplit_once(") ")
                        .is_some_and(|(_, rest)| rest.starts_with('Z') || rest.starts_with('X'))
                    {
                        return Ok(());
                    }
                }
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .with_context(|| format!("grandchild {pid} was still alive"))??;
    Ok(())
}

#[tokio::test]
async fn timeout_and_cancel_kill_the_grandchild_process() -> Result<()> {
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    for timed_out in [true, false] {
        let timeout_ms = if timed_out { 1_000 } else { 30_000 };
        let (_, mut handle) = open(&client, shell(CHILD_SCRIPT, timeout_ms)).await?;
        let grandchild = timeout(LIMIT, read_pid(&mut handle.output)).await??;
        if !timed_out {
            let cancel = handle.input.cancel(LIMIT).await?;
            assert!(!matches!(cancel.body, Response::ErrorReply { .. }));
        }
        let (_, _, status) = timeout(LIMIT, drain_exec(&mut handle.output)).await??;
        assert!(matches!(
            status,
            Response::ExecExit {
                code: None,
                signal: Some(_),
                timed_out: actual,
                ..
            } if actual == timed_out
        ));
        wait_until_dead(grandchild).await?;
    }
    Ok(())
}

#[tokio::test]
async fn exec_finishes_while_a_child_with_redirected_output_keeps_running() -> Result<()> {
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    let script = "sleep 60 </dev/null >/dev/null 2>&1 & echo $!";
    let (_, mut handle) = open(&client, shell(script, 4_000)).await?;
    let (stdout, _, status) = timeout(LIMIT, drain_exec(&mut handle.output)).await??;
    assert!(matches!(status, Response::ExecExit { code: Some(0), .. }));
    let pid = std::str::from_utf8(&stdout)?.trim().parse()?;
    // Only a live process accepts the signal that makes this exec succeed.
    let (_, mut kill) = open(&client, shell(&format!("kill -9 {pid}"), 4_000)).await?;
    let (_, _, status) = timeout(LIMIT, drain_exec(&mut kill.output)).await??;
    assert!(matches!(status, Response::ExecExit { code: Some(0), .. }));
    wait_until_dead(pid).await
}

fn member(kind: EntryType, path: &str, data: &[u8]) -> Result<Vec<u8>> {
    let mut header = Header::new_gnu();
    header.set_entry_type(kind);
    header.set_mode(0o644);
    header.set_size(u64::try_from(data.len())?);
    header.as_mut_bytes()[..path.len()].copy_from_slice(path.as_bytes());
    header.set_cksum();
    let mut bytes = header.as_bytes().to_vec();
    bytes.extend(data);
    bytes.resize(bytes.len().next_multiple_of(512), 0);
    Ok(bytes)
}

fn archive_of(members: &[Vec<u8>]) -> Vec<u8> {
    [members.concat(), vec![0; 1024]].concat()
}

fn file_archive(path: &str, data: &[u8]) -> Result<Vec<u8>> {
    // The builder's path helper rejects invalid paths before the agent can see them.
    Ok(archive_of(&[member(EntryType::Regular, path, data)?]))
}

fn escaping_link_archive() -> Result<Vec<u8>> {
    let mut archive = Builder::new(Vec::new());
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Symlink);
    header.set_mode(0o777);
    header.set_size(0);
    archive.append_link(&mut header, "link", "../escape")?;
    Ok(archive.into_inner()?)
}

async fn copy_in(
    client: &GuestClient,
    destination: &Path,
    bytes: &[u8],
    explicit_done: bool,
) -> Result<Response> {
    let size = u64::try_from(bytes.len())?;
    let (Response::CopyAccepted { stream_id, .. }, mut handle) = open(
        client,
        Request::CopyInStart {
            dest_path: destination.to_string_lossy().into_owned(),
            max_bytes: size,
        },
    )
    .await?
    else {
        bail!("expected CopyAccepted");
    };
    send_all(&mut handle.input, bytes).await?;
    if explicit_done {
        let reply = client
            .call(
                Request::CopyDone {
                    stream_id,
                    bytes_transferred: size,
                },
                LIMIT,
            )
            .await?;
        assert_eq!(
            reply.body,
            Response::CopyDone {
                stream_id,
                bytes_transferred: size,
            }
        );
    } else {
        handle.input.close().await?;
    }
    let StreamEvent::Finished(response) = handle.output.recv().await? else {
        bail!("expected terminal CopyIn reply");
    };
    Ok(response)
}

#[tokio::test]
async fn copy_round_trip_crosses_window_and_copy_out_skips_escaping_symlink() -> Result<()> {
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    let destination = agent.dir.path().join("tree");
    fs::create_dir(&destination)?;
    let bytes = vec![0x42; RECEIVE_WINDOW as usize * 2];
    let archive = file_archive("dir/payload", &bytes)?;
    assert!(matches!(
        timeout(LIMIT, copy_in(&client, &destination, &archive, true)).await??,
        Response::CopyDone { bytes_transferred, .. } if bytes_transferred == u64::try_from(archive.len())?
    ));
    assert_eq!(fs::read(destination.join("dir/payload"))?, bytes);
    fs::write(agent.dir.path().join("outside"), b"do not export")?;
    symlink("../outside", destination.join("escape"))?;
    let modified = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    fs::File::open(destination.join("dir/payload"))?.set_modified(modified)?;

    let mut handle = copy_out(&client, &destination).await?;
    let exported = timeout(LIMIT, async {
        let mut exported = Vec::new();
        loop {
            match handle.output.recv().await? {
                StreamEvent::Data(frame) if frame.kind == FrameKind::CopyData => {
                    exported.extend(frame.payload);
                }
                StreamEvent::Finished(Response::CopyDone {
                    bytes_transferred, ..
                }) => {
                    assert_eq!(bytes_transferred, u64::try_from(exported.len())?);
                    return Ok(exported);
                }
                other => bail!("unexpected CopyOut event: {other:?}"),
            }
        }
    })
    .await??;
    let mut archive = Archive::new(exported.as_slice());
    let mut files = 0;
    for entry in archive.entries()? {
        let mut entry = entry?;
        assert_ne!(entry.path()?.file_name(), Some("escape".as_ref()));
        if entry.header().entry_type().is_file() {
            assert_eq!(entry.path()?.as_ref(), Path::new("dir/payload"));
            assert_eq!(entry.header().mtime()?, 1_700_000_000);
            let mut data = Vec::new();
            io::Read::read_to_end(&mut entry, &mut data)?;
            assert_eq!(data, bytes);
            files += 1;
        }
    }
    assert_eq!(files, 1);
    Ok(())
}

async fn copy_out(client: &GuestClient, src: &Path) -> Result<ExecHandle> {
    let (_, handle) = open(
        client,
        Request::CopyOutStart {
            src_path: src.to_string_lossy().into_owned(),
            max_bytes: 1024 * 1024,
        },
    )
    .await?;
    Ok(handle)
}

#[tokio::test]
async fn copy_rejects_symlink_roots_with_or_without_trailing_components() -> Result<()> {
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    let base = agent.dir.path();
    let outside = base.join("outside");
    fs::create_dir(&outside)?;
    fs::write(outside.join("secret"), b"private")?;
    symlink("outside", base.join("link"))?;
    symlink("outside/secret", base.join("file-link"))?;
    let archive = file_archive("payload", b"blocked")?;
    for name in ["link", "link/", "link/."] {
        let response =
            timeout(LIMIT, copy_in(&client, &base.join(name), &archive, false)).await??;
        assert!(matches!(response, Response::ErrorReply { .. }), "{name}");
        assert!(!outside.join("payload").exists());
    }
    for name in ["link", "link/", "link/.", "link/secret", "file-link"] {
        let mut handle = copy_out(&client, &base.join(name)).await?;
        assert!(
            matches!(
                timeout(LIMIT, handle.output.recv()).await??,
                StreamEvent::Finished(Response::ErrorReply { .. })
            ),
            "{name}"
        );
    }
    let mut handle = copy_out(&client, &outside.join("secret")).await?;
    assert!(matches!(
        timeout(LIMIT, handle.output.recv()).await??,
        StreamEvent::Data(frame) if frame.kind == FrameKind::CopyData
    ));
    Ok(())
}

#[tokio::test]
async fn copy_in_rejects_parent_paths_and_escaping_symlinks_with_terminal_error() -> Result<()> {
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    let destination = agent.dir.path().join("inner/staging");
    fs::create_dir_all(&destination)?;
    symlink("..", destination.join("existing"))?;
    for archive in [
        file_archive("../../escape", b"blocked")?,
        file_archive(
            &agent.dir.path().join("escape").to_string_lossy(),
            b"blocked",
        )?,
        file_archive("existing/outside", b"blocked")?,
        escaping_link_archive()?,
    ] {
        assert!(matches!(
            timeout(LIMIT, copy_in(&client, &destination, &archive, false)).await??,
            Response::ErrorReply { .. }
        ));
        assert!(fs::symlink_metadata(destination.join("link")).is_err());
        assert!(!agent.dir.path().join("escape").exists());
    }
    assert!(!agent.dir.path().join("inner/outside").exists());
    assert!(matches!(
        client.call(Request::Ping, LIMIT).await?.body,
        Response::Ready { .. }
    ));
    Ok(())
}

#[tokio::test]
async fn failed_copy_in_leaves_nothing_behind_and_can_be_retried() -> Result<()> {
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    let fresh = agent.dir.path().join("new/deep");
    let one = member(EntryType::Regular, "a/one", b"1")?;
    let twice = archive_of(&[one.clone(), one.clone()]);
    assert!(matches!(
        timeout(LIMIT, copy_in(&client, &fresh, &twice, false)).await??,
        Response::ErrorReply { .. }
    ));
    assert!(!agent.dir.path().join("new").exists());

    let existing = agent.dir.path().join("existing");
    fs::create_dir_all(existing.join("a"))?;
    fs::write(existing.join("keep"), b"original")?;
    let archive = archive_of(&[
        one,
        member(EntryType::Directory, "b/c/", b"")?,
        member(EntryType::Regular, "b/two", b"2")?,
        member(EntryType::Regular, "keep", b"replacement")?,
    ]);
    assert!(matches!(
        timeout(LIMIT, copy_in(&client, &existing, &archive, false)).await??,
        Response::ErrorReply { .. }
    ));
    assert_eq!(fs::read(existing.join("keep"))?, b"original");
    assert_eq!(fs::read_dir(existing.join("a"))?.count(), 0);
    assert!(!existing.join("b").exists());

    fs::remove_file(existing.join("keep"))?;
    assert!(matches!(
        timeout(LIMIT, copy_in(&client, &existing, &archive, false)).await??,
        Response::CopyDone { .. }
    ));
    assert_eq!(fs::read(existing.join("a/one"))?, b"1");
    assert_eq!(fs::read(existing.join("b/two"))?, b"2");
    assert!(existing.join("b/c").is_dir());
    Ok(())
}

#[tokio::test]
async fn cancelled_copy_in_is_gone_before_the_cancel_is_answered() -> Result<()> {
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    let destination = agent.dir.path().join("many");
    let files = (0..3000)
        .map(|n| member(EntryType::Regular, &format!("{n}/file"), b"data"))
        .collect::<Result<Vec<_>>>()?;
    let archive = archive_of(&files);
    let (_, mut handle) = open(
        &client,
        Request::CopyInStart {
            dest_path: destination.to_string_lossy().into_owned(),
            max_bytes: u64::try_from(archive.len())?,
        },
    )
    .await?;
    send_all(&mut handle.input, &archive).await?;
    handle.input.close().await?;
    timeout(LIMIT, async {
        while !destination.exists() {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await?;
    // The copy may win the race. It must then report success with every file.
    match handle.input.cancel(LIMIT).await?.body {
        Response::CopyDone { .. } => assert!(destination.join("2999/file").exists()),
        Response::ErrorReply { code, .. } => {
            assert!(
                code == ProtocolErrorCode::NotFound || !destination.exists(),
                "cancel was answered before rollback finished"
            );
        }
        other => bail!("unexpected cancel reply: {other:?}"),
    }
    Ok(())
}

fn peak_memory(pid: u32) -> Result<usize> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    let line = status.lines().find_map(|l| l.strip_prefix("VmHWM:"));
    let kib = line.and_then(|l| l.trim().strip_suffix(" kB"));
    Ok(kib.context("no VmHWM")?.parse::<usize>()? * 1024)
}

#[tokio::test]
async fn copy_in_rejects_huge_or_hidden_extension_headers_without_buffering_them() -> Result<()> {
    const HUGE: usize = 32 * 1024 * 1024;
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    let destination = agent.dir.path().join("tree");
    let payload = member(EntryType::Regular, "payload", b"data")?;
    let accepted = "long/".repeat(60) + "name";
    let name = member(EntryType::GNULongName, "././@LongLink", accepted.as_bytes())?;
    assert!(matches!(
        timeout(
            LIMIT,
            copy_in(
                &client,
                &destination,
                &archive_of(&[name, payload.clone()]),
                false
            )
        )
        .await??,
        Response::CopyDone { .. }
    ));
    assert_eq!(fs::read(destination.join(accepted))?, b"data");
    fs::remove_dir_all(&destination)?;

    let pid = agent.process.id().context("agent exited")?;
    let before = peak_memory(pid)?;
    let huge = member(EntryType::GNULongName, "././@LongLink", &vec![b'a'; HUGE])?;
    // This size record tells the tar crate to skip less than a raw header scan
    // would, so the huge name inside the file's data becomes a real header.
    let hidden = [
        member(EntryType::XHeader, "pax", b"10 size=0\n")?,
        member(EntryType::Regular, "cover", &huge)?,
        payload.clone(),
    ];
    let mut cases = vec![
        ("huge long name", archive_of(&[huge, payload.clone()])),
        ("hidden long name", archive_of(&hidden)),
    ];
    for kind in [
        EntryType::GNULongName,
        EntryType::GNULongLink,
        EntryType::XHeader,
        EntryType::XGlobalHeader,
        EntryType::GNUSparse,
    ] {
        let oversized = member(kind, "extension", &vec![b'a'; 64 * 1024 + 1])?;
        cases.push((
            "oversized extension",
            archive_of(&[oversized, payload.clone()]),
        ));
    }
    for (name, archive) in cases {
        let response =
            timeout(LIMIT * 6, copy_in(&client, &destination, &archive, false)).await??;
        assert!(matches!(response, Response::ErrorReply { .. }), "{name}");
        assert!(!destination.exists(), "{name}");
    }
    let growth = peak_memory(pid)? - before;
    assert!(growth < HUGE / 2, "agent grew by {growth} bytes");
    Ok(())
}

#[tokio::test]
async fn copy_in_counts_implied_directories_toward_the_entry_limit() -> Result<()> {
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    let destination = agent.dir.path().join("tree");
    fs::create_dir(&destination)?;
    fs::write(destination.join("keep"), b"original")?;
    let deep = "/d".repeat(1000);
    let mut members = Vec::new();
    for n in 0..1000 {
        let name = format!("{n}{deep}/file");
        members.push(member(
            EntryType::GNULongName,
            "././@LongLink",
            name.as_bytes(),
        )?);
        members.push(member(EntryType::Regular, "file", b"data")?);
    }
    let pid = agent.process.id().context("agent exited")?;
    let before = peak_memory(pid)?;
    let archive = archive_of(&members);
    let response = timeout(LIMIT * 6, copy_in(&client, &destination, &archive, false)).await??;
    assert!(
        matches!(
            response,
            Response::ErrorReply {
                code: ProtocolErrorCode::QuotaExceeded,
                ..
            }
        ),
        "{response:?}"
    );
    assert_eq!(fs::read_dir(&destination)?.count(), 1);
    assert_eq!(fs::read(destination.join("keep"))?, b"original");
    let growth = peak_memory(pid)? - before;
    assert!(growth < 32 * 1024 * 1024, "agent grew by {growth} bytes");

    // A directory the archive lists is one entry, not two.
    let listed = (0..6000)
        .map(|n| member(EntryType::Directory, &format!("{n}/"), b""))
        .collect::<Result<Vec<_>>>()?;
    let archive = archive_of(&listed);
    let response = timeout(LIMIT * 6, copy_in(&client, &destination, &archive, false)).await??;
    assert!(
        matches!(response, Response::CopyDone { .. }),
        "{response:?}"
    );
    assert!(destination.join("5999").is_dir());
    Ok(())
}

#[tokio::test]
async fn copy_out_never_blocks_on_a_file_swapped_for_a_fifo() -> Result<()> {
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    let tree = agent.dir.path().join("tree");
    let (files, fifos) = (tree.join("files"), tree.join("fifos"));
    fs::create_dir_all(&files)?;
    fs::create_dir(&fifos)?;
    for n in 0..500 {
        fs::write(files.join(n.to_string()), b"data")?;
        mkfifoat(CWD, fifos.join(n.to_string()), Mode::RUSR | Mode::WUSR)?;
    }
    // Swap the directories nonstop, so a copy sees a file and then opens a FIFO.
    // Nothing ever writes to the FIFOs, so one blocking open hangs the copy.
    let stop = Arc::new(AtomicBool::new(false));
    let swaps = Arc::new(AtomicUsize::new(0));
    let (stopped, counter) = (stop.clone(), swaps.clone());
    let swapper = std::thread::spawn(move || {
        while !stopped.load(Ordering::Relaxed) {
            renameat_with(CWD, &files, CWD, &fifos, RenameFlags::EXCHANGE)?;
            counter.fetch_add(1, Ordering::Release);
        }
        Ok::<_, rustix::io::Errno>(())
    });
    let started = Instant::now();
    while swaps.load(Ordering::Acquire) < 1 {
        assert!(started.elapsed() < LIMIT, "the swapper never ran");
        sleep(Duration::from_millis(1)).await;
    }
    // How many copies it takes to hit the race depends on the machine, so bound
    // the time instead.
    let deadline = Instant::now() + Duration::from_secs(15);
    let (mut attempt, mut refused) = (0, 0);
    while refused < 3 && Instant::now() < deadline {
        attempt += 1;
        let mut handle = copy_out(&client, &tree).await?;
        loop {
            match timeout(LIMIT, handle.output.recv())
                .await
                .with_context(|| format!("copy {attempt} hung"))??
            {
                StreamEvent::Data(_) => {}
                StreamEvent::Finished(Response::CopyDone { .. }) => break,
                StreamEvent::Finished(Response::ErrorReply {
                    code: ProtocolErrorCode::InvalidRequest,
                    ..
                }) => {
                    refused += 1;
                    break;
                }
                other => bail!("unexpected CopyOut event: {other:?}"),
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    assert!(matches!(swapper.join(), Ok(Ok(()))));
    assert!(refused > 0, "no copy ever opened a FIFO");
    Ok(())
}

#[tokio::test]
async fn tcp_forward_fails_when_a_half_closed_service_stops_reading() -> Result<()> {
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port().try_into()?;
    for host_closes in [false, true] {
        let (_, mut handle) = open(&client, Request::TcpForwardStart { port }).await?;
        let (mut peer, _) = timeout(LIMIT, listener.accept()).await??;
        peer.shutdown().await?;
        // Sending blocks once the socket buffers and the credit are both full.
        let chunk = vec![0x42; RECEIVE_WINDOW as usize];
        while let Ok(sent) = timeout(Duration::from_millis(250), handle.input.send(&chunk)).await {
            sent?;
        }
        if host_closes {
            handle.input.close().await?;
        }
        let mut pings = 0;
        let event = timeout(Duration::from_secs(2), async {
            loop {
                tokio::select! {
                    biased;
                    event = handle.output.recv() => return event,
                    reply = client.call(Request::Ping, LIMIT) => {
                        assert!(matches!(reply?.body, Response::Ready { .. }));
                        pings += 1;
                    }
                }
            }
        })
        .await
        .context("the stalled forward stayed open")??;
        assert!(
            matches!(event, StreamEvent::Finished(Response::ErrorReply { .. })),
            "{event:?}"
        );
        assert!(pings > 0, "the stalled forward held up Ping");
    }
    Ok(())
}

#[tokio::test]
async fn tcp_forward_keeps_serving_a_slow_reader_after_it_half_closes() -> Result<()> {
    const STEP: usize = 2 * 1024 * 1024;
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port().try_into()?;
    let (_, mut handle) = open(&client, Request::TcpForwardStart { port }).await?;
    let (mut peer, _) = timeout(LIMIT, listener.accept()).await??;
    peer.shutdown().await?;
    let bytes = vec![0x42; STEP * 12];
    let upload = async {
        send_all(&mut handle.input, &bytes).await?;
        handle.input.close().await?;
        Ok::<_, anyhow::Error>(())
    };
    // Takes over a second in all, but never half a second between reads.
    let receive = async {
        let mut step = vec![0; STEP];
        for _ in 0..12 {
            sleep(Duration::from_millis(100)).await;
            peer.read_exact(&mut step).await?;
            assert!(step.iter().all(|b| *b == 0x42));
        }
        assert_eq!(peer.read(&mut step).await?, 0);
        Ok(())
    };
    timeout(LIMIT * 4, async { tokio::try_join!(upload, receive) }).await??;
    assert!(matches!(
        timeout(LIMIT, handle.output.recv()).await??,
        StreamEvent::Closed
    ));
    Ok(())
}

#[tokio::test]
async fn tcp_forward_delivers_uploads_after_the_guest_service_half_closes() -> Result<()> {
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port().try_into()?;
    let (_, mut handle) = open(&client, Request::TcpForwardStart { port }).await?;
    let (mut peer, _) = timeout(LIMIT, listener.accept()).await??;
    peer.shutdown().await?;
    let bytes = vec![0x42; RECEIVE_WINDOW as usize * 8];
    let upload = async {
        for chunk in bytes.chunks(RECEIVE_WINDOW as usize) {
            send_all(&mut handle.input, chunk).await?;
            // Give a premature close time to reach the host.
            sleep(Duration::from_millis(20)).await;
        }
        handle.input.close().await?;
        Ok::<_, anyhow::Error>(())
    };
    let receive = async {
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await?;
        Ok(received)
    };
    let ((), received) = timeout(LIMIT, async { tokio::try_join!(upload, receive) }).await??;
    assert!(received == bytes, "guest received {} bytes", received.len());
    assert!(matches!(
        timeout(LIMIT, handle.output.recv()).await??,
        StreamEvent::Closed
    ));
    Ok(())
}

#[tokio::test]
async fn listener_survives_a_full_descriptor_table() -> Result<()> {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "ulimit -n 24; exec \"$0\" \"$@\"", AGENT]);
    let agent = Agent::launch(command)?;
    let client = agent.connect().await?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port().try_into()?;
    let mut held = Vec::new();
    loop {
        let (_, mut handle) = open(&client, Request::TcpForwardStart { port }).await?;
        tokio::select! {
            peer = timeout(LIMIT, listener.accept()) => held.push((handle, peer??)),
            event = handle.output.recv() => {
                assert!(matches!(event?, StreamEvent::Finished(Response::ErrorReply { .. })));
                break;
            }
        }
    }
    let waiting = agent.connect().await?;
    let stderr = agent.dir.path().join("agent.stderr");
    timeout(LIMIT, async {
        while !fs::read_to_string(&stderr)?.contains("accept failed") {
            sleep(Duration::from_millis(10)).await;
        }
        Ok::<_, io::Error>(())
    })
    .await??;
    drop(held);
    for client in [&client, &waiting] {
        assert!(matches!(
            client.call(Request::Ping, LIMIT).await?.body,
            Response::Ready { .. }
        ));
    }
    Ok(())
}

#[tokio::test]
async fn tcp_forward_echoes_across_multiple_windows_and_half_closes() -> Result<()> {
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port().try_into()?;
    let (
        _,
        ExecHandle {
            mut input,
            mut output,
        },
    ) = open(&client, Request::TcpForwardStart { port }).await?;
    let bytes = vec![0x42; RECEIVE_WINDOW as usize * 3];
    let echo = async {
        let (peer, _) = listener.accept().await?;
        let (mut read, mut write) = peer.into_split();
        let count = tokio::io::copy(&mut read, &mut write).await?;
        write.write_all(b"eof").await?;
        write.shutdown().await?;
        Ok::<_, anyhow::Error>(count)
    };
    let forward = async {
        send_all(&mut input, &bytes).await?;
        input.close().await?;
        Ok::<_, anyhow::Error>(())
    };
    let receive = async {
        let mut received = Vec::new();
        loop {
            match output.recv().await? {
                StreamEvent::Data(frame) if frame.kind == FrameKind::StreamData => {
                    received.extend(frame.payload);
                }
                StreamEvent::Closed => return Ok(received),
                other => bail!("unexpected TCP forward event: {other:?}"),
            }
        }
    };
    let (count, (), received) =
        timeout(LIMIT, async { tokio::try_join!(echo, forward, receive) }).await??;
    assert_eq!(count, u64::try_from(bytes.len())?);
    assert_eq!(received, [bytes.as_slice(), b"eof"].concat());

    let (_, mut closed) = open(&client, Request::TcpForwardStart { port }).await?;
    let (peer, _) = timeout(LIMIT, listener.accept()).await??;
    drop(peer);
    assert!(matches!(
        timeout(LIMIT, closed.output.recv()).await??,
        StreamEvent::Closed
    ));

    let (_, mut handle) = open(&client, Request::TcpForwardStart { port }).await?;
    let (mut peer, _) = timeout(LIMIT, listener.accept()).await??;
    let cancel = handle.input.cancel(LIMIT).await?;
    assert_eq!(timeout(LIMIT, peer.read(&mut [0])).await??, 0);
    assert!(matches!(
        timeout(LIMIT, handle.output.recv()).await??,
        StreamEvent::Finished(ref error @ Response::ErrorReply { .. }) if error == &cancel.body
    ));
    Ok(())
}

#[derive(Clone, Debug, Default)]
struct RecordingShutdown(Arc<Mutex<Vec<bool>>>);

#[async_trait::async_trait]
impl ShutdownHook for RecordingShutdown {
    async fn shutdown(&self, force: bool) -> io::Result<()> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("shutdown recorder poisoned"))?
            .push(force);
        Ok(())
    }
}

#[tokio::test]
async fn shutdown_invokes_only_the_injected_hook_with_the_force_flag() -> Result<()> {
    let hook = RecordingShutdown::default();
    let server = AgentServer::new(hook.clone());
    let (host, guest) = duplex(4096);
    let task = tokio::spawn(async move { server.serve(guest).await });
    let client = GuestClient::new(host);
    for force in [false, true] {
        let reply = client
            .call(Request::ShutdownRequest { force }, LIMIT)
            .await?;
        assert_eq!(reply.body, Response::ShutdownReply { accepted: true });
    }
    let recorded = hook
        .0
        .lock()
        .map_err(|_| io::Error::other("shutdown recorder poisoned"))?
        .clone();
    assert_eq!(recorded, [false, true]);
    drop(client);
    let result = timeout(LIMIT, task).await??;
    assert!(matches!(result, Ok(()) | Err(ProtocolError::Disconnected)));
    Ok(())
}

/// Reports each start, then waits for a verdict.
struct SlowShutdown(mpsc::UnboundedSender<bool>, Arc<Semaphore>);

#[async_trait::async_trait]
impl ShutdownHook for SlowShutdown {
    async fn shutdown(&self, force: bool) -> io::Result<()> {
        self.0.send(force).map_err(io::Error::other)?;
        self.1.acquire().await.map_err(io::Error::other)?.forget();
        self.0.send(force).map_err(io::Error::other)?;
        Err(io::Error::other("poweroff failed"))
    }
}

#[tokio::test]
async fn hung_shutdown_hook_blocks_nothing_and_survives_disconnect() -> Result<()> {
    let (events, mut hook) = mpsc::unbounded_channel();
    let finish = Arc::new(Semaphore::new(0));
    let server = AgentServer::new(SlowShutdown(events, finish.clone()));
    let (mut host, guest) = duplex(4096);
    let task = tokio::spawn(async move { server.serve(guest).await });
    let stuck = |id, force| {
        Frame::control(&RpcRequest {
            id,
            body: Request::ShutdownRequest { force },
        })
    };
    write_frame(&mut host, &stuck(1, false)?).await?;
    assert_eq!(timeout(LIMIT, hook.recv()).await?, Some(false));
    assert!(matches!(
        rpc(&mut host, 2, Request::Ping).await?,
        Response::Ready { .. }
    ));
    let pid = start_raw_exec(&mut host, 3).await?;
    assert!(matches!(
        rpc(&mut host, 4, Request::ExecCancel { stream_id: 1 }).await?,
        Response::ExecExit { .. }
    ));
    wait_until_dead(pid).await?;
    timeout(LIMIT, read_frame(&mut host)).await??; // The exec's own terminal reply.

    finish.add_permits(1);
    let frame = timeout(LIMIT, read_frame(&mut host)).await??;
    assert_eq!(
        serde_json::from_slice::<RpcResponse>(&frame.payload)?,
        RpcResponse {
            id: 1,
            body: Response::ShutdownReply { accepted: false }
        }
    );
    assert_eq!(timeout(LIMIT, hook.recv()).await?, Some(false));

    write_frame(&mut host, &stuck(5, true)?).await?;
    assert_eq!(timeout(LIMIT, hook.recv()).await?, Some(true));
    drop(host);
    timeout(LIMIT, task).await???;
    finish.add_permits(1);
    assert_eq!(timeout(LIMIT, hook.recv()).await?, Some(true));
    Ok(())
}

async fn rpc(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    id: u64,
    body: Request,
) -> Result<Response> {
    write_frame(io, &Frame::control(&RpcRequest { id, body })?).await?;
    let frame = timeout(LIMIT, read_frame(io)).await??;
    assert_eq!(frame.kind, FrameKind::Control);
    let response: RpcResponse = serde_json::from_slice(&frame.payload)?;
    assert_eq!(response.id, id);
    Ok(response.body)
}

async fn start_raw_exec(host: &mut (impl AsyncRead + AsyncWrite + Unpin), id: u64) -> Result<u32> {
    assert!(matches!(
        rpc(host, id, shell(CHILD_SCRIPT, 30_000)).await?,
        Response::ExecStarted { .. }
    ));
    let mut line = Vec::new();
    while !line.ends_with(b"\n") {
        let frame = timeout(LIMIT, read_frame(host)).await??;
        assert_eq!(frame.kind, FrameKind::ExecStdout);
        line.extend(frame.payload);
    }
    Ok(std::str::from_utf8(&line)?.trim().parse()?)
}

#[tokio::test]
async fn disconnect_kills_running_exec() -> Result<()> {
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    assert!(matches!(
        client.call(Request::Ping, LIMIT).await?.body,
        Response::Ready { .. }
    ));
    drop(client);
    let mut host = UnixStream::connect(agent.dir.path().join("agent.sock")).await?;
    let pid = timeout(LIMIT, start_raw_exec(&mut host, 1)).await??;
    drop(host);
    wait_until_dead(pid).await
}

#[tokio::test]
async fn persistent_first_ping_cancels_the_previous_session_without_eof() -> Result<()> {
    let (mut host, guest) = duplex(4096);
    let server = AgentServer::new(RecordingShutdown::default());
    let task = tokio::spawn(async move { server.serve_persistent(guest).await });
    let pid = start_raw_exec(&mut host, 2).await?;
    assert!(matches!(
        rpc(&mut host, 3, Request::Ping).await?,
        Response::Ready { .. }
    ));
    assert!(Path::new(&format!("/proc/{pid}")).exists());
    assert!(matches!(
        rpc(&mut host, 1, Request::Ping).await?,
        Response::Ready { .. }
    ));
    wait_until_dead(pid).await?;
    drop(host);
    timeout(LIMIT, task).await???;
    Ok(())
}

#[tokio::test]
async fn persistent_truncated_copy_cancels_exec_and_recovers_buffered_ping() -> Result<()> {
    let (mut host, guest) = duplex(4096);
    let server = AgentServer::new(RecordingShutdown::default());
    let task = tokio::spawn(async move { server.serve_persistent(guest).await });
    let pid = start_raw_exec(&mut host, 2).await?;
    let mut frame = Vec::new();
    write_frame(
        &mut frame,
        &Frame::new(FrameKind::CopyData, 2, vec![7; 32768]),
    )
    .await?;
    host.write_all(&frame[..100]).await?;
    assert!(matches!(
        rpc(&mut host, 4, Request::Ping).await?,
        Response::Ready { .. }
    ));
    wait_until_dead(pid).await?;
    drop(host);
    timeout(LIMIT, task).await???;
    Ok(())
}

#[tokio::test]
async fn persistent_transport_recovers_from_garbage_and_partial_frames() -> Result<()> {
    let (mut host, guest) = duplex(4096);
    let server = AgentServer::new(RecordingShutdown::default());
    let task = tokio::spawn(async move { server.serve_persistent(guest).await });

    host.write_all(b"garbageGNTR\xff\0\0").await?;
    assert!(matches!(
        rpc(&mut host, 1, Request::Ping).await?,
        Response::Ready { .. }
    ));
    let pid = timeout(LIMIT, start_raw_exec(&mut host, 2)).await??;

    let mut partial = Vec::new();
    write_frame(
        &mut partial,
        &Frame::control(&RpcRequest {
            id: 3,
            body: Request::Ping,
        })?,
    )
    .await?;
    for cut in 1..partial.len() {
        host.write_all(&partial[..cut]).await?;
        assert!(
            matches!(
                rpc(&mut host, 4, Request::Ping).await?,
                Response::Ready { .. }
            ),
            "failed to recover at offset {cut}"
        );
    }
    wait_until_dead(pid).await?;
    drop(host);
    timeout(LIMIT, task).await???;
    Ok(())
}

/// The paused clock advances only while both ends are idle.
#[tokio::test(start_paused = true)]
async fn persistent_partial_frame_expires_from_its_first_byte() -> Result<()> {
    let (mut host, guest) = duplex(4096);
    let server = AgentServer::new(RecordingShutdown::default());
    let task = tokio::spawn(async move { server.serve_persistent(guest).await });
    let mut ping = Vec::new();
    write_frame(
        &mut ping,
        &Frame::control(&RpcRequest {
            id: 1,
            body: Request::Ping,
        })?,
    )
    .await?;
    let mut data = Vec::new();
    write_frame(&mut data, &Frame::new(FrameKind::CopyData, 2, vec![7; 200])).await?;
    // The next Ping is exactly the payload this one is missing.
    let missing_ping = &data[..data.len() - ping.len()];
    // Discarding the outer frame uncovers another that also misses a Ping.
    let nested = [&data[..30], missing_ping].concat();
    let quiet = PARTIAL_FRAME_TIMEOUT + Duration::from_millis(10);

    for (name, partial) in [
        ("missing one Ping", missing_ping),
        ("15-byte header", &data[..15]),
        ("one byte", &data[..1]),
        ("nested", &nested),
    ] {
        host.write_all(partial).await?;
        sleep(quiet).await;
        let sent = tokio::time::Instant::now();
        let reply = rpc(&mut host, 1, Request::Ping).await.context(name)?;
        assert!(matches!(reply, Response::Ready { .. }), "{name}");
        // Nothing stale is left, so the guest has nothing to wait out.
        assert!(sent.elapsed() < Duration::from_millis(10), "{name}");
    }

    // Without the quiet period the first Ping is lost, but a repeat works.
    host.write_all(missing_ping).await?;
    host.write_all(&ping).await?;
    assert!(timeout(quiet, read_frame(&mut host)).await.is_err());
    assert!(matches!(
        rpc(&mut host, 1, Request::Ping).await?,
        Response::Ready { .. }
    ));

    // Later bytes do not extend the deadline: trickle `missing_ping` across
    // more than PARTIAL_FRAME_TIMEOUT while keeping the last chunk fresh.
    let step = PARTIAL_FRAME_TIMEOUT / 3;
    for chunk in [
        &missing_ping[..42],
        &missing_ping[42..84],
        &missing_ping[84..126],
    ] {
        host.write_all(chunk).await?;
        sleep(step).await;
    }
    sleep(Duration::from_millis(10)).await;
    host.write_all(&missing_ping[126..]).await?;
    let sent = tokio::time::Instant::now();
    assert!(matches!(
        rpc(&mut host, 1, Request::Ping).await?,
        Response::Ready { .. }
    ));
    assert!(sent.elapsed() < Duration::from_millis(10));

    // A nested candidate split across reads keeps the arrival time of its own
    // first byte when the outer frame expires.
    let split_outer_and_inner_head = [&data[..30], &data[..15]].concat();
    host.write_all(&split_outer_and_inner_head).await?;
    sleep(Duration::from_secs(1)).await;
    host.write_all(&missing_ping[15..]).await?;
    sleep(Duration::from_millis(1_350)).await;
    let sent = tokio::time::Instant::now();
    let reply = rpc(&mut host, 1, Request::Ping).await?;
    assert!(matches!(reply, Response::Ready { .. }));
    assert!(sent.elapsed() < Duration::from_millis(10));
    drop(host);
    timeout(LIMIT, task).await???;
    Ok(())
}

/// The guest stops reading while replies it cannot send hold up dispatch. A partial frame it had
/// already buffered expires meanwhile, and must not swallow a Ping that is waiting to be read.
#[tokio::test(start_paused = true)]
async fn persistent_stale_frame_expires_before_a_ping_that_is_already_readable() -> Result<()> {
    let (mut host, guest) = duplex(4096);
    let server = AgentServer::new(RecordingShutdown::default());
    let task = tokio::spawn(async move { server.serve_persistent(guest).await });
    let ping = |id| {
        Frame::control(&RpcRequest {
            id,
            body: Request::Ping,
        })
    };
    let mut first_ping = Vec::new();
    write_frame(&mut first_ping, &ping(1)?).await?;

    // More replies than the pipe and the guest's queue hold. The guest reads all of this at once.
    let mut backlog = Vec::new();
    for _ in 0..64 {
        write_frame(&mut backlog, &ping(2)?).await?;
    }
    // This copy frame is missing exactly one Ping.
    let mut stale = Vec::new();
    write_frame(
        &mut stale,
        &Frame::new(FrameKind::CopyData, 2, vec![7; 200]),
    )
    .await?;
    backlog.extend(&stale[..stale.len() - first_ping.len()]);
    anyhow::ensure!(backlog.len() <= 4096, "the guest would need two reads");
    host.write_all(&backlog).await?;
    sleep(PARTIAL_FRAME_TIMEOUT + Duration::from_millis(10)).await;
    host.write_all(&first_ping).await?;

    // Unsent replies were dropped with the old session, perhaps mid-frame, so scan the bytes.
    let wanted = br#"{"id":1,"body":{"type":"ready""#;
    let mut received = Vec::new();
    timeout(LIMIT, async {
        while !received.windows(wanted.len()).any(|w| w == wanted) {
            anyhow::ensure!(host.read_buf(&mut received).await? > 0, "guest closed");
        }
        Ok(())
    })
    .await
    .context("the stale frame swallowed the Ping")??;
    drop(host);
    timeout(LIMIT, task).await???;
    Ok(())
}

#[tokio::test]
async fn copy_in_directory_budget_ignores_archive_order() -> Result<()> {
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    let destination = agent.dir.path().join("ordered");
    fs::create_dir(&destination)?;
    let mut entries = Vec::with_capacity(10_000);
    for i in 0..9_999 {
        entries.push(member(EntryType::Regular, &format!("d/f{i}"), b"")?);
    }
    entries.push(member(EntryType::Directory, "d/", b"")?);
    let archive = archive_of(&entries);
    assert!(matches!(
        timeout(
            Duration::from_secs(30),
            copy_in(&client, &destination, &archive, true),
        )
        .await??,
        Response::CopyDone { .. }
    ));
    assert!(destination.join("d/f0").is_file());
    assert!(destination.join("d/f9998").is_file());
    Ok(())
}

#[tokio::test]
async fn interrupted_exec_reports_unread_output_and_the_real_exit() -> Result<()> {
    let dir = tempdir()?;
    let (mut host, guest) = duplex(4096);
    let server = AgentServer::new(RecordingShutdown::default());
    let task = tokio::spawn(async move { server.serve(guest).await });
    for (id, timed_out) in [(10, false), (20, true)] {
        let timeout_ms = if timed_out { 2_000 } else { 30_000 };
        let mut request = shell("echo $$ > pid; exec head -c 40000 /dev/zero", timeout_ms);
        if let Request::ExecStart { cwd, .. } = &mut request {
            *cwd = Some(dir.path().to_string_lossy().into_owned());
        }
        let Response::ExecStarted { stream_id, .. } = rpc(&mut host, id, request).await? else {
            bail!("exec rejected");
        };
        // Withhold credit, so the last 7,232 bytes stay in the guest.
        let mut total = 0;
        while total < RECEIVE_WINDOW as usize {
            let frame = timeout(LIMIT, read_frame(&mut host)).await??;
            assert_eq!(frame.kind, FrameKind::ExecStdout);
            total += frame.payload.len();
        }
        assert_eq!(total, RECEIVE_WINDOW as usize);
        wait_until_dead(fs::read_to_string(dir.path().join("pid"))?.trim().parse()?).await?;
        let exit = Response::ExecExit {
            stream_id,
            code: Some(0),
            signal: None,
            timed_out,
            truncated: true,
        };
        if !timed_out {
            let cancel = rpc(&mut host, id + 1, Request::ExecCancel { stream_id }).await?;
            assert_eq!(cancel, exit);
        }
        let frame = timeout(LIMIT, read_frame(&mut host)).await??;
        assert_eq!(
            serde_json::from_slice::<RpcResponse>(&frame.payload)?,
            RpcResponse { id, body: exit }
        );
    }
    drop(host);
    timeout(LIMIT, task).await???;
    Ok(())
}

#[tokio::test]
async fn exhausted_output_credit_allows_ping_and_cancel() -> Result<()> {
    let (mut host, guest) = duplex(4096);
    let server = AgentServer::new(RecordingShutdown::default());
    let task = tokio::spawn(async move { server.serve(guest).await });
    let request = shell("head -c 1048576 /dev/zero", 30_000);
    let Response::ExecStarted { stream_id, .. } = rpc(&mut host, 10, request).await? else {
        bail!("exec rejected");
    };
    let mut total = 0;
    while total < RECEIVE_WINDOW as usize {
        let frame = timeout(LIMIT, read_frame(&mut host)).await??;
        assert_eq!(frame.kind, FrameKind::ExecStdout);
        total += frame.payload.len();
    }
    assert_eq!(total, RECEIVE_WINDOW as usize);
    assert!(matches!(
        rpc(&mut host, 11, Request::Ping).await?,
        Response::Ready { .. }
    ));
    write_frame(&mut host, &Frame::window_update(stream_id, 1)).await?;
    let frame = timeout(LIMIT, read_frame(&mut host)).await??;
    assert_eq!(frame.payload, [0]);
    let cancel = rpc(&mut host, 12, Request::ExecCancel { stream_id }).await?;
    assert!(matches!(
        cancel,
        Response::ExecExit {
            timed_out: false,
            ..
        }
    ));
    let frame = timeout(LIMIT, read_frame(&mut host)).await??;
    assert_eq!(
        serde_json::from_slice::<RpcResponse>(&frame.payload)?,
        RpcResponse {
            id: 10,
            body: cancel
        }
    );
    drop(host);
    timeout(LIMIT, task).await???;
    Ok(())
}

#[tokio::test]
async fn tcp_forward_enforces_loopback_targets_and_rejects_host_override() -> Result<()> {
    for raw in [
        r#"{"id":1,"body":{"type":"tcp_forward_start","port":22,"host":"169.254.169.254"}}"#,
        r#"{"id":1,"body":{"type":"tcp_forward_start","port":0}}"#,
    ] {
        let (mut host, guest) = duplex(4096);
        let server = AgentServer::new(RecordingShutdown::default());
        let task = tokio::spawn(async move { server.serve(guest).await });
        let frame = Frame::new(FrameKind::Control, 0, raw.as_bytes().to_vec());
        write_frame(&mut host, &frame).await?;
        let result = timeout(LIMIT, task).await??;
        assert!(
            matches!(result, Err(ProtocolError::Invalid)),
            "{raw}: {result:?}"
        );
    }

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port().try_into()?;
    let agent = Agent::start()?;
    let client = agent.connect().await?;
    let (_, handle) = open(&client, Request::TcpForwardStart { port }).await?;
    let (peer, _) = timeout(LIMIT, listener.accept()).await??;
    assert_eq!(
        peer.local_addr()?.ip(),
        std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    drop(handle);
    Ok(())
}
