//! Host side of the guest agent: connecting, and one function per guest operation.
//!
//! The guest is untrusted. Everything it returns is bounded here, and an operation whose end the host
//! did not see is `undetermined`.

use std::path::Path;
use std::time::Duration;

use async_trait::async_trait;
use gantry_guest_protocol::{
    AgentRequest, AgentResponse, AsyncIo, CloudHypervisorVsockTransport, DesktopState, ExecHandle,
    FrameKind, GuestClient, GuestTransport, PROTOCOL_VERSION, ProtocolError, ProtocolErrorCode,
    Reply, ScreenshotFormat, SecretEnv, StreamEvent, VirtioSerialHostTransport,
};
use gantry_vm::{
    GantryExitCode, LeaseRecord, WorkspaceOptions, compute_host_diff, extract_workspace_confined,
    pack_workspace_tar, sanitize_guest_output,
};
use serde::{Deserialize, Serialize};
use tokio::task::spawn_blocking;

use crate::cede_pause::PauseProbe;
use crate::protocol::{DaemonError, ExecRequest};

const AGENT_VSOCK_PORT: u32 = 52000;
/// How long the agent may take to answer a request that needs no work.
pub(crate) const CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// How long after its timeout the guest may take to end an exec and send the rest of its output,
/// before the host ends it.
const GUEST_TIMEOUT_GRACE: Duration = Duration::from_secs(5);
const MAX_PNG_BYTES: usize = 32 << 20;
/// Leaves room for JSON escapes in a 64 MiB message.
const MAX_EXEC_OUTPUT_BYTES: usize = 8 << 20;
const DAY: Duration = Duration::from_hours(24);

/// Opens connections to the guest agent of a VM.
#[async_trait]
pub trait GuestConnector: Send + Sync {
    /// Opens a new connection. The daemon keeps one per VM and sends `Ping` first on each.
    async fn connect(&self, lease: &LeaseRecord) -> Result<Box<dyn AsyncIo>, ProtocolError>;
}

/// Connects through the sockets that the Cloud Hypervisor and QEMU drivers create.
#[derive(Debug, Clone, Copy, Default)]
pub struct SocketConnector;

#[async_trait]
impl GuestConnector for SocketConnector {
    async fn connect(&self, lease: &LeaseRecord) -> Result<Box<dyn AsyncIo>, ProtocolError> {
        let timeout = CALL_TIMEOUT;
        if lease.backend == "cloud-hypervisor" {
            let transport = CloudHypervisorVsockTransport {
                socket_path: lease.runtime_dir.join("vsock.sock"),
                port: AGENT_VSOCK_PORT,
                timeout,
            };
            return transport.connect().await;
        }
        let transport = VirtioSerialHostTransport {
            socket_path: lease.runtime_dir.join("agent.sock"),
            timeout,
        };
        transport.connect().await
    }
}

/// Connects once and waits for `Ready`. Each attempt needs a new client: see
/// `AgentServer::serve_persistent`.
pub(crate) async fn handshake(
    connector: &dyn GuestConnector,
    lease: &LeaseRecord,
) -> Result<(GuestClient, DesktopState), ProtocolError> {
    let client = GuestClient::new(connector.connect(lease).await?);
    match client.call(AgentRequest::Ping, CALL_TIMEOUT).await?.body {
        AgentResponse::Ready {
            protocol_version: PROTOCOL_VERSION,
            desktop_state,
            ..
        } => Ok((client, desktop_state)),
        AgentResponse::Ready {
            protocol_version, ..
        } => Err(ProtocolError::Version(protocol_version)),
        _ => Err(ProtocolError::Invalid),
    }
}

/// How a command ended. Every field except `exit_code` is a claim made by the guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecResult {
    pub exit_code: GantryExitCode,
    pub guest_exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub truncated: bool,
    /// Without the values of `secret_env`, as in `stderr`.
    pub stdout: String,
    pub stderr: String,
    pub detail: String,
}

fn lost(err: &ProtocolError) -> DaemonError {
    match err {
        ProtocolError::Busy => DaemonError::infra("too many operations are active in the guest"),
        err => DaemonError::undetermined(format!("lost the guest agent: {err}")),
    }
}

fn unexpected() -> DaemonError {
    DaemonError::undetermined("unexpected reply from the guest agent")
}

/// Calls the guest. Time that Cede keeps the VM paused does not count toward the limit.
pub(crate) async fn call_unpaused(
    client: &GuestClient,
    request: AgentRequest,
    limit: Duration,
    probe: &PauseProbe,
) -> Result<Reply, ProtocolError> {
    let limit = probe.limit(limit).await;
    tokio::select! {
        biased;
        reply = client.call(request, DAY) => reply,
        () = limit.reached() => Err(ProtocolError::Timeout),
    }
}

/// Starts a stream. An error with `InfraFailed` means that the guest did not start the operation.
pub(crate) async fn open(
    client: &GuestClient,
    request: AgentRequest,
) -> Result<(AgentResponse, ExecHandle), DaemonError> {
    started(client.call(request, CALL_TIMEOUT).await)
}

fn started(
    reply: Result<Reply, ProtocolError>,
) -> Result<(AgentResponse, ExecHandle), DaemonError> {
    match reply {
        Ok(Reply {
            body,
            stream: Some(stream),
        }) => Ok((body, stream)),
        Ok(Reply {
            body: AgentResponse::ErrorReply { message, .. },
            ..
        }) => Err(DaemonError::infra(format!("the guest refused: {message}"))),
        Ok(_) => Err(unexpected()),
        Err(err) => Err(lost(&err)),
    }
}

/// Runs a command. Time that Cede keeps the VM paused does not count toward the timeout.
pub(crate) async fn exec(
    client: &GuestClient,
    args: ExecRequest,
    probe: &PauseProbe,
) -> ExecResult {
    let limit = args.max_output_bytes.min(MAX_EXEC_OUTPUT_BYTES);
    let mut output = Output {
        limit,
        ..Output::default()
    };
    let secrets = args.secret_env.clone();
    let end = Box::pin(output.collect(client, args, probe)).await;
    let clean = |bytes: &[u8]| redact(bytes, &secrets, output.truncated);
    let (stdout, stderr) = (clean(&output.stdout), clean(&output.stderr));
    let (exit_code, detail) = match &end {
        Ok(End::TimedOut) => (GantryExitCode::TimedOut, "timed out".to_owned()),
        Ok(End::Exited(Some(0), _)) => (GantryExitCode::Ok, "exited with 0".to_owned()),
        Ok(End::Exited(Some(code), _)) => {
            (GantryExitCode::GuestNonZero, format!("exited with {code}"))
        }
        Ok(End::Exited(None, Some(signal))) => (
            GantryExitCode::GuestNonZero,
            format!("killed by signal {signal}"),
        ),
        Ok(End::Exited(None, None)) => (
            GantryExitCode::Undetermined,
            "the guest reported no exit status".to_owned(),
        ),
        Err(err) => (
            err.exit_code,
            redact(err.message.as_bytes(), &secrets, false),
        ),
    };
    let (guest_exit_code, signal) = match end {
        Ok(End::Exited(code, signal)) => (code, signal),
        _ => (None, None),
    };
    ExecResult {
        exit_code,
        guest_exit_code,
        signal,
        timed_out: exit_code == GantryExitCode::TimedOut,
        truncated: output.truncated,
        stdout,
        stderr,
        detail,
    }
}

enum End {
    Exited(Option<i32>, Option<i32>),
    TimedOut,
}

#[derive(Default)]
struct Output {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    limit: usize,
    truncated: bool,
}

impl Output {
    async fn collect(
        &mut self,
        client: &GuestClient,
        args: ExecRequest,
        probe: &PauseProbe,
    ) -> Result<End, DaemonError> {
        let allowed = Duration::from_secs(args.timeout_secs).min(DAY);
        // Starts before the request is sent, so a guest that is slow to start the command gets no
        // extra time.
        let deadline = probe.limit(allowed).await;
        // The guest clock runs on while Cede pauses the VM, so then only the host can time it.
        let (guest_timeout, grace) = if probe.has_job() {
            (DAY, Duration::ZERO)
        } else {
            (allowed, GUEST_TIMEOUT_GRACE)
        };
        let request = AgentRequest::ExecStart {
            argv: args.argv,
            cwd: args.cwd,
            env: args.env,
            secret_env: args.secret_env,
            timeout_ms: u64::try_from(guest_timeout.as_millis()).unwrap_or(u64::MAX),
            session: args.session,
            max_output_bytes: self.limit as u64,
        };
        // Cede can pause the VM before it answers.
        let start = call_unpaused(client, request, CALL_TIMEOUT, probe);
        tokio::pin!(start);
        let (reply, overdue) = tokio::select! {
            biased;
            // The guest may still start the command. Only its answer names what is to be stopped.
            () = deadline.reached() => (start.await, true),
            reply = &mut start => (reply, false),
        };
        let (_, mut stream) = started(reply)?;
        let expected_id = stream.input.stream_id();
        if overdue || deadline.is_over().await {
            return self.stop_overdue(client, &mut stream, probe).await;
        }
        tokio::select! {
            biased;
            () = deadline.reached() => {}
            // There is no input. Failing to say so also ends the output below.
            _ = stream.input.close() => {}
        }
        if deadline.is_over().await {
            return self.stop_overdue(client, &mut stream, probe).await;
        }
        let cut_off = deadline.extended(grace);
        let cut_off = cut_off.reached();
        tokio::pin!(cut_off);
        loop {
            let event = tokio::select! {
                biased;
                () = &mut cut_off => {
                    return self.stop_overdue(client, &mut stream, probe).await;
                }
                event = stream.output.recv() => event.map_err(|err| lost(&err))?,
            };
            match event {
                StreamEvent::Data(frame) => {
                    let room = self.limit - self.stdout.len() - self.stderr.len();
                    let kept = &frame.payload[..frame.payload.len().min(room)];
                    self.truncated |= kept.len() < frame.payload.len();
                    if frame.kind == FrameKind::ExecStderr {
                        self.stderr.extend_from_slice(kept);
                    } else {
                        self.stdout.extend_from_slice(kept);
                    }
                }
                StreamEvent::Finished(AgentResponse::ExecExit {
                    stream_id,
                    code,
                    signal,
                    timed_out,
                    truncated,
                }) if stream_id == expected_id => {
                    self.truncated |= truncated;
                    // However it ended, it was too late if the time was up by then.
                    return Ok(if timed_out || deadline.is_over().await {
                        End::TimedOut
                    } else {
                        End::Exited(code, signal)
                    });
                }
                StreamEvent::Finished(AgentResponse::ErrorReply { message, .. }) => {
                    return Err(DaemonError::undetermined(format!(
                        "the guest reported no exit status: {message}"
                    )));
                }
                _ => return Err(unexpected()),
            }
        }
    }

    /// Ends a command whose time is up. It has only timed out once the guest has stopped it.
    async fn stop_overdue(
        &mut self,
        client: &GuestClient,
        stream: &mut ExecHandle,
        probe: &PauseProbe,
    ) -> Result<End, DaemonError> {
        self.truncated = true;
        cancel_and_confirm(client, stream, probe).await?;
        Ok(End::TimedOut)
    }
}

/// Cancels a command and waits until the guest says that it has ended. An error means that it may
/// still run.
async fn cancel_and_confirm(
    client: &GuestClient,
    stream: &mut ExecHandle,
    probe: &PauseProbe,
) -> Result<(), DaemonError> {
    let expected_id = stream.input.stream_id();
    let request = AgentRequest::ExecCancel {
        stream_id: expected_id,
    };
    let reply = call_unpaused(client, request, CALL_TIMEOUT, probe).await;
    let ended = match reply.map(|reply| reply.body) {
        Ok(body) if is_exit_of(&body, expected_id) => true,
        // It ended first. Then its exit is on the way, or here already behind its output.
        Ok(AgentResponse::ErrorReply {
            code: ProtocolErrorCode::NotFound,
            ..
        }) => {
            let limit = probe.limit(CALL_TIMEOUT).await;
            let exit = async {
                loop {
                    match stream.output.recv().await {
                        Ok(StreamEvent::Data(_)) => {}
                        event => break event,
                    }
                }
            };
            tokio::select! {
                biased;
                event = exit => {
                    matches!(event, Ok(StreamEvent::Finished(end)) if is_exit_of(&end, expected_id))
                }
                () = limit.reached() => false,
            }
        }
        _ => false,
    };
    ended.then_some(()).ok_or_else(|| {
        DaemonError::undetermined("timed out and could not confirm the guest stopped the command")
    })
}

/// Whether `body` says that the command of stream `expected_id` has ended. An exit of another command
/// proves nothing about it.
fn is_exit_of(body: &AgentResponse, expected_id: u32) -> bool {
    matches!(body, AgentResponse::ExecExit { stream_id, .. } if *stream_id == expected_id)
}

fn redact(bytes: &[u8], secrets: &SecretEnv, truncated: bool) -> String {
    let values: Vec<&str> = secrets.0.values().map(String::as_str).collect();
    let mut text = sanitize_guest_output(&String::from_utf8_lossy(bytes), &values);
    if truncated {
        // The cut can leave the first part of a secret, which does not match the whole value.
        let partial = values
            .iter()
            .flat_map(|value| value.char_indices().map(|(end, _)| &value[..end]))
            .filter(|prefix| !prefix.is_empty() && text.ends_with(prefix))
            .map(str::len)
            .max();
        text.truncate(text.len() - partial.unwrap_or(0));
    }
    text
}

/// Packs `host_dir` without `.git` and `.mcp.json` and unpacks it in the guest. Returns the size of
/// the archive.
pub(crate) async fn sync_in(
    client: &GuestClient,
    host_dir: &Path,
    guest_dir: &str,
) -> Result<usize, DaemonError> {
    let source = host_dir.to_owned();
    let archive = blocking(move || pack_workspace_tar(&source, WorkspaceOptions::default()))
        .await
        .map_err(|err| DaemonError::usage(format!("pack {}: {err}", host_dir.display())))?;
    let request = AgentRequest::CopyInStart {
        dest_path: guest_dir.to_owned(),
        max_bytes: archive.len() as u64,
    };
    let (_, mut stream) = open(client, request).await?;
    let mut rest = archive.as_slice();
    while !rest.is_empty() {
        // If the guest has ended the copy, its reason is the next event.
        let Ok(sent) = stream.input.send(rest).await else {
            break;
        };
        rest = &rest[sent..];
    }
    if rest.is_empty() {
        let _ = stream.input.close().await;
    }
    match stream.output.recv().await.map_err(|err| lost(&err))? {
        StreamEvent::Finished(AgentResponse::CopyDone {
            bytes_transferred, ..
        }) if bytes_transferred == archive.len() as u64 => Ok(archive.len()),
        StreamEvent::Finished(AgentResponse::ErrorReply { message, .. }) => Err(
            DaemonError::infra(format!("copy into guest {guest_dir}: {message}")),
        ),
        _ => Err(unexpected()),
    }
}

/// Copies `guest_dir` into the existing empty directory `host_dir`, without `.git` and `.mcp.json`.
pub(crate) async fn sync_out(
    client: &GuestClient,
    guest_dir: &str,
    host_dir: &Path,
) -> Result<usize, DaemonError> {
    let options = WorkspaceOptions::default();
    let request = AgentRequest::CopyOutStart {
        src_path: guest_dir.to_owned(),
        max_bytes: options.max_bytes as u64,
    };
    let (_, stream) = open(client, request).await?;
    let (archive, end) = receive(stream, options.max_bytes).await?;
    match end {
        StreamEvent::Finished(AgentResponse::CopyDone {
            bytes_transferred, ..
        }) if bytes_transferred == archive.len() as u64 => {}
        StreamEvent::Finished(AgentResponse::ErrorReply { message, .. }) => {
            return Err(DaemonError::infra(format!(
                "copy out of guest {guest_dir}: {message}"
            )));
        }
        _ => return Err(unexpected()),
    }
    let (len, dest) = (archive.len(), host_dir.to_owned());
    blocking(move || extract_workspace_confined(&archive, &dest, WorkspaceOptions::default()))
        .await
        .map_err(|err| DaemonError::infra(format!("unpack {}: {err}", host_dir.display())))?;
    Ok(len)
}

/// Compares two host directories and writes the diff to `output`. Returns its size.
pub(crate) async fn write_diff(
    baseline: &Path,
    exported: &Path,
    output: &Path,
) -> Result<usize, DaemonError> {
    let paths = [baseline, exported, output].map(Path::to_owned);
    blocking(move || {
        let [baseline, exported, output] = paths;
        let diff = compute_host_diff(&baseline, &exported, WorkspaceOptions::default())?;
        std::fs::write(output, &diff)?;
        Ok(diff.len())
    })
    .await
    .map_err(|err| DaemonError::infra(format!("diff against {}: {err}", baseline.display())))
}

pub(crate) struct GuestScreenshot {
    pub png: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub backend: String,
}

fn desktop_state_from_error_code(code: ProtocolErrorCode) -> Option<DesktopState> {
    match code {
        ProtocolErrorCode::DesktopLocked => Some(DesktopState::DesktopLocked),
        ProtocolErrorCode::SecureDesktopActive => Some(DesktopState::SecureDesktopActive),
        _ => None,
    }
}

pub(crate) enum GuestScreenshotReply {
    Captured {
        screenshot: GuestScreenshot,
        desktop_state: DesktopState,
    },
    Failed {
        error: DaemonError,
        desktop_state: Option<DesktopState>,
    },
}

pub(crate) async fn screenshot(client: &GuestClient) -> GuestScreenshotReply {
    let request = AgentRequest::ScreenshotRequest {
        format: ScreenshotFormat::Png,
    };
    let reply = match client.call(request, CALL_TIMEOUT).await {
        Ok(reply) => reply,
        Err(err) => {
            return GuestScreenshotReply::Failed {
                error: lost(&err),
                desktop_state: None,
            };
        }
    };
    match reply {
        Reply {
            body:
                AgentResponse::ScreenshotReply {
                    width,
                    height,
                    backend,
                    desktop_state,
                    ..
                },
            stream: Some(stream),
        } => {
            let (png, end) = match receive(stream, MAX_PNG_BYTES).await {
                Ok(received) => received,
                Err(error) => {
                    return GuestScreenshotReply::Failed {
                        error,
                        desktop_state: None,
                    };
                }
            };
            if !matches!(end, StreamEvent::Closed) || !png.starts_with(b"\x89PNG\r\n\x1a\n") {
                return GuestScreenshotReply::Failed {
                    error: DaemonError::infra("the guest sent no complete PNG"),
                    desktop_state: Some(desktop_state),
                };
            }
            GuestScreenshotReply::Captured {
                screenshot: GuestScreenshot {
                    png,
                    width,
                    height,
                    backend,
                },
                desktop_state,
            }
        }
        Reply {
            body: AgentResponse::ErrorReply { code, message },
            ..
        } => GuestScreenshotReply::Failed {
            error: DaemonError::infra(format!("the guest refused: {message}")),
            desktop_state: desktop_state_from_error_code(code),
        },
        _ => GuestScreenshotReply::Failed {
            error: unexpected(),
            desktop_state: None,
        },
    }
}

/// Reads a stream until the guest ends it. Fails if it sends more than `limit` bytes.
async fn receive(
    mut stream: ExecHandle,
    limit: usize,
) -> Result<(Vec<u8>, StreamEvent), DaemonError> {
    let mut bytes = Vec::new();
    loop {
        match stream.output.recv().await.map_err(|err| lost(&err))? {
            StreamEvent::Data(frame) if frame.payload.len() <= limit - bytes.len() => {
                bytes.extend(frame.payload);
            }
            StreamEvent::Data(_) => {
                return Err(DaemonError::infra(format!(
                    "the guest sent more than {limit} bytes"
                )));
            }
            end => return Ok((bytes, end)),
        }
    }
}

pub(crate) enum GuiLaunchReply {
    Launched {
        pid: Option<u32>,
        desktop_state: DesktopState,
    },
    Failed {
        error: DaemonError,
        desktop_state: Option<DesktopState>,
    },
}

/// Sends a `GuiLaunch` request. Errors do not have the values of its `secret_env`, which a guest can
/// repeat in its replies.
pub(crate) async fn gui_launch(
    client: &GuestClient,
    request: AgentRequest,
    wait_ms: u64,
) -> GuiLaunchReply {
    let secrets = match &request {
        AgentRequest::GuiLaunch { secret_env, .. } => secret_env.clone(),
        _ => SecretEnv::default(),
    };
    match launch(client, request, wait_ms).await {
        launched @ GuiLaunchReply::Launched { .. } => launched,
        GuiLaunchReply::Failed {
            error,
            desktop_state,
        } => GuiLaunchReply::Failed {
            error: DaemonError {
                message: redact(error.message.as_bytes(), &secrets, false),
                ..error
            },
            desktop_state,
        },
    }
}

async fn launch(client: &GuestClient, request: AgentRequest, wait_ms: u64) -> GuiLaunchReply {
    // The agent answers after `wait_ms`, plus up to 10 seconds in its desktop helper.
    let limit = Duration::from_millis(wait_ms).min(DAY) + CALL_TIMEOUT * 3;
    let body = match client.call(request, limit).await {
        Ok(reply) => reply.body,
        Err(err) => {
            return GuiLaunchReply::Failed {
                error: lost(&err),
                desktop_state: None,
            };
        }
    };
    match body {
        AgentResponse::GuiLaunchReply {
            pid,
            launched: true,
            desktop_state,
            ..
        } => GuiLaunchReply::Launched { pid, desktop_state },
        AgentResponse::GuiLaunchReply {
            desktop_state,
            detail,
            ..
        } => {
            // Without a desktop the program never ran, so it is not at fault.
            let exit_code = if desktop_state == DesktopState::DesktopReady {
                GantryExitCode::GuestNonZero
            } else {
                GantryExitCode::InfraFailed
            };
            let detail = detail.unwrap_or_else(|| "no detail".to_owned());
            GuiLaunchReply::Failed {
                error: DaemonError::new(
                    exit_code,
                    format!("GUI launch failed with desktop {desktop_state:?}: {detail}"),
                ),
                desktop_state: Some(desktop_state),
            }
        }
        AgentResponse::ErrorReply { code, message } => GuiLaunchReply::Failed {
            error: DaemonError::infra(format!("GUI launch: {message}")),
            desktop_state: desktop_state_from_error_code(code),
        },
        _ => GuiLaunchReply::Failed {
            error: unexpected(),
            desktop_state: None,
        },
    }
}

/// Queries the guest agent's current desktop state without resetting the active Windows session.
pub(crate) async fn desktop_state(
    client: &GuestClient,
    probe: &PauseProbe,
) -> Result<DesktopState, DaemonError> {
    match call_unpaused(client, AgentRequest::DesktopStateQuery, CALL_TIMEOUT, probe)
        .await
        .map_err(|err| lost(&err))?
        .body
    {
        AgentResponse::DesktopStateReply { state, .. } => Ok(state),
        AgentResponse::ErrorReply { message, .. } => {
            Err(DaemonError::infra(format!("desktop state: {message}")))
        }
        _ => Err(unexpected()),
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> std::io::Result<T> {
    spawn_blocking(work).await.map_err(std::io::Error::other)?
}
