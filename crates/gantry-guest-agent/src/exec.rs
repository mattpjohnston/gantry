use crate::server::{Input, Stream};
use gantry_guest_protocol::{AgentRequest, AgentResponse, DesktopState, FrameKind, ProtocolError};
use std::{collections::BTreeMap, process::Stdio, time::Duration};
use tokio::{
    io::AsyncReadExt,
    process::Command,
    sync::oneshot,
    time::{Instant, sleep, sleep_until, timeout_at},
};

#[cfg(windows)]
pub(crate) mod windows;

pub(crate) fn valid(argv: &[String]) -> bool {
    argv.first().is_some_and(|s| !s.is_empty())
}

fn command(argv: &[String], cwd: Option<String>, env: BTreeMap<String, String>) -> Command {
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..]).envs(env);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    #[cfg(unix)]
    cmd.process_group(0);
    cmd
}

/// At most a day, so that a huge request cannot overflow a deadline.
pub(crate) fn millis(ms: u64) -> Duration {
    Duration::from_millis(ms.min(86_400_000))
}

/// Replies once `wait_ms` has passed, or as soon as the program fails. A program
/// that exits cleanly in that time counts as launched, because many launchers
/// hand over to another process. The program outlives the session.
pub(crate) async fn launch(
    argv: Vec<String>,
    cwd: Option<String>,
    env: BTreeMap<String, String>,
    wait_ms: u64,
    desktop_state: DesktopState,
) -> AgentResponse {
    let mut pid = None;
    let detail = if !valid(&argv) {
        Some("missing GUI program")
    } else if desktop_state != DesktopState::DesktopReady {
        Some("no graphical session")
    } else if let Ok(mut child) = command(&argv, cwd, env)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        let started = child.id();
        // Detached, so the program is reaped even if this reply is abandoned.
        let mut exit = tokio::spawn(async move { child.wait().await });
        let end = Instant::now() + millis(wait_ms);
        if let Ok(Ok(Ok(status))) = timeout_at(end, &mut exit).await
            && !status.success()
        {
            Some("GUI program failed during wait_ms")
        } else {
            sleep_until(end).await;
            pid = started;
            None
        }
    } else {
        Some("could not start GUI program")
    };
    AgentResponse::GuiLaunchReply {
        pid,
        launched: pid.is_some(),
        desktop_state,
        detail: detail.map(String::from),
    }
}

#[cfg(not(windows))]
struct Group(tokio::process::Child);

#[cfg(not(windows))]
impl Group {
    async fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        self.0.wait().await
    }

    fn kill(&mut self) {
        #[cfg(unix)]
        if let Some(id) = self
            .0
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .and_then(rustix::process::Pid::from_raw)
        {
            use rustix::process::{Signal, kill_process_group};
            let _ = kill_process_group(id, Signal::TERM);
            let _ = kill_process_group(id, Signal::KILL);
        }
        let _ = self.0.start_kill();
    }
}

#[cfg(not(windows))]
impl Drop for Group {
    fn drop(&mut self) {
        if self.0.id().is_some() {
            self.kill();
        }
    }
}

/// Runs until the program exits and both output pipes close, so a background
/// child that keeps either pipe delays the reply. Timeout, cancel and disconnect
/// kill the Unix process group or close the Windows job.
///
/// `truncated` means the host may not have all the output, because it passed
/// `max_output_bytes` or because a timeout or cancel came before both pipes
/// closed. The exit status is the program's own if it had already exited.
pub(crate) async fn run(
    stream: &Stream,
    body: AgentRequest,
    input: Input,
    mut stop: oneshot::Receiver<()>,
) -> Result<AgentResponse, ProtocolError> {
    // A cancel that came first must not let the program run even briefly.
    if !matches!(stop.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
        return Ok(AgentResponse::ExecExit {
            stream_id: stream.id,
            code: None,
            signal: None,
            timed_out: false,
            truncated: true,
        });
    }
    let AgentRequest::ExecStart {
        argv,
        cwd,
        env,
        secret_env,
        timeout_ms,
        max_output_bytes,
        ..
    } = body
    else {
        return Err(ProtocolError::Invalid);
    };
    #[cfg(windows)]
    let (mut group, stdin, mut stdout, mut stderr) =
        windows::Group::spawn(&argv, cwd, env, secret_env)?;
    #[cfg(not(windows))]
    let (mut group, stdin, mut stdout, mut stderr) = {
        let mut child = command(&argv, cwd, env)
            .envs(secret_env.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let stdin = child.stdin.take().ok_or(ProtocolError::Invalid)?;
        let stdout = child.stdout.take().ok_or(ProtocolError::Invalid)?;
        let stderr = child.stderr.take().ok_or(ProtocolError::Invalid)?;
        (Group(child), stdin, stdout, stderr)
    };
    let mut remaining = usize::try_from(max_output_bytes).unwrap_or(usize::MAX);
    let mut truncated = false;
    let (mut read_out, mut read_err) = (true, true);
    // On Unix keep the leader unreaped until both pipes close, even if only a
    // grandchild still owns them. Its process group remains safe to signal.
    let output = async {
        let (mut out, mut err) = (vec![0; 8192], vec![0; 8192]);
        while read_out || read_err {
            let (kind, data) = tokio::select! {
                n = stdout.read(&mut out), if read_out => {
                    let n = n?;
                    read_out = n != 0;
                    (FrameKind::ExecStdout, &out[..n])
                }
                n = stderr.read(&mut err), if read_err => {
                    let n = n?;
                    read_err = n != 0;
                    (FrameKind::ExecStderr, &err[..n])
                }
            };
            let count = remaining.min(data.len());
            remaining -= count;
            truncated |= count < data.len();
            stream.data(kind, &data[..count]).await?;
        }
        Ok::<_, ProtocolError>(group.wait().await?)
    };
    let mut timed_out = false;
    let status = tokio::select! {
        status = output => Some(status?),
        _ = stop => None,
        () = sleep(millis(timeout_ms)) => { timed_out = true; None },
        Err(e) = stream.feed(input, stdin, None) => return Err(e),
    };
    let status = if let Some(status) = status {
        status
    } else {
        // Each chunk is delivered before the next read, so EOF on both pipes
        // is the only proof that nothing was left behind.
        truncated |= read_out || read_err;
        group.kill();
        group.wait().await?
    };
    #[cfg(unix)]
    let signal = std::os::unix::process::ExitStatusExt::signal(&status);
    #[cfg(not(unix))]
    let signal = None;
    Ok(AgentResponse::ExecExit {
        stream_id: stream.id,
        code: status.code(),
        signal,
        timed_out,
        truncated,
    })
}
