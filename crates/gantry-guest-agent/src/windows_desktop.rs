//! The HKCU Run entry starts this process in the interactive user's session.
use crate::{
    server::error,
    session_broker::{BootToken, Desktop, DesktopReply, MAX_PNG_BYTES, serve_helper, unavailable},
    windows_service::PIPE,
};
use async_trait::async_trait;
use clap::Parser;
use gantry_guest_protocol::{
    AgentRequest as Request, AgentResponse as Response, DesktopState as State,
    ProtocolErrorCode as Code,
};
use std::{
    env, io,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    net::windows::named_pipe::{ClientOptions, NamedPipeClient},
    sync::Semaphore,
    task::spawn_blocking,
    time::{Instant, sleep, sleep_until, timeout},
};
use win_custody::{
    Job, JobLimits, Launch, ObjectSecurityDescriptor, OwnedSid, active_console_session_id,
    current_session_id, current_user_sid_string, session_processes,
};
use windows_capture::{
    dxgi_duplication_api::{DxgiDuplicationApi, DxgiDuplicationFormat},
    monitor::Monitor,
};
use winsafe::{HDESK, co::DESKTOP_RIGHTS};

#[derive(Parser)]
struct Args {
    #[arg(long)]
    boot_token_file: PathBuf,
}

fn connect(path: &Path) -> io::Result<(NamedPipeClient, BootToken)> {
    let token = BootToken::parse(&std::fs::read(path)?)?;
    let pipe = ClientOptions::new().open(PIPE)?;
    // Don't send the boot secret to a pipe squatter during service restart.
    // A console instance may run as the helper's own user.
    let owner = ObjectSecurityDescriptor::query_kernel_object(&pipe)?
        .owner()
        .map_err(io::Error::other)?;
    if !owner.matches(&OwnedSid::from_string("SY")?)
        && !owner.matches(&OwnedSid::from_string("BA")?)
        && !owner.matches(&OwnedSid::from_string(&current_user_sid_string()?)?)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok((pipe, token))
}

#[tokio::main(worker_threads = 2)]
pub async fn run() -> io::Result<()> {
    let path = Args::parse().boot_token_file;
    let session = current_session_id()?;
    if session == 0 || win_custody::is_elevated()? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let initial = Duration::from_millis(100);
    let mut retry = initial;
    loop {
        if let Ok((pipe, token)) = connect(&path) {
            // Assignment is atomic at process creation. Every descendant stays
            // in this job until pipe loss, even if its launcher exited first.
            let job = Job::create(&JobLimits::new().kill_on_close(true))?;
            let _ = serve_helper(pipe, &token, Interactive { session, job }).await;
            retry = initial;
        }
        sleep(retry).await;
        retry = (retry * 2).min(Duration::from_secs(2));
    }
}

struct Interactive {
    session: u32,
    job: Job,
}

#[async_trait]
impl Desktop for Interactive {
    fn probe(&self) -> State {
        if active_console_session_id() != Some(self.session) {
            return State::DesktopLocked;
        }
        if HDESK::OpenInputDesktop(None, false, DESKTOP_RIGHTS::READOBJECTS).is_ok() {
            return State::DesktopReady;
        }
        // Both lock and elevation can deny access to the input desktop.
        // SCM lock events take precedence over this fallback in the broker.
        if session_processes().is_ok_and(|list| {
            list.iter().any(|p| {
                p.session_id == self.session
                    && p.name
                        .as_ref()
                        .is_some_and(|n| n.eq_ignore_ascii_case("LogonUI.exe"))
            })
        }) {
            State::DesktopLocked
        } else {
            State::SecureDesktopActive
        }
    }

    async fn handle(&self, request: Request) -> DesktopReply {
        let state = self.probe();
        if state != State::DesktopReady {
            return unavailable(state).into();
        }
        match request {
            Request::GuiLaunch {
                argv,
                cwd,
                env,
                secret_env,
                wait_ms,
            } if crate::exec::valid(&argv) => {
                let mut command = Launch::new(executable(&argv[0]));
                command.args(&argv[1..]);
                if let Some(dir) = cwd {
                    command.current_dir(dir);
                }
                for (key, value) in env.into_iter().chain(secret_env.0) {
                    command.env(key, value);
                }
                let result = launch(command, &self.job, wait_ms).await;
                Response::GuiLaunchReply {
                    pid: result.as_ref().ok().copied(),
                    launched: result.is_ok(),
                    desktop_state: self.probe(),
                    detail: result.err().map(String::from),
                }
                .into()
            }
            Request::ScreenshotRequest { .. } => {
                let result = screenshot().await;
                let state = self.probe();
                if state == State::DesktopReady {
                    result
                } else {
                    unavailable(state).into()
                }
            }
            _ => error(Code::InvalidRequest, "invalid desktop command").into(),
        }
    }
}

// Launch uses CreateProcess with an explicit application path.
fn executable(name: &str) -> PathBuf {
    let mut path = PathBuf::from(name);
    if path.extension().is_none() {
        path.set_extension("exe");
    }
    if path.components().count() == 1
        && let Some(dirs) = env::var_os("PATH")
        && let Some(found) = env::split_paths(&dirs)
            .map(|dir| dir.join(&path))
            .find(|candidate| candidate.is_file())
    {
        return found;
    }
    path
}

async fn launch(mut command: Launch<'_>, job: &Job, wait_ms: u64) -> Result<u32, &'static str> {
    let child = command
        .spawn_in_job(job)
        .map_err(|_| "could not start GUI program")?;
    let end = Instant::now() + crate::exec::millis(wait_ms);
    loop {
        match child
            .exit_code()
            .map_err(|_| "could not query GUI program")?
        {
            Some(0) => {
                sleep_until(end).await;
                break;
            }
            Some(_) => return Err("GUI program failed during wait_ms"),
            None if Instant::now() >= end => break,
            None => sleep_until(end.min(Instant::now() + Duration::from_millis(20))).await,
        }
    }
    child.pid().map_err(|_| "could not query GUI PID")
}

async fn screenshot() -> DesktopReply {
    // A hung display driver must not stall probes or accumulate blocked threads.
    static SLOT: Semaphore = Semaphore::const_new(1);
    let Ok(permit) = SLOT.try_acquire() else {
        return error(Code::Timeout, "capture busy").into();
    };
    let worker = spawn_blocking(move || {
        let _permit = permit;
        capture()
    });
    match timeout(Duration::from_secs(4), worker).await {
        Ok(Ok(Ok(reply))) => reply,
        Ok(_) => error(Code::Internal, "DXGI capture failed").into(),
        Err(_) => error(Code::Timeout, "DXGI capture timed out").into(),
    }
}

fn capture() -> io::Result<DesktopReply> {
    let monitor = Monitor::primary().map_err(io::Error::other)?;
    let mut dxgi = DxgiDuplicationApi::new_options(monitor, &[DxgiDuplicationFormat::Bgra8])
        .map_err(io::Error::other)?;
    for _ in 0..4 {
        let mut frame = dxgi.acquire_next_frame(500).map_err(io::Error::other)?;
        if frame.frame_info().LastPresentTime == 0 {
            continue;
        }
        let (width, height) = (frame.width(), frame.height());
        if u64::from(width) * u64::from(height) > (MAX_PNG_BYTES / 3) as u64
            || frame.format() != DxgiDuplicationFormat::Bgra8
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let buffer = frame.buffer().map_err(io::Error::other)?;
        let mut scratch = Vec::new();
        let rgb: Vec<u8> = buffer
            .as_nopadding_buffer(&mut scratch)
            .as_chunks::<4>()
            .0
            .iter()
            .flat_map(|p| [p[2], p[1], p[0]])
            .collect();
        let mut png = Vec::new();
        let mut encoder = png::Encoder::new(&mut png, width, height);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_compression(png::Compression::Fast);
        encoder.write_header()?.write_image_data(&rgb)?;
        return Ok(DesktopReply {
            body: Response::ScreenshotReply {
                stream_id: 0,
                width,
                height,
                backend: "dxgi".into(),
                desktop_state: State::DesktopReady,
            },
            png,
        });
    }
    Err(io::ErrorKind::TimedOut.into())
}
