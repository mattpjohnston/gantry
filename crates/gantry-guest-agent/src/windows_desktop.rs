//! The HKCU Run entry starts this process in the interactive user's session.
use crate::{
    server::error,
    session_broker::{BootToken, Desktop, DesktopReply, MAX_PNG_BYTES, serve_helper, unavailable},
    windows_command::{
        DxgiFrameAction, evaluate_dxgi_access_lost, evaluate_dxgi_frame, evaluate_dxgi_timeout,
        has_non_zero_pixel, plan_launch, validate_capture_dimensions,
    },
    windows_service::{PIPE, log_event},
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
    sync::{Mutex, PoisonError},
    time::{Duration, Instant as StdInstant},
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
    dxgi_duplication_api::{
        DxgiDuplicationApi, DxgiDuplicationFormat, DxgiDuplicationFrame, Error as DxgiError,
    },
    monitor::Monitor,
};
use winsafe::{
    HDESK,
    co::{DESKTOP_RIGHTS, EVENTLOG},
};

const EVENT_SOURCE: &str = "GantryDesktopHelper";
const EVENT_HELPER_REFUSED: u32 = 2001;
const EVENT_PIPE_CONNECT_ERROR: u32 = 2002;
const EVENT_CAPTURE_ERROR: u32 = 2003;

#[derive(Parser)]
struct Args {
    #[arg(long)]
    boot_token_file: PathBuf,
}

enum CaptureError {
    DisplayTooLarge(String),
    UnsupportedFormat(String),
    TimedOut,
    Failed(String),
}

enum CaptureStep {
    Done(DesktopReply),
    Continue,
    Break,
    Recreate,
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
        log_event(
            EVENT_SOURCE,
            EVENTLOG::ERROR_TYPE,
            EVENT_HELPER_REFUSED,
            "refusing to run desktop helper in Session 0 or an elevated token",
        );
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let initial = Duration::from_millis(100);
    let mut retry = initial;
    let mut last_connect_error: Option<String> = None;
    loop {
        match connect(&path) {
            Ok((pipe, token)) => {
                last_connect_error = None;
                // Assignment is atomic at process creation. Every descendant stays
                // in this job until pipe loss, even if its launcher exited first.
                let job = Job::create(&JobLimits::new().kill_on_close(true))?;
                let _ = serve_helper(pipe, &token, Interactive { session, job }).await;
                retry = initial;
            }
            Err(err) => {
                let detail = format!("desktop helper pipe connect failed: {err}");
                if last_connect_error.as_deref() != Some(detail.as_str()) {
                    log_event(
                        EVENT_SOURCE,
                        EVENTLOG::WARNING_TYPE,
                        EVENT_PIPE_CONNECT_ERROR,
                        &detail,
                    );
                    last_connect_error = Some(detail);
                }
            }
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
    fn session_id(&self) -> Option<u32> {
        Some(self.session)
    }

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
                let inherited_path: Vec<PathBuf> = env::var_os("PATH")
                    .map_or_else(Vec::new, |raw| env::split_paths(&raw).collect());
                let comspec = env::var_os("ComSpec").map(PathBuf::from);
                let plan = match plan_launch(
                    &argv,
                    cwd.as_deref().map(Path::new),
                    &env,
                    &secret_env.0,
                    comspec.as_deref(),
                    &inherited_path,
                    false,
                    Path::is_file,
                ) {
                    Ok(plan) => plan,
                    Err(err) => {
                        return Response::GuiLaunchReply {
                            pid: None,
                            launched: false,
                            desktop_state: self.probe(),
                            detail: Some(err.to_string()),
                        }
                        .into();
                    }
                };
                let mut command = Launch::new(plan.program);
                command.args(plan.args);
                command.create_no_window(plan.create_no_window);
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

static LAST_CAPTURE_ERROR: Mutex<Option<String>> = Mutex::new(None);

fn record_capture_error(event_type: EVENTLOG, detail: &str) {
    let mut last = LAST_CAPTURE_ERROR
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if last.as_deref() != Some(detail) {
        log_event(EVENT_SOURCE, event_type, EVENT_CAPTURE_ERROR, detail);
        *last = Some(detail.to_owned());
    }
}

fn clear_capture_error() {
    let mut last = LAST_CAPTURE_ERROR
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    *last = None;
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
        Ok(Ok(Ok(reply))) => {
            clear_capture_error();
            reply
        }
        Ok(Ok(Err(err))) => {
            let (code, message) = match err {
                CaptureError::DisplayTooLarge(msg) => (Code::QuotaExceeded, msg),
                CaptureError::UnsupportedFormat(msg) => (Code::Unsupported, msg),
                CaptureError::TimedOut => (Code::Timeout, "DXGI capture timed out".into()),
                CaptureError::Failed(msg) => (Code::Internal, msg),
            };
            record_capture_error(EVENTLOG::WARNING_TYPE, &message);
            error(code, &message).into()
        }
        Ok(Err(join_err)) => {
            let message = format!("DXGI capture worker failed: {join_err}");
            record_capture_error(EVENTLOG::ERROR_TYPE, &message);
            error(Code::Internal, "DXGI capture failed").into()
        }
        Err(_) => {
            record_capture_error(
                EVENTLOG::WARNING_TYPE,
                "DXGI capture timed out waiting for worker",
            );
            error(Code::Timeout, "DXGI capture timed out").into()
        }
    }
}

fn pack_bgra_to_rgb(bgra: &[u8]) -> Vec<u8> {
    bgra.as_chunks::<4>()
        .0
        .iter()
        .flat_map(|p| [p[2], p[1], p[0]])
        .collect()
}

fn encode_rgb_png(width: u32, height: u32, rgb: &[u8]) -> Result<DesktopReply, CaptureError> {
    let mut png = Vec::new();
    let mut encoder = png::Encoder::new(&mut png, width, height);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_compression(png::Compression::Fast);
    let mut writer = encoder
        .write_header()
        .map_err(|err| CaptureError::Failed(format!("PNG header failed: {err}")))?;
    writer
        .write_image_data(rgb)
        .map_err(|err| CaptureError::Failed(format!("PNG encoding failed: {err}")))?;
    writer
        .finish()
        .map_err(|err| CaptureError::Failed(format!("PNG finish failed: {err}")))?;
    if png.len() > MAX_PNG_BYTES {
        return Err(CaptureError::DisplayTooLarge(format!(
            "encoded PNG ({} bytes) exceeds maximum capture size of {MAX_PNG_BYTES} bytes",
            png.len()
        )));
    }
    Ok(DesktopReply {
        body: Response::ScreenshotReply {
            stream_id: 0,
            width,
            height,
            backend: "dxgi".into(),
            desktop_state: State::DesktopReady,
        },
        png,
    })
}

fn handle_acquired_frame(
    frame: &mut DxgiDuplicationFrame<'_>,
    scratch: &mut Vec<u8>,
    fallback: &mut Option<(u32, u32, Vec<u8>)>,
    deadline: StdInstant,
) -> Result<CaptureStep, CaptureError> {
    let (width, height) = (frame.width(), frame.height());
    if let Err(msg) = validate_capture_dimensions(width, height) {
        return Err(if width == 0 || height == 0 {
            CaptureError::Failed(msg)
        } else {
            CaptureError::DisplayTooLarge(msg)
        });
    }
    if frame.format() != DxgiDuplicationFormat::Bgra8 {
        return Err(CaptureError::UnsupportedFormat(format!(
            "unsupported DXGI pixel format: {:?}",
            frame.format()
        )));
    }
    let last_present_time = frame.frame_info().LastPresentTime;
    let buffer = frame
        .buffer()
        .map_err(|err| CaptureError::Failed(format!("DXGI frame map failed: {err}")))?;
    let bgra = buffer.as_nopadding_buffer(scratch);
    match evaluate_dxgi_frame(last_present_time, has_non_zero_pixel(bgra)) {
        DxgiFrameAction::Accept => {
            let rgb = pack_bgra_to_rgb(bgra);
            Ok(CaptureStep::Done(encode_rgb_png(width, height, &rgb)?))
        }
        DxgiFrameAction::SaveFallbackAndRetry => {
            *fallback = Some((width, height, pack_bgra_to_rgb(bgra)));
            if StdInstant::now() >= deadline {
                Ok(CaptureStep::Break)
            } else {
                Ok(CaptureStep::Continue)
            }
        }
        DxgiFrameAction::Retry => {
            if StdInstant::now() >= deadline {
                Ok(CaptureStep::Break)
            } else {
                Ok(CaptureStep::Continue)
            }
        }
        DxgiFrameAction::UseFallback | DxgiFrameAction::Recreate | DxgiFrameAction::Fail => Err(
            CaptureError::Failed("unexpected DXGI frame evaluation state".into()),
        ),
    }
}

fn capture() -> Result<DesktopReply, CaptureError> {
    const CAPTURE_BUDGET: Duration = Duration::from_secs(3);
    const ACQUIRE_TIMEOUT_MS: u32 = 250;

    let monitor = Monitor::primary()
        .map_err(|err| CaptureError::Failed(format!("primary monitor lookup failed: {err}")))?;
    let mut dxgi = DxgiDuplicationApi::new_options(monitor, &[DxgiDuplicationFormat::Bgra8])
        .map_err(|err| CaptureError::Failed(format!("DXGI duplication init failed: {err}")))?;
    let deadline = StdInstant::now() + CAPTURE_BUDGET;
    let mut fallback: Option<(u32, u32, Vec<u8>)> = None;
    let mut recreated = false;
    let mut scratch = Vec::new();

    loop {
        let remaining = deadline.saturating_duration_since(StdInstant::now());
        if remaining.is_zero() {
            break;
        }
        let acquire_ms = u32::try_from(remaining.as_millis())
            .unwrap_or(ACQUIRE_TIMEOUT_MS)
            .clamp(1, ACQUIRE_TIMEOUT_MS);

        // End the borrow of `dxgi` before handling `AccessLost`, because
        // `recreate_options` consumes `dxgi` by value.
        let step = match dxgi.acquire_next_frame(acquire_ms) {
            Ok(mut frame) => {
                handle_acquired_frame(&mut frame, &mut scratch, &mut fallback, deadline)?
            }
            Err(DxgiError::Timeout) => {
                match evaluate_dxgi_timeout(fallback.is_some(), StdInstant::now() < deadline) {
                    DxgiFrameAction::UseFallback => {
                        let Some((width, height, rgb)) = fallback.take() else {
                            return Err(CaptureError::TimedOut);
                        };
                        CaptureStep::Done(encode_rgb_png(width, height, &rgb)?)
                    }
                    DxgiFrameAction::Retry => CaptureStep::Continue,
                    DxgiFrameAction::Fail
                    | DxgiFrameAction::Accept
                    | DxgiFrameAction::SaveFallbackAndRetry
                    | DxgiFrameAction::Recreate => return Err(CaptureError::TimedOut),
                }
            }
            Err(DxgiError::AccessLost) => CaptureStep::Recreate,
            Err(err) => {
                return Err(CaptureError::Failed(format!(
                    "DXGI acquire_next_frame failed: {err}"
                )));
            }
        };

        match step {
            CaptureStep::Done(reply) => return Ok(reply),
            CaptureStep::Continue => {}
            CaptureStep::Break => break,
            CaptureStep::Recreate => match evaluate_dxgi_access_lost(recreated) {
                DxgiFrameAction::Recreate => {
                    recreated = true;
                    dxgi = dxgi
                        .recreate_options(&[DxgiDuplicationFormat::Bgra8])
                        .map_err(|err| {
                            CaptureError::Failed(format!("DXGI duplication recreate failed: {err}"))
                        })?;
                }
                DxgiFrameAction::Fail
                | DxgiFrameAction::Accept
                | DxgiFrameAction::SaveFallbackAndRetry
                | DxgiFrameAction::Retry
                | DxgiFrameAction::UseFallback => {
                    return Err(CaptureError::Failed(
                        "DXGI duplication access lost after recreate".into(),
                    ));
                }
            },
        }
    }

    if let Some((width, height, rgb)) = fallback {
        encode_rgb_png(width, height, &rgb)
    } else {
        Err(CaptureError::TimedOut)
    }
}
