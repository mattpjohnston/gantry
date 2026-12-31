//! Pure, OS-independent Windows command planning, capture bounds, DXGI retry
//! decisions, and SCM session-change filtering.
//!
//! Kept free of `#[cfg(windows)]` so Linux CI verifies every rule alongside
//! Windows cross-compilation.

use crate::session_broker::MAX_PNG_BYTES;
use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
};

const DEFAULT_COMSPEC: &str = r"C:\Windows\System32\cmd.exe";
const CANDIDATE_EXTENSIONS: [&str; 3] = [".exe", ".cmd", ".bat"];

const WTS_SESSION_LOGON: u32 = 5;
const WTS_SESSION_LOGOFF: u32 = 6;
const WTS_SESSION_LOCK: u32 = 7;
const WTS_SESSION_UNLOCK: u32 = 8;

const HELPER_IMAGE: &str = "gantry-desktop-helper.exe";
const LOGON_UI_IMAGE: &str = "LogonUI.exe";

/// Maximum pixel count whose uncompressed 24-bit RGB buffer fits within
/// [`MAX_PNG_BYTES`].
pub const MAX_CAPTURE_PIXELS: u64 = (MAX_PNG_BYTES / 3) as u64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsLaunchPlan {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub create_no_window: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DxgiFrameAction {
    Accept,
    SaveFallbackAndRetry,
    Retry,
    UseFallback,
    Recreate,
    Fail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionChangeAction {
    Ignore,
    Lock {
        session_id: Option<u32>,
        authoritative: bool,
    },
    Unlock {
        session_id: Option<u32>,
    },
    DisconnectSession(u32),
    DisconnectAll,
}

fn has_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn is_windows_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    if matches!(bytes.first(), Some(b'\\' | b'/')) {
        return true;
    }
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

fn windows_file_name(path: &str) -> &str {
    if let Some(pos) = path.rfind(['/', '\\']) {
        &path[pos + 1..]
    } else if has_drive_prefix(path) {
        &path[2..]
    } else {
        path
    }
}

fn has_extension(path: &str) -> bool {
    let file = windows_file_name(path);
    if matches!(file, "" | "." | "..") {
        return false;
    }
    file.rfind('.').is_some_and(|dot| dot > 0)
}

fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    haystack
        .len()
        .checked_sub(suffix.len())
        .and_then(|start| haystack.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

fn candidate_names(name: &str) -> Vec<String> {
    if has_extension(name) {
        vec![name.to_owned()]
    } else {
        CANDIDATE_EXTENSIONS
            .iter()
            .map(|ext| format!("{name}{ext}"))
            .collect()
    }
}

fn join_dir(dir: &Path, relative: &str) -> PathBuf {
    let Some(base) = dir.to_str() else {
        return dir.join(relative);
    };
    if base.is_empty() {
        return PathBuf::from(relative);
    }
    let use_backslash = cfg!(windows) || base.contains('\\') || has_drive_prefix(base);
    if !use_backslash {
        return dir.join(relative);
    }
    let mut joined = String::with_capacity(base.len() + 1 + relative.len());
    joined.push_str(base);
    if !base.ends_with(['\\', '/']) {
        joined.push('\\');
    }
    for ch in relative.chars() {
        joined.push(if ch == '/' { '\\' } else { ch });
    }
    PathBuf::from(joined)
}

fn lookup_env_ci<'a>(
    env: &'a BTreeMap<String, String>,
    secret_env: &'a BTreeMap<String, String>,
    key: &str,
) -> Option<&'a str> {
    env.iter()
        .chain(secret_env)
        .rev()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

fn split_windows_path(raw: &str) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for ch in raw.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => {
                if !current.is_empty() {
                    dirs.push(PathBuf::from(std::mem::take(&mut current)));
                }
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        dirs.push(PathBuf::from(current));
    }
    dirs
}

fn validate_batch_token(token: &str, label: &str, reject_delimiters: bool) -> io::Result<()> {
    for ch in token.chars() {
        let reason = match ch {
            '\0' => "NUL byte",
            '\r' | '\n' => "CR/LF newline",
            '"' => "double quote",
            '%' => "percent sign (cmd.exe variable expansion)",
            '!' => "exclamation mark (cmd.exe delayed expansion)",
            _ => continue,
        };
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} cannot be passed safely to a Windows batch script: contains {reason}"),
        ));
    }
    // `win-custody::Launch` only wraps empty strings and strings containing
    // whitespace in double quotes. Caret-escaping unquoted tokens is unsafe
    // because the outer `cmd.exe` strips carets before the batch script
    // re-parses `%1`/`%*`.
    let will_be_quoted = token.is_empty()
        || token
            .chars()
            .any(|ch| matches!(ch, ' ' | '\t' | '\x0b' | '\x0c'));
    if !will_be_quoted {
        for ch in token.chars() {
            let reason = match ch {
                '&' => "ampersand (&)",
                '|' => "pipe (|)",
                '<' => "input redirect (<)",
                '>' => "output redirect (>)",
                '^' => "caret (^)",
                '(' | ')' => "parenthesis",
                // `cmd.exe` splits an unquoted command name at `=`, `,`, or `;`,
                // which can execute a different script on disk.
                '=' if reject_delimiters => "equals sign (=)",
                ',' if reject_delimiters => "comma (,)",
                ';' if reject_delimiters => "semicolon (;)",
                _ => continue,
            };
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{label} cannot pass unquoted cmd.exe metacharacter {reason} to a Windows batch script without quotes"
                ),
            ));
        }
    }
    Ok(())
}

/// Returns `true` when `path` names a Windows `.cmd` or `.bat` batch file after
/// applying Windows trailing dot/space normalization to the filename component.
pub fn is_batch_file(path: &Path) -> bool {
    let text = path.to_string_lossy();
    let trimmed = windows_file_name(&text).trim_end_matches(['.', ' ']);
    ends_with_ignore_ascii_case(trimmed, ".cmd") || ends_with_ignore_ascii_case(trimmed, ".bat")
}

/// Resolves an executable or batch path using Windows extension precedence
/// (`.exe`, `.cmd`, `.bat`), searching `search_paths` before `cwd` for bare
/// names to resist working-directory hijacking.
pub fn resolve_executable(
    name: &str,
    cwd: Option<&Path>,
    search_paths: &[PathBuf],
    file_exists: impl Fn(&Path) -> bool,
) -> PathBuf {
    if name.is_empty() {
        return PathBuf::new();
    }
    let candidates = candidate_names(name);
    let fallback = candidates.first().map_or(name, String::as_str);
    let cwd = cwd.filter(|dir| !dir.as_os_str().is_empty());

    if is_windows_absolute(name) || has_drive_prefix(name) {
        for candidate in &candidates {
            let path = PathBuf::from(candidate);
            if file_exists(&path) {
                return path;
            }
        }
        return PathBuf::from(fallback);
    }

    if name.contains(['/', '\\']) {
        if let Some(dir) = cwd {
            for candidate in &candidates {
                let path = join_dir(dir, candidate);
                if file_exists(&path) {
                    return path;
                }
            }
            return join_dir(dir, fallback);
        }
        for candidate in &candidates {
            let path = PathBuf::from(candidate);
            if file_exists(&path) {
                return path;
            }
        }
        return PathBuf::from(fallback);
    }

    for dir in search_paths {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for candidate in &candidates {
            let path = join_dir(dir, candidate);
            if file_exists(&path) {
                return path;
            }
        }
    }
    if let Some(dir) = cwd {
        for candidate in &candidates {
            let path = join_dir(dir, candidate);
            if file_exists(&path) {
                return path;
            }
        }
    }
    PathBuf::from(fallback)
}

/// Plans a `CreateProcess` launch for `argv`, wrapping `.cmd`/`.bat` scripts
/// through `ComSpec` with fail-closed metacharacter validation and escaping.
#[allow(clippy::too_many_arguments)] // 2026-12-31: explicit pure inputs keep launch planning deterministic and OS-independent.
pub fn plan_launch(
    argv: &[String],
    cwd: Option<&Path>,
    env: &BTreeMap<String, String>,
    secret_env: &BTreeMap<String, String>,
    comspec: Option<&Path>,
    search_paths: &[PathBuf],
    create_no_window: bool,
    file_exists: impl Fn(&Path) -> bool,
) -> io::Result<WindowsLaunchPlan> {
    let Some(program_arg) = argv.first().filter(|arg| !arg.is_empty()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "command requires a non-empty program name",
        ));
    };

    let mut effective_paths = Vec::new();
    if let Some(caller_path) = lookup_env_ci(env, secret_env, "PATH") {
        effective_paths.extend(split_windows_path(caller_path));
    }
    effective_paths.extend(
        search_paths
            .iter()
            .filter(|dir| !dir.as_os_str().is_empty())
            .cloned(),
    );

    let resolved = resolve_executable(program_arg, cwd, &effective_paths, file_exists);
    if !is_batch_file(&resolved) {
        return Ok(WindowsLaunchPlan {
            program: resolved,
            args: argv[1..].to_vec(),
            create_no_window,
        });
    }

    let Some(script) = resolved.to_str() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "batch script path must be valid UTF-8",
        ));
    };
    validate_batch_token(script, "batch script path", true)?;

    let shell = lookup_env_ci(env, secret_env, "ComSpec")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            comspec
                .filter(|path| !path.as_os_str().is_empty())
                .map(Path::to_path_buf)
        })
        .unwrap_or_else(|| PathBuf::from(DEFAULT_COMSPEC));

    // `@` ensures the command tail after `/c` never begins with `"`, preventing
    // `cmd.exe /c` from stripping outer quotes when both the script path and an
    // argument contain spaces, without `call`'s double-expansion behavior.
    let mut cmd_args = Vec::with_capacity(6 + argv.len().saturating_sub(1));
    cmd_args.extend(
        ["/d", "/e:on", "/v:off", "/c", "@"]
            .into_iter()
            .map(String::from),
    );
    // Normalize `/` to `\` in script paths so relative paths like `./t.cmd`
    // (with no `cwd`) do not fail in `cmd.exe` with `'.' is not recognized`.
    cmd_args.push(script.replace('/', "\\"));
    for arg in &argv[1..] {
        // `,`, `;`, and `=` remain allowed in unquoted arguments: `%*` keeps
        // them intact while `%1`/`%2` split per standard `cmd.exe` batch rules.
        validate_batch_token(arg, "batch argument", false)?;
        cmd_args.push(arg.clone());
    }

    Ok(WindowsLaunchPlan {
        program: shell,
        args: cmd_args,
        create_no_window,
    })
}

/// Validates screenshot frame dimensions before allocating RGB/PNG buffers.
pub fn validate_capture_dimensions(width: u32, height: u32) -> Result<(), String> {
    if width == 0 || height == 0 {
        return Err(format!(
            "display resolution {width}x{height} must have non-zero width and height"
        ));
    }
    let pixels = u64::from(width).saturating_mul(u64::from(height));
    if pixels > MAX_CAPTURE_PIXELS {
        return Err(format!(
            "display resolution {width}x{height} ({pixels} pixels) exceeds maximum of {MAX_CAPTURE_PIXELS} pixels ({MAX_PNG_BYTES} byte PNG limit)"
        ));
    }
    Ok(())
}

/// Returns `true` when at least one pixel in a packed BGRA frame buffer has a
/// non-zero color channel (B, G, or R), ignoring alpha so opaque all-black
/// frames are treated as blank.
pub fn has_non_zero_pixel(bgra: &[u8]) -> bool {
    bgra.as_chunks::<4>()
        .0
        .iter()
        .any(|pixel| (pixel[0] | pixel[1] | pixel[2]) != 0)
}

/// Decides how to handle a DXGI frame based on `LastPresentTime` and whether
/// the captured surface contains any non-zero pixel data.
pub fn evaluate_dxgi_frame(last_present_time: i64, has_non_zero_pixel: bool) -> DxgiFrameAction {
    if last_present_time != 0 {
        DxgiFrameAction::Accept
    } else if has_non_zero_pixel {
        DxgiFrameAction::SaveFallbackAndRetry
    } else {
        DxgiFrameAction::Retry
    }
}

/// Decides how to handle a DXGI `AcquireNextFrame` timeout.
pub fn evaluate_dxgi_timeout(has_fallback: bool, budget_remaining: bool) -> DxgiFrameAction {
    if has_fallback {
        DxgiFrameAction::UseFallback
    } else if budget_remaining {
        DxgiFrameAction::Retry
    } else {
        DxgiFrameAction::Fail
    }
}

/// Decides whether a DXGI `AccessLost` error may trigger a single duplication
/// recreate.
pub fn evaluate_dxgi_access_lost(already_recreated: bool) -> DxgiFrameAction {
    if already_recreated {
        DxgiFrameAction::Fail
    } else {
        DxgiFrameAction::Recreate
    }
}

fn has_process_in_session(processes: &[(u32, &str)], session_id: u32, image: &str) -> bool {
    processes
        .iter()
        .any(|&(sid, name)| sid == session_id && name.eq_ignore_ascii_case(image))
}

fn has_process_in_other_session(processes: &[(u32, &str)], session_id: u32, image: &str) -> bool {
    processes
        .iter()
        .any(|&(sid, name)| sid != session_id && name.eq_ignore_ascii_case(image))
}

/// Filters a Windows SCM `SERVICE_CONTROL_SESSIONCHANGE` event against the
/// tracked helper session, active console session, and WTS process snapshot.
pub fn filter_session_change(
    event_type: u32,
    tracked_session: Option<u32>,
    active_console_session: Option<u32>,
    processes: Option<&[(u32, &str)]>,
) -> SessionChangeAction {
    let target = match tracked_session {
        Some(sid) => Some((sid, active_console_session == Some(sid))),
        None => active_console_session.map(|console_sid| (console_sid, true)),
    };

    if let Some((sid, is_active_console)) = target {
        return match event_type {
            WTS_SESSION_LOGOFF => {
                let helper_alive = is_active_console
                    && processes
                        .is_some_and(|list| has_process_in_session(list, sid, HELPER_IMAGE));
                if helper_alive {
                    SessionChangeAction::Ignore
                } else {
                    SessionChangeAction::DisconnectSession(sid)
                }
            }
            WTS_SESSION_LOCK => {
                let tracked_has_logon_ui =
                    processes.is_some_and(|list| has_process_in_session(list, sid, LOGON_UI_IMAGE));
                let other_session_locked = is_active_console
                    && processes.is_some_and(|list| {
                        has_process_in_other_session(list, sid, LOGON_UI_IMAGE)
                            && !tracked_has_logon_ui
                    });
                if other_session_locked {
                    SessionChangeAction::Ignore
                } else {
                    SessionChangeAction::Lock {
                        session_id: Some(sid),
                        // Only lock authoritatively when `LogonUI.exe` is confirmed in `sid`, so
                        // an off-console lock cannot strand a session after `tscon` return.
                        authoritative: tracked_has_logon_ui,
                    }
                }
            }
            WTS_SESSION_LOGON | WTS_SESSION_UNLOCK => {
                // Never drop an unlock on lingering `LogonUI.exe` or off-console state; the helper
                // only emits `DesktopReady` from the active console, so `UserLoggedOn` stays safe.
                SessionChangeAction::Unlock {
                    session_id: Some(sid),
                }
            }
            _ => SessionChangeAction::Ignore,
        };
    }

    match event_type {
        WTS_SESSION_LOGOFF => SessionChangeAction::DisconnectAll,
        WTS_SESSION_LOCK => SessionChangeAction::Lock {
            session_id: None,
            authoritative: false,
        },
        WTS_SESSION_LOGON | WTS_SESSION_UNLOCK => SessionChangeAction::Unlock { session_id: None },
        _ => SessionChangeAction::Ignore,
    }
}
