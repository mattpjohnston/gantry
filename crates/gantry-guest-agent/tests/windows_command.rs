#![forbid(unsafe_code)]

use anyhow::{Result, bail};
use gantry_guest_agent::windows_command::{
    DxgiFrameAction, MAX_CAPTURE_PIXELS, SessionChangeAction, WindowsLaunchPlan,
    evaluate_dxgi_access_lost, evaluate_dxgi_frame, evaluate_dxgi_timeout, filter_session_change,
    has_non_zero_pixel, is_batch_file, plan_launch, resolve_executable,
    validate_capture_dimensions,
};
use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
};

fn argv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn detects_batch_files_case_insensitively_with_windows_normalization() {
    for batch in [
        "run.cmd",
        "run.bat",
        "RUN.CMD",
        "Run.BaT",
        "script.cmd.",
        "script.bat   ",
        "script.CMD. .",
        r"C:\tools\deploy.cmd",
        "C:/tools/deploy.bat",
        r"\\server\share\build.CMD.",
    ] {
        assert!(
            is_batch_file(Path::new(batch)),
            "expected {batch:?} to be detected as batch"
        );
    }

    for non_batch in [
        "tool.exe",
        "tool",
        r"C:\dir.cmd\tool.exe",
        "C:/dir.bat/tool.exe",
        "script.cmd.exe",
        "script.bat.bak",
        "",
    ] {
        assert!(
            !is_batch_file(Path::new(non_batch)),
            "expected {non_batch:?} not to be detected as batch"
        );
    }
}

#[test]
fn validates_safe_batch_args_verbatim_with_at_prefix() -> Result<()> {
    let script = r"C:\my tools\a&b.cmd";
    let env = BTreeMap::new();
    let secret_env = BTreeMap::new();
    let plan = plan_launch(
        &argv(&[
            script,
            "plain",
            "--mode=prod",
            "a,b;c",
            "zz&ver x",
            "a|b c",
            "hello world",
            "tab\there",
            "",
        ]),
        None,
        &env,
        &secret_env,
        None,
        &[],
        true,
        |candidate| candidate == Path::new(script),
    )?;

    assert_eq!(
        plan,
        WindowsLaunchPlan {
            program: PathBuf::from(r"C:\Windows\System32\cmd.exe"),
            args: argv(&[
                "/d",
                "/e:on",
                "/v:off",
                "/c",
                "@",
                script,
                "plain",
                "--mode=prod",
                "a,b;c",
                "zz&ver x",
                "a|b c",
                "hello world",
                "tab\there",
                "",
            ]),
            create_no_window: true,
        }
    );
    Ok(())
}

#[test]
fn selects_comspec_override_and_rejects_unquoted_metachar_script_path() -> Result<()> {
    let safe_script = r"C:\my tools\a&b.cmd";
    let unquoted_metachar_script = r"C:\tools\a&b.cmd";
    let env = BTreeMap::new();
    let secret_env = BTreeMap::new();
    let plan = plan_launch(
        &argv(&[safe_script, "plain"]),
        None,
        &BTreeMap::from([("ComSpec".into(), r"D:\Env\cmd.exe".into())]),
        &BTreeMap::from([("comspec".into(), r"E:\Secret\cmd.exe".into())]),
        Some(Path::new(r"C:\Fallback\cmd.exe")),
        &[],
        false,
        |candidate| candidate == Path::new(safe_script),
    )?;
    assert_eq!(plan.program, PathBuf::from(r"E:\Secret\cmd.exe"));
    assert_eq!(
        plan.args,
        argv(&["/d", "/e:on", "/v:off", "/c", "@", safe_script, "plain"])
    );
    assert!(!plan.create_no_window);

    let fallback_plan = plan_launch(
        &argv(&[safe_script]),
        None,
        &env,
        &secret_env,
        Some(Path::new(r"C:\Fallback\cmd.exe")),
        &[],
        true,
        |candidate| candidate == Path::new(safe_script),
    )?;
    assert_eq!(fallback_plan.program, PathBuf::from(r"C:\Fallback\cmd.exe"));

    // Whitespace-containing script paths with `=`, `,`, `;` are quoted safely by `win-custody`.
    for quoted_delim_script in [
        r"C:\my tools\eq=dir\t.cmd",
        r"C:\my tools\co,dir\t.cmd",
        r"C:\my tools\se;dir\t.cmd",
    ] {
        let plan = plan_launch(
            &argv(&[quoted_delim_script]),
            None,
            &env,
            &secret_env,
            None,
            &[],
            true,
            |candidate| candidate == Path::new(quoted_delim_script),
        )?;
        assert_eq!(
            plan.args,
            argv(&["/d", "/e:on", "/v:off", "/c", "@", quoted_delim_script])
        );
    }

    // Relative forward-slash batch script paths normalize `/` to `\` for `cmd.exe`.
    for (input, expected) in [("./t.cmd", r".\t.cmd"), ("sub/t.cmd", r"sub\t.cmd")] {
        let plan = plan_launch(
            &argv(&[input]),
            None,
            &env,
            &secret_env,
            None,
            &[],
            true,
            |candidate| candidate == Path::new(input),
        )?;
        assert_eq!(
            plan.args,
            argv(&["/d", "/e:on", "/v:off", "/c", "@", expected])
        );
    }

    let Err(err) = plan_launch(
        &argv(&[unquoted_metachar_script]),
        None,
        &env,
        &secret_env,
        None,
        &[],
        true,
        |candidate| candidate == Path::new(unquoted_metachar_script),
    ) else {
        bail!("expected unquoted metacharacter batch script path to fail");
    };
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    Ok(())
}

#[test]
fn rejects_unsafe_batch_characters_without_leaking_values() -> Result<()> {
    const CANARY: &str = "SECRET_CANARY_9f8e7d";

    let env = BTreeMap::new();
    let secret_env = BTreeMap::new();
    let safe_script = r"C:\tools\run.cmd";

    for bad_arg in [
        format!(r#"{CANARY}"break"#),
        format!("%{CANARY}%"),
        format!("!{CANARY}!"),
        format!("hello !{CANARY}!"),
        format!("hello %{CANARY}%"),
        format!("{CANARY}\rcalc"),
        format!("{CANARY}\ncalc"),
        format!("{CANARY}\0tail"),
        format!("{CANARY}&ver"),
        format!("{CANARY}|hostname"),
        format!("{CANARY}>pwned.txt"),
        format!("{CANARY}<in.txt"),
        format!("{CANARY}^b"),
        format!("({CANARY})"),
        format!("{CANARY})"),
    ] {
        let result = plan_launch(
            &[safe_script.to_owned(), bad_arg],
            None,
            &env,
            &secret_env,
            None,
            &[],
            true,
            |candidate| candidate == Path::new(safe_script),
        );
        let Err(err) = result else {
            bail!("expected unsafe batch argument to fail");
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            !err.to_string().contains(CANARY),
            "error leaked argument value: {err}"
        );
    }

    for bad_script in [
        format!(r#"C:\tools\{CANARY}"x.cmd"#),
        format!(r"C:\tools\%{CANARY}%.cmd"),
        format!(r"C:\tools\!{CANARY}!.cmd"),
        format!("C:\\tools\\{CANARY}\r.cmd"),
        format!("C:\\tools\\{CANARY}\n.cmd"),
        format!("C:\\tools\\{CANARY}\0.cmd"),
        format!(r"C:\tools\{CANARY}&x.cmd"),
        format!(r"C:\tools\{CANARY}|x.cmd"),
        format!(r"C:\tools\{CANARY}^x.cmd"),
        format!(r"C:\tools\{CANARY}>x.cmd"),
        format!(r"C:\tools\{CANARY}<x.cmd"),
        format!(r"C:\tools\({CANARY}).cmd"),
        format!(r"C:\eq={CANARY}\t.cmd"),
        format!(r"C:\co,{CANARY}\t.cmd"),
        format!(r"C:\se;{CANARY}\t.cmd"),
    ] {
        let result = plan_launch(
            std::slice::from_ref(&bad_script),
            None,
            &env,
            &secret_env,
            None,
            &[],
            true,
            |candidate| candidate == Path::new(&bad_script),
        );
        let Err(err) = result else {
            bail!("expected unsafe batch script path to fail");
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            !err.to_string().contains(CANARY),
            "error leaked script path value: {err}"
        );
    }

    for empty in [Vec::new(), vec![String::new()]] {
        let Err(err) = plan_launch(&empty, None, &env, &secret_env, None, &[], true, |_| false)
        else {
            bail!("expected empty argv to fail");
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
    Ok(())
}

#[test]
fn non_batch_executables_pass_special_chars_verbatim_and_preserve_window_flag() -> Result<()> {
    let exe = r"C:\tools\app.exe";
    let env = BTreeMap::new();
    let secret_env = BTreeMap::new();
    let special_args = argv(&[
        exe,
        r#"quote"inside"#,
        "%PATH%",
        "line1\nline2",
        "a&b|c",
        "with spaces",
        "",
    ]);

    for create_no_window in [true, false] {
        let plan = plan_launch(
            &special_args,
            None,
            &env,
            &secret_env,
            None,
            &[],
            create_no_window,
            |candidate| candidate == Path::new(exe),
        )?;
        assert_eq!(plan.program, PathBuf::from(exe));
        assert_eq!(plan.args, special_args[1..]);
        assert_eq!(plan.create_no_window, create_no_window);
    }
    Ok(())
}

#[test]
fn resolves_bare_relative_and_absolute_paths_with_anti_hijacking_precedence() -> Result<()> {
    let cwd = Path::new(r"C:\work");
    let path_a = PathBuf::from(r"C:\PathA");
    let path_b = PathBuf::from(r"C:\PathB");

    // PATH is searched before cwd for bare names (anti-hijacking).
    let resolved = resolve_executable("tool", Some(cwd), std::slice::from_ref(&path_a), |p| {
        p == Path::new(r"C:\PathA\tool.exe") || p == Path::new(r"C:\work\tool.exe")
    });
    assert_eq!(resolved, PathBuf::from(r"C:\PathA\tool.exe"));

    // Falls back to cwd only when absent from PATH.
    let resolved = resolve_executable("tool", Some(cwd), std::slice::from_ref(&path_a), |p| {
        p == Path::new(r"C:\work\tool.cmd")
    });
    assert_eq!(resolved, PathBuf::from(r"C:\work\tool.cmd"));

    // Extension precedence inside a directory is .exe -> .cmd -> .bat.
    let resolved = resolve_executable("tool", None, std::slice::from_ref(&path_a), |p| {
        p == Path::new(r"C:\PathA\tool.cmd") || p == Path::new(r"C:\PathA\tool.bat")
    });
    assert_eq!(resolved, PathBuf::from(r"C:\PathA\tool.cmd"));

    let resolved = resolve_executable("tool", None, std::slice::from_ref(&path_a), |p| {
        p == Path::new(r"C:\PathA\tool.bat")
    });
    assert_eq!(resolved, PathBuf::from(r"C:\PathA\tool.bat"));

    // Explicit extension probes exact name only.
    let resolved = resolve_executable("tool.bat", None, std::slice::from_ref(&path_a), |p| {
        p == Path::new(r"C:\PathA\tool.exe")
    });
    assert_eq!(resolved, PathBuf::from("tool.bat"));

    // Multi-component relative path resolves against cwd and never searches PATH.
    let resolved = resolve_executable("./tool", Some(cwd), std::slice::from_ref(&path_a), |p| {
        p == Path::new(r"C:\PathA\tool.exe") || p == Path::new(r"C:\work\.\tool.cmd")
    });
    assert_eq!(resolved, PathBuf::from(r"C:\work\.\tool.cmd"));

    // Absolute path is probed directly without PATH or cwd search.
    let resolved = resolve_executable(
        r"C:\Abs\tool",
        Some(cwd),
        std::slice::from_ref(&path_a),
        |p| p == Path::new(r"C:\PathA\tool.exe") || p == Path::new(r"C:\Abs\tool.bat"),
    );
    assert_eq!(resolved, PathBuf::from(r"C:\Abs\tool.bat"));

    // Caller env PATH precedes inherited PATH, and secret_env PATH overrides env PATH.
    let env = BTreeMap::from([("PATH".into(), r"C:\EnvPath".into())]);
    let secret_env = BTreeMap::from([("path".into(), r"C:\SecretPath".into())]);
    let plan = plan_launch(
        &argv(&["tool", "arg1"]),
        Some(cwd),
        &env,
        &secret_env,
        None,
        &[path_a.clone(), path_b],
        true,
        |p| {
            p == Path::new(r"C:\SecretPath\tool.exe")
                || p == Path::new(r"C:\EnvPath\tool.exe")
                || p == Path::new(r"C:\PathA\tool.exe")
        },
    )?;
    assert_eq!(plan.program, PathBuf::from(r"C:\SecretPath\tool.exe"));

    let plan = plan_launch(
        &argv(&["tool", "arg1"]),
        Some(cwd),
        &env,
        &BTreeMap::new(),
        None,
        std::slice::from_ref(&path_a),
        true,
        |p| p == Path::new(r"C:\EnvPath\tool.exe") || p == Path::new(r"C:\PathA\tool.exe"),
    )?;
    assert_eq!(plan.program, PathBuf::from(r"C:\EnvPath\tool.exe"));
    Ok(())
}

#[test]
fn validates_capture_dimensions_at_exact_pixel_boundary() -> Result<()> {
    assert_eq!(MAX_CAPTURE_PIXELS, 11_184_810);

    // Accepted standard and exact-boundary resolutions (3315 * 3374 == 11_184_810).
    for (width, height) in [(1280, 720), (3840, 2160), (3315, 3374)] {
        if let Err(err) = validate_capture_dimensions(width, height) {
            bail!("expected {width}x{height} to be accepted: {err}");
        }
    }

    // Zero dimensions are rejected.
    for (width, height) in [(0, 720), (1280, 0), (0, 0)] {
        let Err(err) = validate_capture_dimensions(width, height) else {
            bail!("expected {width}x{height} to be rejected");
        };
        assert!(err.contains(&format!("{width}x{height}")), "message: {err}");
    }

    // Exact boundary + 1 (2761 * 4051 == 11_184_811), 5K, and overflow-prone u32::MAX^2.
    for (width, height) in [(2761, 4051), (5120, 2880), (u32::MAX, u32::MAX)] {
        let Err(err) = validate_capture_dimensions(width, height) else {
            bail!("expected {width}x{height} to be rejected");
        };
        assert!(err.contains(&format!("{width}x{height}")), "message: {err}");
        assert!(
            err.contains(&MAX_CAPTURE_PIXELS.to_string()),
            "message missing limit: {err}"
        );
    }
    Ok(())
}

#[test]
fn evaluates_dxgi_idle_desktop_retry_and_access_lost_decisions() {
    assert!(!has_non_zero_pixel(&[]));
    assert!(!has_non_zero_pixel(&[0, 0, 0, 0, 0, 0, 0, 0]));
    // Opaque all-black frames (alpha-only non-zero) are treated as blank.
    assert!(!has_non_zero_pixel(&[0, 0, 0, 255]));
    assert!(has_non_zero_pixel(&[1, 0, 0, 0]));
    assert!(has_non_zero_pixel(&[0, 1, 0, 255]));
    assert!(has_non_zero_pixel(&[0, 0, 1, 255]));

    assert_eq!(evaluate_dxgi_frame(12_345, false), DxgiFrameAction::Accept);
    assert_eq!(evaluate_dxgi_frame(12_345, true), DxgiFrameAction::Accept);
    assert_eq!(
        evaluate_dxgi_frame(0, true),
        DxgiFrameAction::SaveFallbackAndRetry
    );
    assert_eq!(evaluate_dxgi_frame(0, false), DxgiFrameAction::Retry);

    assert_eq!(
        evaluate_dxgi_timeout(true, true),
        DxgiFrameAction::UseFallback
    );
    assert_eq!(
        evaluate_dxgi_timeout(true, false),
        DxgiFrameAction::UseFallback
    );
    assert_eq!(evaluate_dxgi_timeout(false, true), DxgiFrameAction::Retry);
    assert_eq!(evaluate_dxgi_timeout(false, false), DxgiFrameAction::Fail);

    assert_eq!(evaluate_dxgi_access_lost(false), DxgiFrameAction::Recreate);
    assert_eq!(evaluate_dxgi_access_lost(true), DxgiFrameAction::Fail);
}

#[test]
fn filters_scm_session_changes_for_tracked_session() {
    const LOGON: u32 = 5;
    const LOGOFF: u32 = 6;
    const LOCK: u32 = 7;
    const UNLOCK: u32 = 8;

    // Unrelated session logoff/lock ignored while tracked session remains healthy on console.
    let helper_alive = [(1, "GANTRY-DESKTOP-HELPER.EXE")];
    assert_eq!(
        filter_session_change(LOGOFF, Some(1), Some(1), Some(&helper_alive)),
        SessionChangeAction::Ignore
    );
    let other_locked = [(1, "gantry-desktop-helper.exe"), (2, "LOGONUI.EXE")];
    assert_eq!(
        filter_session_change(LOCK, Some(1), Some(1), Some(&other_locked)),
        SessionChangeAction::Ignore
    );

    // Tracked session logoff/lock/unlock take effect.
    let helper_gone = [(2, "explorer.exe")];
    assert_eq!(
        filter_session_change(LOGOFF, Some(1), Some(1), Some(&helper_gone)),
        SessionChangeAction::DisconnectSession(1)
    );
    let tracked_locked = [(1, "LogonUI.exe")];
    assert_eq!(
        filter_session_change(LOCK, Some(1), Some(1), Some(&tracked_locked)),
        SessionChangeAction::Lock {
            session_id: Some(1),
            authoritative: true,
        }
    );
    // Never drop an unlock solely because LogonUI.exe is still exiting.
    assert_eq!(
        filter_session_change(UNLOCK, Some(1), Some(1), Some(&tracked_locked)),
        SessionChangeAction::Unlock {
            session_id: Some(1),
        }
    );
    assert_eq!(
        filter_session_change(UNLOCK, Some(1), Some(1), Some(&helper_alive)),
        SessionChangeAction::Unlock {
            session_id: Some(1),
        }
    );
    assert_eq!(
        filter_session_change(LOGON, Some(1), Some(1), Some(&helper_alive)),
        SessionChangeAction::Unlock {
            session_id: Some(1),
        }
    );

    // Fast user switch away from tracked session disconnects on logoff, locks as inferred
    // when LogonUI.exe is absent from session 1, and never drops an unlock event.
    assert_eq!(
        filter_session_change(LOGOFF, Some(1), Some(2), Some(&helper_alive)),
        SessionChangeAction::DisconnectSession(1)
    );
    assert_eq!(
        filter_session_change(LOCK, Some(1), Some(2), Some(&other_locked)),
        SessionChangeAction::Lock {
            session_id: Some(1),
            authoritative: false,
        }
    );
    assert_eq!(
        filter_session_change(UNLOCK, Some(1), Some(2), Some(&helper_alive)),
        SessionChangeAction::Unlock {
            session_id: Some(1),
        }
    );
}

#[test]
fn filters_scm_session_changes_when_untracked_or_snapshot_missing() {
    const LOGOFF: u32 = 6;
    const LOCK: u32 = 7;
    const UNLOCK: u32 = 8;

    let helper_alive = [(1, "GANTRY-DESKTOP-HELPER.EXE")];
    let other_locked = [(1, "gantry-desktop-helper.exe"), (2, "LOGONUI.EXE")];

    // Missing process snapshot fails closed as an inferred lock (recoverable on DesktopReady).
    assert_eq!(
        filter_session_change(LOGOFF, Some(1), Some(1), None),
        SessionChangeAction::DisconnectSession(1)
    );
    assert_eq!(
        filter_session_change(LOCK, Some(1), Some(1), None),
        SessionChangeAction::Lock {
            session_id: Some(1),
            authoritative: false,
        }
    );
    assert_eq!(
        filter_session_change(UNLOCK, Some(1), Some(1), None),
        SessionChangeAction::Unlock {
            session_id: Some(1),
        }
    );
    assert_eq!(
        filter_session_change(UNLOCK, Some(1), Some(2), None),
        SessionChangeAction::Unlock {
            session_id: Some(1),
        }
    );

    // Untracked session falls back to active console session when present, else global actions.
    assert_eq!(
        filter_session_change(LOCK, None, Some(1), Some(&other_locked)),
        SessionChangeAction::Ignore
    );
    assert_eq!(
        filter_session_change(LOCK, None, Some(1), None),
        SessionChangeAction::Lock {
            session_id: Some(1),
            authoritative: false,
        }
    );
    assert_eq!(
        filter_session_change(LOGOFF, None, Some(1), Some(&helper_alive)),
        SessionChangeAction::Ignore
    );
    assert_eq!(
        filter_session_change(LOGOFF, None, Some(1), None),
        SessionChangeAction::DisconnectSession(1)
    );
    assert_eq!(
        filter_session_change(LOGOFF, None, None, None),
        SessionChangeAction::DisconnectAll
    );
    assert_eq!(
        filter_session_change(LOCK, None, None, None),
        SessionChangeAction::Lock {
            session_id: None,
            authoritative: false,
        }
    );
    assert_eq!(
        filter_session_change(UNLOCK, None, None, None),
        SessionChangeAction::Unlock { session_id: None }
    );
    assert_eq!(
        filter_session_change(99, Some(1), Some(1), Some(&helper_alive)),
        SessionChangeAction::Ignore
    );
}
