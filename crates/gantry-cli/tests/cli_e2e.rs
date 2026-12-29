use std::error::Error;
use std::process::Command;

type TestResult = Result<(), Box<dyn Error>>;

fn gantry_bin() -> &'static str {
    env!("CARGO_BIN_EXE_gantry")
}

#[test]
fn doctor_json_reports_host_platform_and_checks() -> TestResult {
    let out = Command::new(gantry_bin())
        .args(["doctor", "--json"])
        .output()?;
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert!(parsed.get("readiness").is_some());
    assert!(parsed["readiness"]["checks"].is_array());
    Ok(())
}

#[test]
fn init_and_config_check_roundtrip_end_to_end() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("gantry.toml");

    let init = Command::new(gantry_bin())
        .args([
            "init",
            "mattpjohnston/rathlin",
            "--trust-tier",
            "peer",
            "--output",
        ])
        .arg(&cfg_path)
        .output()?;
    assert!(
        init.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(cfg_path.exists());

    let check = Command::new(gantry_bin())
        .args(["config", "check", "--json"])
        .arg(&cfg_path)
        .output()?;
    assert!(
        check.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&check.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&check.stdout)?;
    assert_eq!(parsed["host"]["trust_tier"], "unprivileged-peer");
    assert_eq!(parsed["repositories"][0]["repo"], "mattpjohnston/rathlin");
    Ok(())
}

#[test]
fn firewall_preview_renders_strict_offline_nftables() -> TestResult {
    let out = Command::new(gantry_bin())
        .args([
            "firewall",
            "preview",
            "--vm-id",
            "smoke01",
            "--tap",
            "gantry9",
            "--offline",
        ])
        .output()?;
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout)?;
    assert!(text.contains("table inet gantry_smoke01"));
    assert!(text.contains("100.64.0.0/10"));
    assert!(text.contains("meta nfproto ipv6 drop"));
    assert!(!text.contains("dport 53"));
    assert!(text.contains("ip daddr @blocked_v4 drop\n        drop"));
    Ok(())
}

#[test]
fn lease_create_idempotent_and_list_json_roundtrip() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let run_create = || -> Result<serde_json::Value, Box<dyn Error>> {
        let out = Command::new(gantry_bin())
            .arg("lease")
            .arg("--state-dir")
            .arg(tmp.path())
            .args([
                "create",
                "--owner",
                "oap:run_42",
                "--key",
                "oap:run_42:win",
                "--os",
                "windows",
                "--memory-mib",
                "8192",
                "--json",
            ])
            .output()?;
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(serde_json::from_slice(&out.stdout)?)
    };

    let first = run_create()?;
    let second = run_create()?;
    assert_eq!(first["created"], true);
    assert_eq!(second["created"], false);
    assert_eq!(first["lease"]["lease_id"], second["lease"]["lease_id"]);
    assert_eq!(first["lease"]["backend"], "qemu-desktop");

    let list_out = Command::new(gantry_bin())
        .arg("lease")
        .arg("--state-dir")
        .arg(tmp.path())
        .args(["list", "--owner", "oap:run_42", "--json"])
        .output()?;
    assert!(list_out.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&list_out.stdout)?;
    assert_eq!(listed.as_array().map(Vec::len), Some(1));
    Ok(())
}

/// Runs a command that must fail, and returns the error that it prints to stdout as JSON.
fn failure(
    args: &[&str],
    dir: &std::path::Path,
    code: i32,
) -> Result<serde_json::Value, Box<dyn Error>> {
    let out = Command::new(gantry_bin())
        .args(args)
        .current_dir(dir)
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN")
        .output()?;
    assert_eq!(out.status.code(), Some(code), "{args:?}: {out:?}");
    assert!(!out.stderr.is_empty(), "{args:?}");
    if !args.contains(&"--json") {
        assert!(out.stdout.is_empty(), "{args:?}: {out:?}");
        return Ok(serde_json::Value::Null);
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}

#[test]
fn host_commands_tell_usage_errors_from_host_failures() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    std::fs::write(dir.join("gantry.toml"), "host = 1")?;
    std::fs::write(dir.join("file"), "")?;
    for args in [
        &["config", "check", "--json"][..],
        &["config", "check", "missing.toml", "--json"],
        &["probe-scaleset", "a/b", "--json"],
        &[
            "lease",
            "--state-dir",
            "s",
            "create",
            "--owner",
            "",
            "--json",
        ],
        &["doctor", "--json", "--no-such-flag"],
        &["init", "a/b"],
        &["init", "not-a-repo", "--output", "new.toml"],
        &["firewall", "preview", "--vm-id", "a b"],
        &["no-such-command"],
        &[],
    ] {
        let err = failure(args, dir, 2)?;
        assert!(err.is_null() || err["outcome_kind"] == "usage", "{err}");
    }
    assert_eq!(
        std::fs::read_to_string(dir.join("gantry.toml"))?,
        "host = 1"
    );

    let err = failure(&["lease", "--state-dir", "file", "list", "--json"], dir, 70)?;
    assert_eq!(err["outcome_kind"], "infra_failed");
    failure(&["init", "a/b", "--output", "file/x.toml"], dir, 70)?;
    Ok(())
}

#[test]
fn help_and_version_exit_0() -> TestResult {
    for args in [&["--help"][..], &["--version"], &["exec", "--help"]] {
        let out = Command::new(gantry_bin()).args(args).output()?;
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        assert!(out.stderr.is_empty() && !out.stdout.is_empty(), "{args:?}");
    }
    Ok(())
}
