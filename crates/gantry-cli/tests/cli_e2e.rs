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
    assert!(text.contains("ip6 daddr @blocked_v6 drop\n        drop"));
    Ok(())
}
