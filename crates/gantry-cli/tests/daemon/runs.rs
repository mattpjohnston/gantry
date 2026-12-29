use std::fs;
use std::sync::atomic::Ordering;
use std::time::Duration;

use gantry_daemon::{DaemonError, DaemonResponse};
use gantry_vm::{GantryExitCode, GantryReceipt};
use serde_json::json;

use crate::support::{Host, TestResult, eventually, finish, gantry, sh, spec, stand_in};

#[tokio::test]
async fn a_spec_file_runs_and_reports_a_receipt() -> TestResult {
    let host = Host::start().await?;
    host.write("in/a.txt", "before\n")?;
    let mut run = spec(json!([
        sh("echo key=$API_KEY; echo $API_KEY >&2; echo after > a.txt"),
        {"kind": "screenshot", "name": "desk"},
    ]));
    // Relative to where the command runs, and not to where the daemon does.
    run["workspace_in"] = json!("in");
    run["workspace_out"] = json!("out");
    run["compute_diff"] = json!(true);
    run["secret_env"] = json!({"API_KEY": "hunter2-canary"});
    host.write("spec.json", run.to_string())?;

    let done = host.run("run --spec spec.json --json").await?.exits(0);
    assert!(!done.stdout.contains("hunter2"), "{done:?}");
    let receipt: GantryReceipt = done.json()?;
    assert_eq!(receipt.schema, GantryReceipt::SCHEMA_V1);
    assert_eq!(
        (receipt.exit_code, receipt.outcome_kind.as_str()),
        (0, "ok")
    );
    assert!(receipt.host_observed.destroyed);
    assert_eq!(
        receipt.guest_reported.stdout_tail.as_deref(),
        Some("key=[REDACTED]\n")
    );
    assert_eq!(fs::read_to_string(host.path("out/a.txt"))?, "after\n");

    // A new VM would not have these files.
    fs::remove_dir_all(host.path("guest"))?;
    fs::remove_dir_all(host.path("out"))?;
    let done = host.run("run --spec spec.json").await?.exits(0);
    assert!(!done.stdout.contains("hunter2"), "{done:?}");
    let expected = [
        "lease_id",
        "owner",
        "run-1",
        "os",
        "linux",
        "backend",
        "fake-vmm",
        "outcome",
        "ok",
        "exit_code",
        "destroyed",
        "true",
        "artifact_dir",
        "screenshot",
        "desk.png",
        "guest_dxgi",
        "diff_path",
        "workspace.diff",
        "guest stdout",
        "key=[REDACTED]",
        "guest stderr",
    ];
    for text in expected {
        assert!(done.stdout.contains(text), "no {text} in {}", done.stdout);
    }
    Ok(())
}

#[tokio::test]
async fn a_run_exits_with_the_code_of_its_receipt() -> TestResult {
    let host = Host::start().await?;
    let mut slow = sh("echo partial; sleep 30");
    slow["timeout_secs"] = json!(1);
    for (step, code, outcome, tail) in [
        (sh("true"), 0, "ok", ""),
        (sh("echo bad; exit 7"), 1, "guest_nonzero", "bad\n"),
        (slow, 124, "timed_out", "partial\n"),
    ] {
        let done = host.run_spec(&spec(json!([step]))).await?.exits(code);
        let receipt: GantryReceipt = done.json()?;
        assert_eq!(
            (receipt.exit_code, receipt.outcome_kind.as_str()),
            (code, outcome)
        );
        assert_eq!(receipt.guest_reported.stdout_tail.as_deref(), Some(tail));
    }

    let mut kept = spec(json!([sh("exit 1")]));
    kept["keep_on_fail_secs"] = json!(600);
    host.write("spec.json", kept.to_string())?;
    let done = host.run("run --spec spec.json").await?.exits(1);
    assert!(done.stdout.contains("kept_until"), "{done:?}");
    assert!(done.stderr.contains("steps[0]: exited with 1"), "{done:?}");
    Ok(())
}

/// Checks a run that failed for other reasons than its command.
fn receipt_of(done: &crate::support::Finished, code: GantryExitCode) -> TestResult<GantryReceipt> {
    let receipt: GantryReceipt = done.json()?;
    assert_eq!(
        (receipt.exit_code, receipt.outcome_kind.as_str()),
        (code.code(), code.outcome_kind())
    );
    Ok(receipt)
}

#[tokio::test]
async fn a_success_whose_teardown_is_unproven_exits_3() -> TestResult {
    let host = Host::start().await?;
    host.vmm.fail_destroy.store(true, Ordering::Relaxed);
    let done = host.run_spec(&spec(json!([sh("true")]))).await?.exits(3);
    let receipt = receipt_of(&done, GantryExitCode::Undetermined)?;
    assert!(!receipt.host_observed.destroyed);
    assert!(done.stderr.contains("the VMM did not stop"), "{done:?}");

    let listed = host.run("daemon reconcile").await?.exits(3);
    assert!(listed.stdout.contains(&receipt.lease_id), "{listed:?}");
    assert!(listed.stderr.contains("pending: 1"), "{listed:?}");
    let listed = host.run("daemon reconcile --json").await?.exits(3);
    let listed: serde_json::Value = listed.json()?;
    assert_eq!(listed["type"], "reconciled");
    assert_eq!(listed["pending"], json!([receipt.lease_id]));
    host.vmm.fail_destroy.store(false, Ordering::Relaxed);
    let reconciled = host.run("daemon reconcile --json").await?.exits(0);
    let reconciled: serde_json::Value = reconciled.json()?;
    assert_eq!(reconciled["released"], json!([receipt.lease_id]));
    assert_eq!(reconciled["pending"], json!([]));
    Ok(())
}

#[tokio::test]
async fn a_guest_lost_during_a_run_exits_3() -> TestResult {
    let host = Host::start().await?;
    let started = host.path("started");
    let run = spec(json!([sh(&format!(
        "touch {}; sleep 30",
        started.display()
    ))]));
    let crash = async {
        eventually("command started", || Ok(started.exists())).await?;
        host.vmm.crash_guests();
        TestResult::Ok(())
    };
    let (done, crashed) = tokio::join!(host.run_spec(&run), crash);
    crashed?;
    let receipt = receipt_of(&done?.exits(3), GantryExitCode::Undetermined)?;
    assert!(receipt.host_observed.destroyed);
    Ok(())
}

#[tokio::test]
async fn a_host_without_room_exits_75() -> TestResult {
    let host = Host::start_with(|config| config.max_slots = 1).await?;
    host.create("").await?;
    let run = spec(json!([sh("true")]));
    let done = host.run_spec(&run).await?.exits(75);
    let receipt = receipt_of(&done, GantryExitCode::Deferred)?;
    assert!(receipt.retryable && receipt.host_observed.destroyed);

    host.write("spec.json", run.to_string())?;
    let done = host.run("run --spec spec.json").await?.exits(75);
    assert!(done.stdout.contains("deferred"), "{done:?}");
    assert!(done.stderr.contains("VM slots are in use"), "{done:?}");
    Ok(())
}

#[tokio::test]
async fn a_guest_that_never_answers_exits_70() -> TestResult {
    let host = Host::start_with(|config| config.ready_timeout = Duration::from_millis(100)).await?;
    host.vmm.no_agent.store(true, Ordering::Relaxed);
    let done = host.run_spec(&spec(json!([sh("true")]))).await?.exits(70);
    assert!(receipt_of(&done, GantryExitCode::InfraFailed)?.retryable);
    // The daemon did answer.
    assert!(!done.stderr.contains("gantry daemon serve"), "{done:?}");
    Ok(())
}

#[tokio::test]
async fn filtered_networking_exits_77_without_a_receipt() -> TestResult {
    let host = Host::start().await?;
    let mut run = spec(json!([sh("true")]));
    run["network"] = json!({
        "mode": "filtered", "tap_device": "tap0", "guest_ip": "10.0.0.2", "host_ip": "10.0.0.1",
        "cache_proxy_port": null, "allow_host_dns": false,
    });
    let done = host.run_spec(&run).await?.exits(77);
    let err: DaemonError = done.json()?;
    assert_eq!(err.exit_code, GantryExitCode::PolicyDenied);
    assert!(err.receipt.is_none() && err.message.contains("filtered"));
    Ok(())
}

#[tokio::test]
async fn a_bad_spec_exits_2_without_a_daemon() -> TestResult {
    let dir = tempfile::tempdir()?;
    let with = |field: &str, value| {
        let mut run = spec(json!([sh("true")]));
        run[field] = value;
        run.to_string()
    };
    for (text, problem) in [
        ("{".to_owned(), "unexpected end of JSON input"),
        (with("ttl_seconds", json!(5)), "invalid run spec schema"),
        (with("steps", json!([])), "steps must not be empty"),
        (with("compute_diff", json!(true)), "compute_diff requires"),
        (with("workspace_in", json!("")), "host path"),
        (with("secret_env", json!("CANARY")), "value details omitted"),
        (
            with("secret_env", json!({"KEY": ["CANARY"]})),
            "value details omitted",
        ),
        (
            with("secret_env", json!({"KEY": 77_123_456})),
            "value details omitted",
        ),
        (
            r#"{"secret_env":"CANARY",}"#.to_owned(),
            "at line 1, column ",
        ),
        (
            r#"{"secret_env":{"KEY":"v"},"secret_env":"CANARY"}"#.to_owned(),
            "value details omitted",
        ),
        (
            r#"{"secret_env":"CANARY","secret_env":{}}"#.to_owned(),
            "value details omitted",
        ),
        // The key is escaped, so the text does not contain its name.
        (
            r#"{"\u0073ecret_env":"CANARY"}"#.to_owned(),
            "invalid run spec schema",
        ),
        (
            r#"{"secret_env":{"KEY":"CANARY"},}"#.to_owned(),
            "invalid JSON syntax at line 1, column ",
        ),
        // The mistake is elsewhere.
        (
            r#"{"secret_env":{"KEY":"v"},"steps":"CANARY"}"#.to_owned(),
            "value details omitted",
        ),
    ] {
        let mut command = gantry(dir.path());
        command.args(["run", "--spec", "-", "--json", "--state-dir", "nowhere"]);
        let done = finish(&mut command, &text).await?.exits(2);
        let err: DaemonError = done.json()?;
        assert_eq!(err.exit_code, GantryExitCode::Usage);
        assert!(err.message.contains(problem), "{err}");
        assert!(done.stderr.contains(problem), "{done:?}");
        for secret in ["CANARY", "77123456"] {
            assert!(!format!("{done:?}").contains(secret), "{done:?}");
        }
    }

    let mut command = gantry(dir.path());
    command.args(["run", "--spec", "missing.json"]);
    let done = finish(&mut command, "").await?.exits(2);
    assert!(done.stdout.is_empty() && done.stderr.contains("missing.json"));
    Ok(())
}

#[tokio::test]
async fn a_receipt_for_people_has_the_facts_of_the_json_receipt() -> TestResult {
    let dir = tempfile::tempdir()?;
    let receipt: GantryReceipt = serde_json::from_value(json!({
        "schema": "gantry.receipt/v1", "lease_id": "lease-9", "owner": "run-1", "os": "windows",
        "backend": "qemu-desktop", "outcome_kind": "guest_nonzero", "exit_code": 1,
        "retryable": false,
        "host_observed": {
            "effective_memory_mib": 8192, "effective_vcpus": 6, "egress_mode": "mediated",
            "image_digest": "sha256:abc", "started_at_epoch_s": 1_700_000_000,
            "finished_at_epoch_s": 1_700_000_032, "desktop_state": "desktop_locked",
            "screenshots": [], "diff_path": null, "artifact_dir": null, "destroyed": false,
            "kept_until_epoch_s": null,
        },
        "guest_reported": {
            "exit_code": 7, "stdout_tail": null, "stderr_tail": null, "timed_out": false,
            "screenshots": [],
        },
        "permitted_next_actions": ["inspect", "destroy"],
    }))?;
    stand_in(&dir.path().join("d.sock"), move |_| {
        DaemonResponse::RunFinished {
            receipt: Box::new(receipt.clone()),
            message: Some("steps[0]: exited with 7".to_owned()),
        }
    })?;
    let mut command = gantry(dir.path());
    command.args(["run", "--spec", "-", "--socket", "d.sock"]);
    let text = spec(json!([sh("exit 7")])).to_string();
    let done = finish(&mut command, &text).await?.exits(1);
    let fields: Vec<(&str, &str)> = done
        .stdout
        .lines()
        .filter_map(|line| line.split_once(' '))
        .map(|(name, value)| (name, value.trim()))
        .collect();
    for field in [
        ("destroyed", "false"),
        ("guest_exit_code", "7"),
        ("vcpus", "6"),
        ("memory", "8192 MiB"),
        ("egress", "mediated"),
        ("image_digest", "sha256:abc"),
        ("started_at", "1700000000"),
        ("finished_at", "1700000032 (after 32 s)"),
        ("desktop_state", "desktop_locked"),
        ("next_actions", "inspect, destroy"),
    ] {
        assert!(fields.contains(&field), "no {field:?} in {}", done.stdout);
    }
    Ok(())
}
