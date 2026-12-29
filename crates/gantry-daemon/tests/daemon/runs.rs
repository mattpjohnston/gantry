use std::fs;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use gantry_guest_protocol::ProtocolError;
use gantry_policy::AdmissionMode;
use gantry_vm::{AdmissionWrapper, GantryExitCode, GantryReceipt, LeaseState, ScreenshotSource};
use serde_json::{Value, json};

use crate::support::{FakeGuest, Host, TestResult, eventually, sh, spec};

#[tokio::test]
async fn run_copies_the_workspace_reports_evidence_and_destroys_the_vm() -> TestResult {
    let host = Host::start_with(FakeGuest::with_desktop().await?, |_| {}).await?;
    let (input, output) = (host.path("in"), host.path("out"));
    fs::create_dir_all(input.join(".git"))?;
    fs::write(input.join(".git/config"), "token")?;
    fs::write(input.join(".mcp.json"), "token")?;
    fs::write(input.join("a.txt"), "before\n")?;
    let steps = json!([
        sh("ls -A; echo \"key=$API_KEY\"; echo after > a.txt; echo \"$API_KEY\" >&2"),
        {"kind": "screenshot", "name": "desk"},
    ]);
    let changes = json!({
        "workspace_in": input, "workspace_out": output, "compute_diff": true,
        "secret_env": {"API_KEY": "hunter2-canary"},
    });
    let (receipt, _) = host.run(spec(steps, changes)).await?;

    assert_eq!(
        (receipt.exit_code, receipt.outcome_kind.as_str()),
        (0, "ok")
    );
    let observed = &receipt.host_observed;
    assert!(observed.destroyed);
    assert_eq!(
        (observed.effective_memory_mib, observed.effective_vcpus),
        (64, 1)
    );
    assert_eq!(observed.egress_mode, "none");
    assert_eq!(observed.desktop_state.as_deref(), Some("desktop_ready"));
    let stdout = receipt.guest_reported.stdout_tail.as_deref();
    assert_eq!(stdout, Some("a.txt\nkey=[REDACTED]\n"));
    assert_eq!(receipt.guest_reported.exit_code, Some(0));
    assert_eq!(receipt.guest_reported.screenshots.len(), 1);
    assert_eq!(fs::read_to_string(output.join("a.txt"))?, "after\n");
    let diff = fs::read_to_string(observed.diff_path.as_ref().ok_or("no diff")?)?;
    assert!(diff.contains("-before\n+after\n"), "{diff}");

    let artifacts = observed.artifact_dir.as_ref().ok_or("no artifacts")?;
    let saved: GantryReceipt = serde_json::from_slice(&fs::read(artifacts.join("receipt.json"))?)?;
    assert_eq!(saved, receipt);
    for entry in fs::read_dir(artifacts)? {
        let raw = fs::read(entry?.path())?;
        assert!(!String::from_utf8_lossy(&raw).contains("hunter2"));
    }
    let lease = host.only_lease()?;
    assert_eq!(lease.state, LeaseState::Released);
    assert!(!lease.runtime_dir.exists());
    Ok(())
}

#[tokio::test]
async fn guest_failures_keep_their_own_exit_codes() -> TestResult {
    let host = Host::start().await?;
    let (receipt, message) = host
        .run(spec(json!([sh("exit 7"), sh("exit 0")]), json!({})))
        .await?;
    assert_eq!((receipt.exit_code, receipt.retryable), (1, false));
    assert_eq!(receipt.guest_reported.exit_code, Some(7));
    assert_eq!(message, "steps[0]: exited with 7");
    assert!(receipt.host_observed.destroyed);

    let mut allowed = sh("exit 7");
    allowed["allow_nonzero"] = json!(true);
    let steps = json!([allowed, sh("echo reached")]);
    let (receipt, _) = host.run(spec(steps, json!({}))).await?;
    assert_eq!(receipt.exit_code, 0);
    assert_eq!(
        receipt.guest_reported.stdout_tail.as_deref(),
        Some("reached\n")
    );

    let (receipt, _) = host.run(spec(json!([sh("kill -9 $$")]), json!({}))).await?;
    assert_eq!(
        (receipt.exit_code, receipt.guest_reported.exit_code),
        (1, None)
    );

    let mut slow = sh("echo partial; sleep 30");
    slow["timeout_secs"] = json!(1);
    let (receipt, _) = host.run(spec(json!([slow]), json!({}))).await?;
    assert_eq!(
        (receipt.exit_code, receipt.outcome_kind.as_str()),
        (124, "timed_out")
    );
    assert!(receipt.guest_reported.timed_out);
    assert_eq!(
        receipt.guest_reported.stdout_tail.as_deref(),
        Some("partial\n")
    );
    Ok(())
}

#[tokio::test]
async fn a_guest_lost_during_a_command_is_undetermined() -> TestResult {
    let host = Host::start().await?;
    let started = host.path("started");
    let script = format!("touch {}; sleep 30", started.display());
    let run = host.refused(json!({"type": "run", "spec": spec(json!([sh(&script)]), json!({}))}));
    let crash = async {
        eventually("command started", || Ok(started.exists())).await?;
        host.guest.crash();
        TestResult::Ok(())
    };
    let (err, crashed) = tokio::join!(run, crash);
    crashed?;
    let err = err?;
    assert_eq!(err.exit_code, GantryExitCode::Undetermined);
    let receipt = err.receipt.ok_or("no receipt")?;
    assert_eq!(
        (receipt.exit_code, receipt.host_observed.destroyed),
        (3, true)
    );
    assert_eq!(host.only_lease()?.state, LeaseState::Released);
    Ok(())
}

#[tokio::test]
async fn success_is_undetermined_until_teardown_is_proven() -> TestResult {
    let host = Host::start().await?;
    host.backend.fail_destroy.store(true, Ordering::Relaxed);
    let err = host
        .refused(json!({"type": "run", "spec": spec(json!([sh("true")]), json!({}))}))
        .await?;
    assert_eq!(err.exit_code, GantryExitCode::Undetermined);
    let receipt = err.receipt.ok_or("no receipt")?;
    assert_eq!(
        (receipt.exit_code, receipt.host_observed.destroyed),
        (3, false)
    );
    let lease = host.only_lease()?;
    assert_eq!(lease.state, LeaseState::Destroying);
    assert!(lease.pid.is_some() && lease.runtime_dir.join("rootfs.raw").exists());

    host.backend.fail_destroy.store(false, Ordering::Relaxed);
    let (released, pending) = host.reconcile().await?;
    assert_eq!((released, pending.len()), (vec![lease.lease_id], 0));
    assert!(!lease.runtime_dir.exists());
    Ok(())
}

#[tokio::test]
async fn a_failed_run_keeps_its_disk_but_not_its_vm() -> TestResult {
    let host = Host::start().await?;
    let changes = json!({"keep_on_fail_secs": 2});
    let (receipt, _) = host
        .run(spec(json!([sh("exit 1")]), changes.clone()))
        .await?;
    assert_eq!(
        (receipt.exit_code, receipt.host_observed.destroyed),
        (1, false)
    );
    assert!(receipt.host_observed.kept_until_epoch_s.is_some());
    let lease = host.only_lease()?;
    assert_eq!(
        (lease.state, lease.pid),
        (LeaseState::KeptForForensics, None)
    );
    assert_eq!(host.backend.destroys.load(Ordering::Relaxed), 1);
    let disk = lease.runtime_dir.join("kept/rootfs.raw");
    assert_eq!(fs::read_to_string(disk)?, "guest disk");

    eventually("retention ends", || {
        Ok(host.stored(&lease.lease_id)?.state == LeaseState::Released)
    })
    .await?;
    assert!(!lease.runtime_dir.exists());
    assert!(!lease.artifact_dir.ok_or("no artifacts")?.exists());

    // Nothing is kept after a success.
    let (receipt, _) = host.run(spec(json!([sh("true")]), changes)).await?;
    assert!(receipt.host_observed.destroyed);
    Ok(())
}

#[tokio::test]
async fn a_host_without_capacity_defers_the_run_and_works_without_cede() -> TestResult {
    let host = Host::start_with(FakeGuest::default(), |config| config.max_slots = 1).await?;
    let (lease, _) = host.create(json!({})).await?;
    let run = json!({"type": "run", "spec": spec(json!([sh("true")]), json!({}))});
    let err = host.refused(run.clone()).await?;
    assert_eq!(
        (err.exit_code, err.retryable),
        (GantryExitCode::Deferred, true)
    );
    let receipt = err.receipt.ok_or("no receipt")?;
    let observed = &receipt.host_observed;
    assert_eq!((receipt.exit_code, observed.destroyed), (75, true));
    assert_eq!(
        (observed.effective_memory_mib, observed.effective_vcpus),
        (0, 0)
    );
    assert_eq!(host.stored(&receipt.lease_id)?.state, LeaseState::Released);

    let destroy =
        json!({"type": "destroy_lease", "lease_id": lease.lease_id, "owner": lease.owner});
    host.request(destroy).await?;
    host.request(run).await?;
    let boots = host
        .backend
        .boots
        .lock()
        .map_err(|err| err.to_string())?
        .clone();
    assert_eq!(boots, [AdmissionWrapper::Direct; 2]);

    let starved = Host::start_with(FakeGuest::default(), |config| {
        config.politeness.min_free_memory_mib = u64::MAX;
    })
    .await?;
    let run = json!({"type": "run", "spec": spec(json!([sh("true")]), json!({}))});
    let err = starved.refused(run).await?;
    assert!(err.message.contains("LowMemoryHeadroom"), "{err}");
    Ok(())
}

#[tokio::test]
async fn only_cede_exit_75_is_a_deferral() -> TestResult {
    for (admission, expected) in [
        (AdmissionMode::Cede, GantryExitCode::Deferred),
        (AdmissionMode::FallbackHost, GantryExitCode::InfraFailed),
    ] {
        let host =
            Host::start_with(FakeGuest::default(), |config| config.admission = admission).await?;
        *host.backend.refuse.lock().map_err(|err| err.to_string())? = Some(75);
        let run = json!({"type": "run", "spec": spec(json!([sh("true")]), json!({}))});
        let err = host.refused(run).await?;
        assert_eq!(err.exit_code, expected);
        let boots = host
            .backend
            .boots
            .lock()
            .map_err(|err| err.to_string())?
            .clone();
        let through_cede = matches!(boots[..], [AdmissionWrapper::Cede { limit_mib: 576, .. }]);
        assert_eq!(through_cede, admission == AdmissionMode::Cede);
        let effective = err
            .receipt
            .ok_or("no receipt")?
            .host_observed
            .effective_memory_mib;
        assert_eq!(effective == 0, expected == GantryExitCode::Deferred);
        assert_eq!(host.only_lease()?.state, LeaseState::Released);
    }
    Ok(())
}

#[tokio::test]
async fn a_guest_that_never_answers_is_an_infrastructure_failure() -> TestResult {
    let host = Host::start().await?;
    host.guest.offline.store(true, Ordering::Relaxed);
    let run = json!({"type": "run", "spec": spec(json!([sh("true")]), json!({}))});
    let err = host.refused(run).await?;
    assert_eq!(err.exit_code, GantryExitCode::InfraFailed);
    assert!(
        err.message
            .contains(&ProtocolError::Disconnected.to_string()),
        "{err}"
    );
    assert!(err.receipt.ok_or("no receipt")?.host_observed.destroyed);
    Ok(())
}

fn shot(name: &str, source: &str) -> Value {
    json!({"kind": "screenshot", "name": name, "source": source})
}

#[tokio::test]
async fn screenshots_are_filed_by_who_captured_them() -> TestResult {
    let host = Host::start_with(FakeGuest::with_desktop().await?, |_| {}).await?;
    let steps = json!([
        shot("one", "auto"),
        shot("two", "guest"),
        shot("three", "host")
    ]);
    let (receipt, _) = host.run(spec(steps, json!({}))).await?;
    let guest = &receipt.guest_reported.screenshots;
    assert_eq!(guest.len(), 2);
    assert!(
        guest
            .iter()
            .all(|shot| shot.source == ScreenshotSource::GuestDxgi)
    );
    assert_eq!(
        (guest[0].width, fs::read(&guest[0].path)?.len()),
        (Some(640), 100_000)
    );
    let [three] = &receipt.host_observed.screenshots[..] else {
        return Err("expected one host screenshot".into());
    };
    assert_eq!(three.source, ScreenshotSource::HostQmp);
    assert_eq!(fs::read_to_string(&three.path)?, "P6 host frame");

    host.guest.lock_desktop();
    let (receipt, _) = host
        .run(spec(json!([shot("locked", "auto")]), json!({})))
        .await?;
    assert_eq!(receipt.host_observed.screenshots.len(), 1);
    assert_eq!(receipt.guest_reported.screenshots.len(), 0);

    let run = |mode| json!({"type": "run", "spec": spec(json!([shot("x", mode)]), json!({}))});
    let err = host.refused(run("guest")).await?;
    assert_eq!(err.exit_code, GantryExitCode::InfraFailed);
    host.backend.no_display.store(true, Ordering::Relaxed);
    let err = host.refused(run("auto")).await?;
    assert!(
        err.message.contains("no display") && err.message.contains("desktop"),
        "{err}"
    );
    Ok(())
}

#[tokio::test]
async fn the_hard_ttl_ends_a_run() -> TestResult {
    let host = Host::start().await?;
    let started = Instant::now();
    let changes = json!({"ttl_secs": 2, "idle_timeout_secs": 1});
    let (receipt, message) = host.run(spec(json!([sh("sleep 30")]), changes)).await?;
    assert_eq!(
        (receipt.exit_code, receipt.host_observed.destroyed),
        (124, true)
    );
    assert!(message.contains("hard TTL"), "{message}");
    assert!(started.elapsed() < Duration::from_secs(10));
    Ok(())
}

#[tokio::test]
async fn a_repeated_run_returns_the_receipt_of_the_first() -> TestResult {
    let host = Host::start().await?;
    let log = host.path("log");
    let steps = json!([sh(&format!("echo ran >> {}; sleep 1", log.display()))]);
    let run = spec(steps, json!({"idempotency_key": "k"}));
    let (first, second) = tokio::join!(host.run(run.clone()), host.run(run));
    assert_eq!(first?.0, second?.0);
    assert_eq!(fs::read_to_string(log)?, "ran\n");
    Ok(())
}

#[tokio::test]
async fn bad_host_paths_are_refused_before_a_vm_boots() -> TestResult {
    let host = Host::start().await?;
    fs::write(host.path("file"), "")?;
    for changes in [
        json!({"workspace_in": "relative"}),
        json!({"workspace_in": host.path("missing")}),
        json!({"workspace_out": host.path("file")}),
        json!({"workspace_out": host.dir.path()}),
    ] {
        let run = json!({"type": "run", "spec": spec(json!([sh("true")]), changes)});
        assert_eq!(host.refused(run).await?.exit_code, GantryExitCode::Usage);
    }
    assert!(
        host.backend
            .boots
            .lock()
            .map_err(|err| err.to_string())?
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn shutdown_interrupts_a_run_and_still_destroys_its_vm() -> TestResult {
    let host = Host::start().await?;
    let client = host.client.clone();
    let request = json!({"type": "run", "spec": spec(json!([sh("sleep 30")]), json!({}))});
    let request = serde_json::from_value(request)?;
    let run = tokio::spawn(async move { client.request(&request).await });
    host.wait_for_state(LeaseState::Running).await?;
    let state_dir = host.config.state_dir.clone();
    let _keep = std::sync::Arc::clone(&host.dir);
    host.stop().await?;
    let err = run.await?.err().ok_or("the run was not interrupted")?;
    assert_eq!(err.exit_code, GantryExitCode::Undetermined);
    assert!(err.receipt.ok_or("no receipt")?.host_observed.destroyed);
    assert!(!state_dir.join("gantryd.sock").exists());
    Ok(())
}
