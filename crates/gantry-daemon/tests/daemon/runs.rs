use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use gantry_daemon::{Backends, DaemonResponse, GuestConnector, LeaseManager};
use gantry_guest_protocol::{
    AgentRequest, AgentResponse, AsyncIo, DesktopState, Frame, PROTOCOL_VERSION, ProtocolError,
    ProtocolErrorCode, RpcRequest, RpcResponse, read_frame, write_frame,
};
use gantry_policy::AdmissionMode;
use gantry_vm::{
    AdmissionWrapper, GantryExitCode, GantryReceipt, LaunchMode, LeaseRecord, LeaseState,
    ScreenshotSource,
};
use serde_json::{Value, json};

use crate::support::{
    FakeBackend, FakeGuest, Host, NO_FILES, OWNER, TestResult, eventually, exec, merge,
    restore_ledger, runtime_files, sh, spec,
};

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
    let mut pending = vec![artifacts.clone()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let raw = fs::read(path)?;
                assert!(!String::from_utf8_lossy(&raw).contains("hunter2"));
            }
        }
    }
    let lease = host.only_lease()?;
    assert_eq!(lease.state, LeaseState::Released);
    assert_eq!(runtime_files(&lease)?, NO_FILES);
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
    assert_eq!((released, pending.len()), (vec![lease.lease_id.clone()], 0));
    assert_eq!(runtime_files(&lease)?, NO_FILES);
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
    assert_eq!(runtime_files(&lease)?, NO_FILES);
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

fn windows_changes(display: &Value) -> Value {
    json!({
        "os": "windows",
        "boot": {
            "kind": "qemu-uefi",
            "base_disk_path": "/d",
            "ovmf_code_path": "/o",
            "base_nvram_path": "/n",
            "base_tpm_dir": null,
            "secure_boot": true,
            "hyperv_enlightenments": true
        },
        "display": display,
    })
}

#[tokio::test]
async fn windows_gui_run_waits_for_desktop_ready_before_launching() -> TestResult {
    let guest = FakeGuest::with_delayed_desktop(Duration::from_millis(600))?;
    let host = Host::start_with(guest, |_| {}).await?;
    let steps = json!([
        {"kind": "gui_launch", "argv": ["ok"], "wait_ms": 0},
        shot("guest-desk", "guest"),
        shot("host-desk", "host"),
    ]);
    let changes =
        windows_changes(&json!({"kind": "virtual-console", "width": 1280, "height": 720}));
    let (receipt, _) = host.run(spec(steps, changes)).await?;
    assert_eq!(receipt.exit_code, 0);
    assert_eq!(
        receipt.host_observed.desktop_state.as_deref(),
        Some("desktop_ready")
    );
    assert_eq!(receipt.guest_reported.screenshots.len(), 1);
    let [host_shot] = &receipt.host_observed.screenshots[..] else {
        return Err("expected one host screenshot".into());
    };
    assert_eq!(host_shot.source, ScreenshotSource::HostQmp);
    assert_eq!(
        host_shot.path.extension().and_then(|ext| ext.to_str()),
        Some("png")
    );
    Ok(())
}

#[tokio::test]
async fn windows_auto_screenshot_run_uses_auto_limit_and_falls_back_to_host() -> TestResult {
    let guest = FakeGuest::with_delayed_desktop(Duration::from_secs(60))?;
    let host = Host::start_with(guest, |config| {
        config.ready_timeout = Duration::from_secs(300);
    })
    .await?;
    let mut changes =
        windows_changes(&json!({"kind": "virtual-console", "width": 1280, "height": 720}));
    changes["ttl_secs"] = json!(8);
    changes["idle_timeout_secs"] = json!(8);
    let (receipt, _) = host
        .run(spec(json!([shot("auto-desk", "auto")]), changes))
        .await?;
    assert_eq!(receipt.exit_code, 0);
    assert_eq!(
        receipt.host_observed.desktop_state.as_deref(),
        Some("service_ready")
    );
    assert_eq!(receipt.guest_reported.screenshots.len(), 0);
    let [host_shot] = &receipt.host_observed.screenshots[..] else {
        return Err("expected one host screenshot".into());
    };
    assert_eq!(host_shot.source, ScreenshotSource::HostQmp);
    assert_eq!(
        host_shot.path.extension().and_then(|ext| ext.to_str()),
        Some("png")
    );
    Ok(())
}

#[tokio::test]
async fn reused_windows_lease_reports_desktop_locked_after_earlier_ready_state() -> TestResult {
    let host = Host::start_with(FakeGuest::with_desktop().await?, |_| {}).await?;
    let display = json!({"kind": "virtual-console", "width": 1280, "height": 720});
    let mut changes = windows_changes(&display);
    changes["idempotency_key"] = json!("win-lock");
    let (_lease, created) = host.create(changes.clone()).await?;
    assert!(created);

    let steps = json!([
        {"kind": "gui_launch", "argv": ["ok"], "wait_ms": 0},
        shot("ready", "auto"),
    ]);
    let (receipt, _) = host.run(spec(steps, changes.clone())).await?;
    assert_eq!(receipt.exit_code, 0);
    assert_eq!(
        receipt.host_observed.desktop_state.as_deref(),
        Some("desktop_ready")
    );
    assert_eq!(receipt.guest_reported.screenshots.len(), 1);

    host.guest.lock_desktop();
    let (receipt, _) = host
        .run(spec(json!([shot("locked", "auto")]), changes))
        .await?;
    assert_eq!(receipt.exit_code, 0);
    assert_eq!(
        receipt.host_observed.desktop_state.as_deref(),
        Some("desktop_locked")
    );
    assert_eq!(receipt.guest_reported.screenshots.len(), 0);
    let [host_shot] = &receipt.host_observed.screenshots[..] else {
        return Err("expected one host screenshot".into());
    };
    assert_eq!(host_shot.source, ScreenshotSource::HostQmp);

    // Interactive path: auto screenshot must also refresh cached DesktopReady.
    let host = Host::start_with(FakeGuest::with_desktop().await?, |_| {}).await?;
    let mut changes = windows_changes(&display);
    changes["idempotency_key"] = json!("win-lock-interactive");
    let (lease, created) = host.create(changes.clone()).await?;
    assert!(created);
    let launched = host
        .request(json!({
            "type": "gui_launch", "lease_id": lease.lease_id, "owner": OWNER,
            "argv": ["ok"], "wait_ms": 0,
        }))
        .await?;
    assert!(matches!(launched, DaemonResponse::GuiLaunched { .. }));

    host.guest.lock_desktop();
    let saved = host
        .request(json!({
            "type": "screenshot", "lease_id": lease.lease_id, "owner": OWNER,
            "name": "locked-i", "source": "auto",
        }))
        .await?;
    let DaemonResponse::ScreenshotSaved { screenshot } = saved else {
        return Err(format!("unexpected response: {saved:?}").into());
    };
    assert_eq!(screenshot.source, ScreenshotSource::HostQmp);

    let (receipt, _) = host.run(spec(json!([sh("true")]), changes)).await?;
    assert_eq!(receipt.exit_code, 0);
    assert_eq!(
        receipt.host_observed.desktop_state.as_deref(),
        Some("desktop_locked")
    );
    Ok(())
}

#[tokio::test]
async fn windows_auto_screenshot_shares_one_budget_when_guest_stalls() -> TestResult {
    let guest = FakeGuest::with_delayed_desktop(Duration::from_secs(60))?;
    let host = Host::start_with(guest, |config| {
        config.ready_timeout = Duration::from_secs(300);
    })
    .await?;
    host.guest
        .stall("screenshot_request", Duration::from_secs(60));
    let mut changes =
        windows_changes(&json!({"kind": "virtual-console", "width": 1280, "height": 720}));
    changes["ttl_secs"] = json!(7);
    changes["idle_timeout_secs"] = json!(7);
    let begun = Instant::now();
    let (receipt, _) = host
        .run(spec(json!([shot("auto-hung", "auto")]), changes))
        .await?;
    assert_eq!(receipt.exit_code, 0);
    let [host_shot] = &receipt.host_observed.screenshots[..] else {
        return Err("expected one host screenshot".into());
    };
    assert_eq!(host_shot.source, ScreenshotSource::HostQmp);
    assert!(
        begun.elapsed() < Duration::from_secs(6),
        "auto screenshot took {:?} instead of sharing one 4s budget",
        begun.elapsed()
    );
    Ok(())
}

#[tokio::test]
async fn failed_gui_launch_records_failure_reply_desktop_state() -> TestResult {
    let host = Host::start_with(FakeGuest::with_desktop().await?, |_| {}).await?;
    let display = json!({"kind": "virtual-console", "width": 1280, "height": 720});
    let err = host
        .refused(json!({
            "type": "run",
            "spec": spec(
                json!([{"kind": "gui_launch", "argv": ["lock"], "wait_ms": 0}]),
                windows_changes(&display),
            ),
        }))
        .await?;
    assert_eq!(err.exit_code, GantryExitCode::InfraFailed, "{err}");
    let receipt = err.receipt.ok_or("no receipt")?;
    assert_eq!(
        receipt.host_observed.desktop_state.as_deref(),
        Some("desktop_locked")
    );

    // Fresh host: closing lease 1 disconnects its shared fake desktop helper.
    let host = Host::start_with(FakeGuest::with_desktop().await?, |_| {}).await?;
    let mut changes = windows_changes(&display);
    changes["idempotency_key"] = json!("win-lock-launch");
    let (lease, created) = host.create(changes.clone()).await?;
    assert!(created);
    let err = host
        .refused(json!({
            "type": "gui_launch", "lease_id": lease.lease_id, "owner": OWNER,
            "argv": ["lock"], "wait_ms": 0,
        }))
        .await?;
    assert_eq!(err.exit_code, GantryExitCode::InfraFailed, "{err}");
    let (receipt, _) = host.run(spec(json!([sh("true")]), changes)).await?;
    assert_eq!(receipt.exit_code, 0);
    assert_eq!(
        receipt.host_observed.desktop_state.as_deref(),
        Some("desktop_locked")
    );
    Ok(())
}

#[tokio::test]
async fn same_name_guest_and_host_screenshots_do_not_overwrite_each_other() -> TestResult {
    // Reused lease runs share one artifact directory; `RunSpec` forbids duplicate names in one run.
    let host = Host::start_with(FakeGuest::with_desktop().await?, |_| {}).await?;
    let key = json!({"idempotency_key": "same-shot-run"});
    let (_lease, _) = host.create(key.clone()).await?;
    let (guest_run, _) = host
        .run(spec(json!([shot("same", "guest")]), key.clone()))
        .await?;
    let (host_run, _) = host.run(spec(json!([shot("same", "host")]), key)).await?;
    assert_eq!((guest_run.exit_code, host_run.exit_code), (0, 0));
    let [guest_shot] = &guest_run.guest_reported.screenshots[..] else {
        return Err("expected one guest screenshot".into());
    };
    let [host_shot] = &host_run.host_observed.screenshots[..] else {
        return Err("expected one host screenshot".into());
    };
    assert_ne!(guest_shot.path, host_shot.path);
    assert_eq!(
        guest_shot.path.file_name().and_then(|name| name.to_str()),
        Some("same.png")
    );
    assert_eq!(
        host_shot.path.file_name().and_then(|name| name.to_str()),
        Some("same.png")
    );
    assert!(fs::read(&guest_shot.path)?.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert_eq!(fs::read_to_string(&host_shot.path)?, "P6 host frame");

    let (lease, _) = host.create(json!({})).await?;
    let DaemonResponse::ScreenshotSaved {
        screenshot: guest_shot,
    } = host
        .request(json!({
            "type": "screenshot", "lease_id": lease.lease_id, "owner": OWNER,
            "name": "same", "source": "guest",
        }))
        .await?
    else {
        return Err("expected guest screenshot".into());
    };
    let DaemonResponse::ScreenshotSaved {
        screenshot: host_shot,
    } = host
        .request(json!({
            "type": "screenshot", "lease_id": lease.lease_id, "owner": OWNER,
            "name": "same", "source": "host",
        }))
        .await?
    else {
        return Err("expected host screenshot".into());
    };
    assert_ne!(guest_shot.path, host_shot.path);
    assert_eq!(
        guest_shot.path.file_name().and_then(|name| name.to_str()),
        Some("same.png")
    );
    assert_eq!(
        host_shot.path.file_name().and_then(|name| name.to_str()),
        Some("same.png")
    );
    assert!(fs::read(&guest_shot.path)?.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert_eq!(fs::read_to_string(&host_shot.path)?, "P6 host frame");
    Ok(())
}

#[tokio::test]
async fn error_reply_desktop_codes_update_launch_and_screenshot_evidence() -> TestResult {
    let display = json!({"kind": "virtual-console", "width": 1280, "height": 720});

    let host = Host::start_with(FakeGuest::with_desktop().await?, |_| {}).await?;
    let err = host
        .refused(json!({
            "type": "run",
            "spec": spec(
                json!([{"kind": "gui_launch", "argv": ["lock-err"], "wait_ms": 0}]),
                windows_changes(&display),
            ),
        }))
        .await?;
    assert_eq!(err.exit_code, GantryExitCode::InfraFailed, "{err}");
    assert_eq!(
        err.receipt
            .ok_or("no receipt")?
            .host_observed
            .desktop_state
            .as_deref(),
        Some("desktop_locked")
    );

    let host = Host::start_with(FakeGuest::with_desktop().await?, |_| {}).await?;
    host.guest
        .fail_screenshot_with(Some(ProtocolErrorCode::SecureDesktopActive));
    let (receipt, _) = host
        .run(spec(
            json!([shot("race-auto", "auto")]),
            windows_changes(&display),
        ))
        .await?;
    assert_eq!(receipt.exit_code, 0);
    assert_eq!(
        receipt.host_observed.desktop_state.as_deref(),
        Some("secure_desktop_active")
    );
    let [host_shot] = &receipt.host_observed.screenshots[..] else {
        return Err("expected one host screenshot".into());
    };
    assert_eq!(host_shot.source, ScreenshotSource::HostQmp);

    let host = Host::start_with(FakeGuest::with_desktop().await?, |_| {}).await?;
    host.guest
        .fail_screenshot_with(Some(ProtocolErrorCode::DesktopLocked));
    let err = host
        .refused(json!({
            "type": "run",
            "spec": spec(
                json!([shot("race-guest", "guest")]),
                windows_changes(&display),
            ),
        }))
        .await?;
    assert_eq!(err.exit_code, GantryExitCode::InfraFailed, "{err}");
    assert_eq!(
        err.receipt
            .ok_or("no receipt")?
            .host_observed
            .desktop_state
            .as_deref(),
        Some("desktop_locked")
    );

    let host = Host::start_with(FakeGuest::with_desktop().await?, |_| {}).await?;
    let mut changes = windows_changes(&display);
    changes["idempotency_key"] = json!("win-shot-err-race");
    let (lease, created) = host.create(changes.clone()).await?;
    assert!(created);
    host.guest
        .fail_screenshot_with(Some(ProtocolErrorCode::SecureDesktopActive));
    let DaemonResponse::ScreenshotSaved { screenshot } = host
        .request(json!({
            "type": "screenshot", "lease_id": lease.lease_id, "owner": OWNER,
            "name": "race-i", "source": "auto",
        }))
        .await?
    else {
        return Err("expected screenshot response".into());
    };
    assert_eq!(screenshot.source, ScreenshotSource::HostQmp);
    let (receipt, _) = host.run(spec(json!([sh("true")]), changes)).await?;
    assert_eq!(receipt.exit_code, 0);
    assert_eq!(
        receipt.host_observed.desktop_state.as_deref(),
        Some("secure_desktop_active")
    );
    Ok(())
}

struct StalledScreenshotGuest {
    close_after_reply: bool,
}

#[async_trait]
impl GuestConnector for StalledScreenshotGuest {
    async fn connect(&self, _: &LeaseRecord) -> Result<Box<dyn AsyncIo>, ProtocolError> {
        let close_after_reply = self.close_after_reply;
        let (host, mut guest) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            while let Ok(frame) = read_frame(&mut guest).await {
                let Ok(RpcRequest { id, body }) = serde_json::from_slice(&frame.payload) else {
                    continue;
                };
                match body {
                    AgentRequest::Ping => {
                        let body = AgentResponse::Ready {
                            protocol_version: PROTOCOL_VERSION,
                            os: "windows".to_owned(),
                            arch: "x86_64".to_owned(),
                            agent_version: "test".to_owned(),
                            desktop_state: DesktopState::DesktopReady,
                            capabilities: Vec::new(),
                        };
                        write_frame(&mut guest, &Frame::control(&RpcResponse { id, body })?)
                            .await?;
                    }
                    AgentRequest::DesktopStateQuery => {
                        let body = AgentResponse::DesktopStateReply {
                            state: DesktopState::DesktopReady,
                            detail: None,
                            active_user: None,
                        };
                        write_frame(&mut guest, &Frame::control(&RpcResponse { id, body })?)
                            .await?;
                    }
                    AgentRequest::ScreenshotRequest { .. } => {
                        let body = AgentResponse::ScreenshotReply {
                            stream_id: 1,
                            width: 640,
                            height: 480,
                            backend: "dxgi".to_owned(),
                            desktop_state: DesktopState::DesktopLocked,
                        };
                        write_frame(&mut guest, &Frame::control(&RpcResponse { id, body })?)
                            .await?;
                        if close_after_reply {
                            return Ok::<_, ProtocolError>(());
                        }
                        std::future::pending::<()>().await;
                    }
                    _ => {}
                }
            }
            Ok::<_, ProtocolError>(())
        });
        Ok(Box::new(host))
    }
}

#[tokio::test]
async fn stalled_or_dropped_screenshot_stream_preserves_reply_desktop_state() -> TestResult {
    let host = Host::start().await?;
    let display = json!({"kind": "virtual-console", "width": 1280, "height": 720});

    let mut auto_cfg = host.config.clone();
    auto_cfg.state_dir = host.path("stalled-auto");
    let auto_mgr = LeaseManager::open(
        auto_cfg,
        Backends {
            linux_direct: Arc::new(FakeBackend::default()),
            qemu_uefi: Arc::new(FakeBackend::default()),
        },
        Arc::new(StalledScreenshotGuest {
            close_after_reply: false,
        }),
    )
    .await?;
    let auto_req = json!({
        "type": "run",
        "spec": spec(json!([shot("stalled-stream", "auto")]), windows_changes(&display)),
    });
    let DaemonResponse::RunFinished { receipt, .. } =
        auto_mgr.handle(serde_json::from_value(auto_req)?).await
    else {
        return Err("expected RunFinished".into());
    };
    assert_eq!(receipt.exit_code, 0);
    let [host_shot] = &receipt.host_observed.screenshots[..] else {
        return Err("expected one host screenshot".into());
    };
    assert_eq!(host_shot.source, ScreenshotSource::HostQmp);
    assert_eq!(
        receipt.host_observed.desktop_state.as_deref(),
        Some("desktop_locked")
    );

    let mut drop_cfg = host.config.clone();
    drop_cfg.state_dir = host.path("dropped-guest");
    let drop_mgr = LeaseManager::open(
        drop_cfg,
        Backends {
            linux_direct: Arc::new(FakeBackend::default()),
            qemu_uefi: Arc::new(FakeBackend::default()),
        },
        Arc::new(StalledScreenshotGuest {
            close_after_reply: true,
        }),
    )
    .await?;
    let drop_req = json!({
        "type": "run",
        "spec": spec(json!([shot("dropped-stream", "guest")]), windows_changes(&display)),
    });
    let DaemonResponse::Error(err) = drop_mgr.handle(serde_json::from_value(drop_req)?).await
    else {
        return Err("expected Error".into());
    };
    assert_eq!(
        err.receipt
            .ok_or("no receipt")?
            .host_observed
            .desktop_state
            .as_deref(),
        Some("desktop_locked")
    );
    Ok(())
}

#[tokio::test]
async fn hard_ttl_during_qmp_fallback_preserves_observed_desktop_state() -> TestResult {
    let host = Host::start_with(FakeGuest::with_desktop().await?, |_| {}).await?;
    host.guest
        .fail_screenshot_with(Some(ProtocolErrorCode::SecureDesktopActive));
    *host
        .backend
        .screenshot_delay
        .lock()
        .map_err(|err| err.to_string())? = Some(Duration::from_secs(30));
    let mut changes =
        windows_changes(&json!({"kind": "virtual-console", "width": 1280, "height": 720}));
    changes["ttl_secs"] = json!(2);
    changes["idle_timeout_secs"] = json!(2);
    let (receipt, _) = host
        .run(spec(json!([shot("stalled-qmp", "auto")]), changes))
        .await?;
    assert_eq!(
        (receipt.exit_code, receipt.host_observed.destroyed),
        (124, true)
    );
    assert_eq!(
        receipt.host_observed.desktop_state.as_deref(),
        Some("secure_desktop_active")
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
async fn boot_is_bounded_by_the_remaining_lease_ttl() -> TestResult {
    let host = Host::start().await?;
    *host
        .backend
        .prepare_delay
        .lock()
        .map_err(|err| err.to_string())? = Some(Duration::from_millis(600));
    let changes = json!({"ttl_secs": 5, "idle_timeout_secs": 5});
    let (receipt, _) = host.run(spec(json!([sh("true")]), changes)).await?;
    assert_eq!(receipt.exit_code, 0);
    let timeouts = host
        .backend
        .boot_timeouts
        .lock()
        .map_err(|err| err.to_string())?;
    let [Some(timeout)] = timeouts.as_slice() else {
        return Err(format!("expected one boot timeout, got {timeouts:?}").into());
    };
    assert!(
        *timeout > Duration::ZERO && *timeout <= Duration::from_millis(4500),
        "expected sub-second capped boot timeout <= 4.5s, got {timeout:?}"
    );
    Ok(())
}

#[tokio::test]
async fn boot_error_is_not_reclassified_as_timed_out_by_slow_ledger_lock() -> TestResult {
    let host = Host::start().await?;
    *host.backend.refuse.lock().map_err(|err| err.to_string())? = Some(1);
    *host
        .backend
        .lock_ledger_on_boot
        .lock()
        .map_err(|err| err.to_string())? =
        Some((host.config.state_dir.clone(), Duration::from_millis(2500)));
    let changes = json!({"ttl_secs": 2, "idle_timeout_secs": 2});
    let err = host
        .refused(json!({"type": "run", "spec": spec(json!([sh("true")]), changes)}))
        .await?;
    let receipt = err.receipt.ok_or("no receipt")?;
    assert_eq!(
        (receipt.exit_code, receipt.host_observed.destroyed),
        (70, true)
    );
    let lease = host.only_lease()?;
    assert_eq!(lease.state, LeaseState::Released);
    Ok(())
}

#[tokio::test]
async fn boot_timed_out_error_exits_124_and_releases_lease() -> TestResult {
    let host = Host::start().await?;
    host.backend
        .fail_boot_timed_out
        .store(true, Ordering::Relaxed);
    let err = host
        .refused(json!({"type": "run", "spec": spec(json!([sh("true")]), json!({}))}))
        .await?;
    let receipt = err.receipt.ok_or("no receipt")?;
    assert_eq!(
        (receipt.exit_code, receipt.host_observed.destroyed),
        (124, true)
    );
    let lease = host.only_lease()?;
    assert_eq!(lease.state, LeaseState::Released);
    Ok(())
}

#[tokio::test]
async fn hard_ttl_during_prepare_cleans_up_prepared_disk() -> TestResult {
    let host = Host::start().await?;
    *host
        .backend
        .prepare_delay
        .lock()
        .map_err(|err| err.to_string())? = Some(Duration::from_millis(1200));
    let changes = json!({"ttl_secs": 1, "idle_timeout_secs": 1});
    let err = host
        .refused(json!({"type": "run", "spec": spec(json!([sh("true")]), changes)}))
        .await?;
    let receipt = err.receipt.ok_or("no receipt")?;
    assert_eq!(
        (receipt.exit_code, receipt.host_observed.destroyed),
        (124, true)
    );
    assert_eq!(
        host.backend
            .boots
            .lock()
            .map_err(|err| err.to_string())?
            .len(),
        0
    );
    let lease = host.only_lease()?;
    assert_eq!(lease.state, LeaseState::Released);
    assert_eq!(runtime_files(&lease)?, NO_FILES);
    Ok(())
}

/// A kept disk has its own time limit, which starts when the VM ends.
#[tokio::test]
async fn a_disk_kept_after_the_hard_ttl_is_not_reaped_with_the_vm() -> TestResult {
    let host = Host::start().await?;
    let changes = json!({"ttl_secs": 2, "idle_timeout_secs": 1, "keep_on_fail_secs": 60});
    let (receipt, _) = host.run(spec(json!([sh("sleep 30")]), changes)).await?;
    assert_eq!(receipt.exit_code, 124);
    let (released, pending) = host.reconcile().await?;
    assert_eq!((released.len(), pending.len()), (0, 0));
    let lease = host.only_lease()?;
    assert_eq!(lease.state, LeaseState::KeptForForensics);
    let disk = lease.runtime_dir.join("kept/rootfs.raw");
    assert_eq!(fs::read_to_string(disk)?, "guest disk");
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

/// A command that creates the first file, then runs until the second one exists.
fn hold_until(started: &Path, go: &Path) -> String {
    let (started, go) = (started.display(), go.display());
    format!("touch {started}; while [ ! -e {go} ]; do sleep 0.01; done")
}

#[tokio::test]
async fn a_queued_run_never_gets_the_receipt_of_an_earlier_run() -> TestResult {
    let host = Host::start().await?;
    let key = json!({"idempotency_key": "k"});
    let (lease, _) = host.create(key.clone()).await?;
    let run = spec(json!([sh("true")]), key);
    let (receipt, _) = host.run(run.clone()).await?;
    assert_eq!((receipt.exit_code, &receipt.lease_id), (0, &lease.lease_id));

    // While a command runs, a destroy that will fail and then the same run queue up behind it.
    host.backend.fail_destroy.store(true, Ordering::Relaxed);
    let (started, go) = (host.path("started"), host.path("go"));
    let script = hold_until(&started, &go);
    let busy = host.shell(&lease, &script);
    let destroy = async {
        eventually("command started", || Ok(started.exists())).await?;
        let destroy = json!({"type": "destroy_lease", "lease_id": lease.lease_id, "owner": OWNER});
        host.refused(destroy).await
    };
    let queued = async {
        eventually("command started", || Ok(started.exists())).await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        host.refused(json!({"type": "run", "spec": run})).await
    };
    let release = async {
        eventually("command started", || Ok(started.exists())).await?;
        tokio::time::sleep(Duration::from_millis(900)).await;
        Ok(fs::write(&go, "")?) as TestResult
    };
    let (busy, destroyed, queued, released) = tokio::join!(busy, destroy, queued, release);
    released?;
    assert_eq!(busy?.exit_code, GantryExitCode::Ok);
    assert_eq!(destroyed?.exit_code, GantryExitCode::Undetermined);
    let err = queued?;
    assert_eq!(err.exit_code, GantryExitCode::InfraFailed, "{err}");
    assert!(err.receipt.is_none(), "{err:?}");
    assert_eq!(host.only_lease()?.state, LeaseState::Destroying);
    Ok(())
}

#[tokio::test]
async fn only_an_identical_run_shares_the_outcome_of_a_run_in_progress() -> TestResult {
    let host = Host::start().await?;
    host.backend.fail_destroy.store(true, Ordering::Relaxed);
    let (started, go, other) = (host.path("started"), host.path("go"), host.path("other"));
    let key = json!({"idempotency_key": "k"});
    let first = spec(json!([sh(&hold_until(&started, &go))]), key.clone());
    let different = spec(json!([sh(&format!("touch {}", other.display()))]), key);
    let request = |spec: &Value| json!({"type": "run", "spec": spec});
    let later = async |spec: &Value| {
        eventually("first run started", || Ok(started.exists())).await?;
        host.refused(request(spec)).await
    };
    let release = async {
        eventually("first run started", || Ok(started.exists())).await?;
        tokio::time::sleep(Duration::from_millis(600)).await;
        Ok(fs::write(&go, "")?) as TestResult
    };
    let (ran, same, different, released) = tokio::join!(
        host.refused(request(&first)),
        later(&first),
        later(&different),
        release
    );
    released?;
    let (ran, same, different) = (ran?, same?, different?);
    // Its teardown is not proven, and the request that waited for it must hear so too.
    assert_eq!(ran.exit_code, GantryExitCode::Undetermined);
    assert_eq!(same.exit_code, GantryExitCode::Undetermined);
    assert_eq!(
        ran.receipt.ok_or("no receipt")?,
        same.receipt.ok_or("no receipt")?
    );
    assert_eq!(different.exit_code, GantryExitCode::InfraFailed);
    assert!(different.receipt.is_none() && !other.exists());
    Ok(())
}

#[tokio::test]
async fn a_ledger_failure_after_boot_is_undetermined_and_stops_the_vm() -> TestResult {
    for during_boot in [true, false] {
        let host = Host::start().await?;
        let state_dir = host.config.state_dir.clone();
        let step = if during_boot {
            let mut ledger = host
                .backend
                .lose_ledger
                .lock()
                .map_err(|err| err.to_string())?;
            *ledger = Some(state_dir.clone());
            "true".to_owned()
        } else {
            format!("mv {0}/leases {0}/leases.away", state_dir.display())
        };
        let run = json!({"type": "run", "spec": spec(json!([sh(&step)]), json!({}))});
        let err = host.refused(run).await?;
        assert_eq!(err.exit_code, GantryExitCode::Undetermined, "{err}");
        let receipt = err.receipt.ok_or("no receipt")?;
        assert_eq!(
            (receipt.exit_code, receipt.host_observed.destroyed),
            (3, false)
        );
        // The VM does not run on just because nothing could be recorded.
        assert_eq!(host.backend.destroys.load(Ordering::Relaxed), 1);

        restore_ledger(&state_dir)?;
        let lease = host.stored(&receipt.lease_id)?;
        if during_boot {
            // What a later daemon would have to go by was recorded before the boot.
            assert_eq!(
                (lease.state, lease.pid, lease.launch_mode),
                (LeaseState::Booting, None, LaunchMode::Direct)
            );
            assert!(lease.instance_id.is_some());
        }
        host.reconcile().await?;
        assert_eq!(host.stored(&receipt.lease_id)?.state, LeaseState::Released);
    }
    Ok(())
}

#[tokio::test]
async fn filtered_networking_is_refused_while_nothing_can_enforce_it() -> TestResult {
    let host = Host::start().await?;
    let network = json!({"network": {"mode": "filtered", "tap_device": "tap0",
        "guest_ip": "10.0.0.2", "host_ip": "10.0.0.1", "cache_proxy_port": null,
        "allow_host_dns": false}});
    let create = json!({"type": "create_lease", "owner": OWNER, "os": "linux",
        "boot": crate::support::boot(), "vcpus": 1, "memory_mib": 64, "ttl_secs": 600,
        "idle_timeout_secs": 300});
    let run = json!({"type": "run", "spec": spec(json!([sh("true")]), network.clone())});
    for request in [merge(create, network), run] {
        let err = host.refused(request).await?;
        assert_eq!(err.exit_code, GantryExitCode::PolicyDenied);
        assert!(
            err.message.contains("filtered") && err.message.contains("Milestone 4"),
            "{err}"
        );
    }
    let leases = host.request(json!({"type": "list_leases"})).await?;
    assert!(matches!(leases, DaemonResponse::Leases { leases } if leases.is_empty()));
    Ok(())
}

#[tokio::test]
async fn host_screenshots_do_not_need_a_guest_that_answers() -> TestResult {
    let host = Host::start_with(FakeGuest::with_desktop().await?, |_| {}).await?;
    let (lease, _) = host.create(json!({})).await?;
    host.guest.stall("", Duration::from_hours(1));
    for (source, limit) in [("host", 2), ("auto", 15)] {
        let request = json!({"type": "screenshot", "lease_id": lease.lease_id, "owner": OWNER,
            "name": source, "source": source});
        let limit = Duration::from_secs(limit);
        let response = tokio::time::timeout(limit, host.request(request)).await??;
        let DaemonResponse::ScreenshotSaved { screenshot } = response else {
            return Err("unexpected response".into());
        };
        assert_eq!(screenshot.source, ScreenshotSource::HostQmp);
        assert_eq!(fs::read_to_string(&screenshot.path)?, "P6 host frame");
    }
    // The lease is still usable once the guest answers again.
    *host.guest.stall.lock().map_err(|err| err.to_string())? = None;
    host.guest.crash();
    host.guest.offline.store(false, Ordering::Relaxed);
    let request = exec(&lease, "echo hi", json!({}));
    assert!(matches!(
        host.request(request).await?,
        DaemonResponse::ExecFinished(result) if result.stdout == "hi\n"
    ));
    Ok(())
}

#[tokio::test]
async fn keyed_host_only_screenshot_run_skips_guest_connection() -> TestResult {
    let host = Host::start_with(FakeGuest::with_desktop().await?, |_| {}).await?;
    let changes = json!({
        "idempotency_key": "host-only-shot",
        "display": {"kind": "virtual-console", "width": 1280, "height": 720},
    });
    let (lease, created) = host.create(changes.clone()).await?;
    assert!(created);
    let connections_before = host.guest.connections.load(Ordering::Relaxed);

    host.guest.crash();

    let (receipt, _) = host
        .run(spec(json!([shot("host-only", "host")]), changes.clone()))
        .await?;
    assert_eq!(receipt.exit_code, 0);
    assert_eq!(receipt.lease_id, lease.lease_id);
    assert!(!receipt.host_observed.destroyed);
    let [host_shot] = &receipt.host_observed.screenshots[..] else {
        return Err("expected one host screenshot".into());
    };
    assert_eq!(host_shot.source, ScreenshotSource::HostQmp);
    assert_eq!(fs::read_to_string(&host_shot.path)?, "P6 host frame");
    assert_eq!(
        receipt.guest_reported.screenshots,
        [] as [gantry_vm::ScreenshotEvidence; 0]
    );
    assert_eq!(
        host.guest.connections.load(Ordering::Relaxed),
        connections_before
    );
    assert_eq!(host.stored(&lease.lease_id)?.state, LeaseState::Ready);

    // After a daemon restart there is no cached guest client either; a host-only keyed run must
    // still succeed without reconnecting to the dead guest.
    let host = host.restart().await?;
    let (restarted_receipt, _) = host
        .run(spec(json!([shot("host-only-restart", "host")]), changes))
        .await?;
    assert_eq!(restarted_receipt.exit_code, 0);
    assert_eq!(restarted_receipt.lease_id, lease.lease_id);
    let [restarted_shot] = &restarted_receipt.host_observed.screenshots[..] else {
        return Err("expected one host screenshot after restart".into());
    };
    assert_eq!(restarted_shot.source, ScreenshotSource::HostQmp);
    assert_eq!(fs::read_to_string(&restarted_shot.path)?, "P6 host frame");
    assert_eq!(
        restarted_receipt.guest_reported.screenshots,
        [] as [gantry_vm::ScreenshotEvidence; 0]
    );
    assert_eq!(
        host.guest.connections.load(Ordering::Relaxed),
        connections_before
    );
    assert_eq!(host.stored(&lease.lease_id)?.state, LeaseState::Ready);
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
