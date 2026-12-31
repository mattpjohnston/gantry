//! What a new daemon does with the leases of one that died.

use std::fs;
use std::future::poll_fn;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use gantry_daemon::{
    Backends, DaemonClient, DaemonConfig, DaemonRequest, DaemonResponse, DaemonServer,
    GuestConnector, LeaseManager,
};
use gantry_guest_protocol::{
    AgentRequest, AgentResponse, AsyncIo, DesktopState, Frame, FrameKind, PROTOCOL_VERSION,
    ProtocolError, RpcRequest, RpcResponse, read_frame, write_frame,
};
use gantry_policy::{AdmissionMode, PolitenessConfig};
use gantry_vm::{
    CloudHypervisorBackend, GantryExitCode, GuestOs, HostReadiness, LaunchMode, LeaseRecord,
    LeaseState, LeaseStore, QemuDesktopBackend, VmBackend, VmError, VmExitStatus, VmHandle,
    VmRuntimeState, VmSpec, pid_matches_live_process, read_linux_pid_start_ticks,
    terminate_verified_pid,
};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;

use crate::support::{
    FakeBackend, FakeGuest, Host, JOB, NO_FILES, OWNER, TestResult, boot_spec, eventually, exec,
    install, lock_ledger, restore_ledger, runtime_files, sh, spec,
};

fn is_running(lease: &LeaseRecord) -> bool {
    lease
        .pid
        .is_some_and(|pid| pid_matches_live_process(pid, lease.pid_start_ticks))
}

async fn kill(lease: &LeaseRecord) -> TestResult {
    let pid = lease.pid.ok_or("no pid")?;
    // Its parent is this process, which may not reap it.
    let _ = terminate_verified_pid(pid, lease.pid_start_ticks).await;
    eventually("the VMM is dead", || Ok(!is_running(lease))).await
}

#[tokio::test]
async fn a_ready_vm_survives_a_daemon_restart() -> TestResult {
    let host = Host::start().await?;
    let (lease, _) = host.create(json!({})).await?;
    let host = host.restart().await?;
    assert_eq!(host.shell(&lease, "echo hi").await?.stdout, "hi\n");
    assert_eq!(host.backend.destroys.load(Ordering::Relaxed), 0);
    assert_eq!(host.stored(&lease.lease_id)?.pid, lease.pid);
    Ok(())
}

#[tokio::test]
async fn a_run_reuses_a_lease_that_an_earlier_daemon_created() -> TestResult {
    let host = Host::start().await?;
    let key = json!({"idempotency_key": "k"});
    let (lease, _) = host.create(key.clone()).await?;
    let host = host.restart().await?;
    let (receipt, _) = host.run(spec(json!([sh("echo hi")]), key)).await?;
    assert_eq!(receipt.lease_id, lease.lease_id);
    assert_eq!(receipt.guest_reported.stdout_tail.as_deref(), Some("hi\n"));
    // The run did not create the VM, so it leaves it running.
    assert!(!receipt.host_observed.destroyed && is_running(&lease));
    assert_eq!(host.stored(&lease.lease_id)?.state, LeaseState::Ready);
    Ok(())
}

#[tokio::test]
async fn a_dead_vm_is_released_only_once_its_teardown_succeeds() -> TestResult {
    let host = Host::start().await?;
    let (lease, _) = host.create(json!({})).await?;
    kill(&lease).await?;
    host.backend.fail_destroy.store(true, Ordering::Relaxed);
    let host = host.restart().await?;
    assert_eq!(host.stored(&lease.lease_id)?.state, LeaseState::Destroying);
    assert!(lease.runtime_dir.join("rootfs.raw").exists());
    // Its memory stays committed.
    let store = LeaseStore::open(&host.config.state_dir)?;
    assert_eq!(store.total_committed_memory_mib()?, 64);

    host.backend.fail_destroy.store(false, Ordering::Relaxed);
    let host = host.restart().await?;
    assert_eq!(host.stored(&lease.lease_id)?.state, LeaseState::Released);
    assert_eq!(runtime_files(&lease)?, NO_FILES);
    Ok(())
}

#[tokio::test]
async fn a_recovered_handle_comes_from_the_lease_and_not_from_the_marker() -> TestResult {
    let host = Host::start().await?;
    let (lease, _) = host.create(json!({})).await?;
    assert!(lease.instance_id.is_some());
    // The lease has lost its VMM, but not the helper process.
    let helper = std::process::id();
    let ticks = read_linux_pid_start_ticks(helper);
    host.edit(&lease.lease_id, |lease| {
        (lease.pid, lease.pid_start_ticks) = (None, None);
        (lease.aux_pid, lease.aux_pid_start_ticks) = (Some(helper), ticks);
    })?;
    let forged = json!({"instance_id": "forged", "pid": lease.pid, "aux_pid": null,
        "pid_start_ticks": lease.pid_start_ticks, "aux_pid_start_ticks": null,
        "cede_job_id": "forged", "launch_mode": "cede"});
    fs::write(lease.runtime_dir.join(".instance.json"), forged.to_string())?;
    let host = host.restart().await?;
    let destroyed = host
        .backend
        .destroyed
        .lock()
        .map_err(|err| err.to_string())?;
    let handle = destroyed.as_ref().ok_or("nothing was destroyed")?;
    assert_eq!(handle.instance_id, lease.instance_id);
    assert_eq!((handle.pid, handle.cede_job_id.as_ref()), (None, None));
    assert_eq!(
        (handle.aux_pid, handle.aux_pid_start_ticks),
        (Some(helper), ticks)
    );
    assert_eq!(handle.launch_mode, LaunchMode::Direct);
    Ok(())
}

#[tokio::test]
async fn a_failed_vm_keeps_its_disk_however_often_teardown_is_retried() -> TestResult {
    for restarts in [false, true] {
        let mut host = Host::start().await?;
        host.backend.fail_destroy.store(true, Ordering::Relaxed);
        let run = spec(json!([sh("exit 1")]), json!({"keep_on_fail_secs": 600}));
        let err = host.refused(json!({"type": "run", "spec": run})).await?;
        assert_eq!(err.exit_code, GantryExitCode::Undetermined);
        let lease = host.only_lease()?;
        assert_eq!(lease.state, LeaseState::Destroying);
        assert!(lease.retain_for_forensics && lease.runtime_dir.join("kept/rootfs.raw").exists());

        // The failed attempt got as far as deleting the disk of the VM.
        fs::remove_file(lease.runtime_dir.join("rootfs.raw"))?;
        if restarts {
            host = host.restart().await?;
            assert_eq!(host.only_lease()?.state, LeaseState::Destroying);
        }
        host.backend.fail_destroy.store(false, Ordering::Relaxed);
        if restarts {
            host = host.restart().await?;
        } else {
            host.reconcile().await?;
        }
        let lease = host.only_lease()?;
        assert_eq!(lease.state, LeaseState::KeptForForensics);
        assert_eq!(runtime_files(&lease)?, ["kept"]);
        let disk = lease.runtime_dir.join("kept/rootfs.raw");
        assert_eq!(fs::read_to_string(disk)?, "guest disk");
        assert!(lease.artifact_dir.ok_or("no artifacts")?.exists());
    }
    Ok(())
}

/// Fails a run whose disk is to be kept, once `plant` has put something in the way of `kept`.
async fn fail_to_keep(host: &Host, plant: impl FnOnce(&Path) -> std::io::Result<()>) -> TestResult {
    let (started, go) = (host.path("started"), host.path("go"));
    let script = format!(
        "touch {}; while [ ! -e {} ]; do sleep 0.01; done; exit 1",
        started.display(),
        go.display()
    );
    let run = spec(json!([sh(&script)]), json!({"keep_on_fail_secs": 600}));
    let run = host.refused(json!({"type": "run", "spec": run}));
    let block = async {
        eventually("command started", || Ok(started.exists())).await?;
        let kept = host.only_lease()?.runtime_dir.join("kept");
        fs::create_dir(&kept)?;
        plant(&kept)?;
        fs::write(&go, "")?;
        TestResult::Ok(())
    };
    let (err, blocked) = tokio::join!(run, block);
    blocked?;
    assert_eq!(err?.exit_code, GantryExitCode::Undetermined);
    let lease = host.only_lease()?;
    assert_eq!(lease.state, LeaseState::Destroying);
    assert_eq!(host.backend.destroys.load(Ordering::Relaxed), 0);
    let disk = fs::read_to_string(lease.runtime_dir.join("rootfs.raw"))?;
    assert_eq!(disk, "guest disk");
    Ok(())
}

#[tokio::test]
async fn a_vm_whose_disk_cannot_be_kept_is_not_destroyed() -> TestResult {
    let host = Host::start().await?;
    fail_to_keep(&host, |kept| fs::write(kept.join("unrelated"), "")).await?;
    let lease = host.only_lease()?;
    fs::remove_dir_all(lease.runtime_dir.join("kept"))?;
    host.reconcile().await?;
    let lease = host.only_lease()?;
    assert_eq!(lease.state, LeaseState::KeptForForensics);
    assert_eq!(runtime_files(&lease)?, ["kept"]);
    Ok(())
}

#[tokio::test]
async fn a_disk_that_cannot_be_kept_is_deleted_only_by_force() -> TestResult {
    let host = Host::start().await?;
    fail_to_keep(&host, |kept| fs::write(kept.join("rootfs.raw"), "spoofed")).await?;
    let lease = host.only_lease()?;
    let artifacts = lease.artifact_dir.clone().ok_or("no artifacts")?;
    // An older client does not send `force`.
    let destroy = json!({"type": "destroy_lease", "lease_id": lease.lease_id, "owner": OWNER});
    let err = host.refused(destroy.clone()).await?;
    assert!(err.message.contains("force"), "{err}");
    let host = host.restart().await?;
    assert_eq!(host.only_lease()?.state, LeaseState::Destroying);
    assert_eq!(host.backend.destroys.load(Ordering::Relaxed), 0);
    assert!(is_running(&lease) && lease.runtime_dir.join("rootfs.raw").exists());

    let mut forced = destroy;
    forced["force"] = json!(true);
    // The decision survives a teardown that fails, and then a restart.
    host.backend.fail_destroy.store(true, Ordering::Relaxed);
    host.refused(forced).await?;
    host.backend.fail_destroy.store(false, Ordering::Relaxed);
    let host = host.restart().await?;
    assert_eq!(host.only_lease()?.state, LeaseState::Released);
    assert!(!is_running(&lease) && !artifacts.exists());
    assert_eq!(runtime_files(&lease)?, NO_FILES);
    Ok(())
}

/// The first attempt to record the teardown fails, and the next one succeeds.
#[tokio::test]
async fn a_teardown_that_is_recorded_late_still_keeps_or_deletes_the_evidence() -> TestResult {
    let host = Host::start().await?;
    host.run(spec(
        json!([sh("exit 1")]),
        json!({"keep_on_fail_secs": 600}),
    ))
    .await?;
    let kept = host.only_lease()?;
    assert_eq!(kept.state, LeaseState::KeptForForensics);
    host.backend.fail_destroy.store(true, Ordering::Relaxed);
    let before = host.backend.destroys.load(Ordering::Relaxed);
    // An update of a lease gives up after 5 seconds.
    lock_ledger(&host.config.state_dir, Duration::from_secs(7))?;
    host.refused(json!({"type": "destroy_lease", "lease_id": kept.lease_id, "owner": OWNER}))
        .await?;
    let pending = host.only_lease()?;
    assert_eq!(host.backend.destroys.load(Ordering::Relaxed), before);
    assert_eq!(pending.state, LeaseState::Destroying);
    assert!(pending.cleanup_artifacts_on_release);
    host.backend.fail_destroy.store(false, Ordering::Relaxed);
    let host = host.restart().await?;
    assert_eq!(host.only_lease()?.state, LeaseState::Released);
    assert!(!kept.artifact_dir.ok_or("no artifacts")?.exists());
    assert_eq!(runtime_files(&pending)?, NO_FILES);

    // The guest never answers, so the VM fails 2 seconds after it was booted.
    let host = Host::start().await?;
    host.guest.offline.store(true, Ordering::Relaxed);
    host.backend.fail_destroy.store(true, Ordering::Relaxed);
    let lock = async {
        eventually("the VM is recorded", || {
            let leases = LeaseStore::open(&host.config.state_dir)?.list(None)?;
            Ok(leases.iter().any(|lease| lease.pid.is_some()))
        })
        .await?;
        TestResult::Ok(lock_ledger(&host.config.state_dir, Duration::from_secs(9))?)
    };
    let (created, locked) = tokio::join!(host.create(json!({"keep_on_fail_secs": 600})), lock);
    locked?;
    assert!(created.is_err());
    let failed = host.only_lease()?;
    assert_eq!(host.backend.destroys.load(Ordering::Relaxed), 0);
    assert_eq!(failed.state, LeaseState::Destroying);
    assert!(failed.retain_for_forensics);
    host.backend.fail_destroy.store(false, Ordering::Relaxed);
    let host = host.restart().await?;
    assert_eq!(host.only_lease()?.state, LeaseState::KeptForForensics);
    assert_eq!(runtime_files(&failed)?, ["kept"]);
    Ok(())
}

#[tokio::test]
async fn expired_evidence_is_deleted_even_if_a_restart_interrupts_that() -> TestResult {
    let host = Host::start().await?;
    let run = spec(json!([sh("exit 1")]), json!({"keep_on_fail_secs": 600}));
    host.run(run).await?;
    let lease = host.only_lease()?;
    let artifacts = lease.artifact_dir.clone().ok_or("no artifacts")?;
    assert_eq!(lease.state, LeaseState::KeptForForensics);
    host.edit(&lease.lease_id, |lease| lease.last_active_epoch_s -= 1000)?;

    host.backend.fail_destroy.store(true, Ordering::Relaxed);
    let host = host.restart().await?;
    let pending = host.only_lease()?;
    assert_eq!(pending.state, LeaseState::Destroying);
    assert!(pending.cleanup_artifacts_on_release && artifacts.exists());

    host.backend.fail_destroy.store(false, Ordering::Relaxed);
    let host = host.restart().await?;
    assert_eq!(host.only_lease()?.state, LeaseState::Released);
    assert!(runtime_files(&lease)?.is_empty() && !artifacts.exists());
    Ok(())
}

#[tokio::test]
async fn the_vm_of_an_interrupted_run_is_destroyed_on_restart() -> TestResult {
    let host = Host::start().await?;
    let client = host.client.clone();
    let request = json!({"type": "run", "spec": spec(json!([sh("sleep 30")]), json!({}))});
    let request = serde_json::from_value(request)?;
    let run = tokio::spawn(async move { client.request(&request).await });
    let lease = host.wait_for_state(LeaseState::Running).await?;
    assert!(is_running(&lease));
    let host = host.restart().await?;
    assert_eq!(host.stored(&lease.lease_id)?.state, LeaseState::Released);
    assert!(!is_running(&lease));
    // The caller cannot tell what became of its run.
    let err = run.await?.err().ok_or("the run survived")?;
    assert_eq!(err.exit_code, GantryExitCode::Undetermined);
    Ok(())
}

/// Stands in for Cloud Hypervisor: accepts every request on its API socket.
const FAKE_VMM: &str = r#"#!/usr/bin/env python3
import signal, socket, sys
signal.alarm(60)  # do not outlive a failed test
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sys.argv[sys.argv.index("--api-socket") + 1])
s.listen(4)
while True:
    conn, _ = s.accept()
    stream = conn.makefile("rb")
    if stream.readline():
        size = 0
        while (header := stream.readline().strip().lower()):
            if header.startswith(b"content-length:"):
                size = int(header.split(b":")[1])
        stream.read(size)
        conn.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
    stream.close()
    conn.close()
"#;

/// Stands in for Cede, for one job. `cancel` asks `run` to stop the VMM, which it then reports.
const FAKE_CEDE: &str = r#"#!/usr/bin/env python3
import json, os, signal, subprocess, sys, time
signal.alarm(60)  # do not outlive a failed test
at = lambda name: os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), name)
if sys.argv[1] == "run" and "--" in sys.argv:
    vmm = subprocess.Popen(sys.argv[sys.argv.index("--") + 1:])
    print("cede: receipt JOB", file=sys.stderr, flush=True)
    while vmm.poll() is None and not os.path.exists(at("cancelled")):
        time.sleep(0.01)
    vmm.kill()
    vmm.wait()
    open(at("stopped"), "w").close()
elif sys.argv[1] == "cancel":
    open(at("cancelled"), "w").close()
elif sys.argv[1] == "inspect":
    stopped = os.path.exists(at("stopped"))
    outcome = {"kind": "exited", "code": 0} if stopped else {"kind": "uncollected"}
    view = {"stale": False, "state": "completed" if stopped else "running"}
    print(json.dumps({"schema": 3, "outcome": outcome, "view": view}))
"#;

/// A manager with the real Cloud Hypervisor driver, which shares no memory with an earlier one.
async fn open(dir: &Path, admission: AdmissionMode) -> TestResult<Arc<LeaseManager>> {
    let mut config = DaemonConfig::new(dir.join("state"));
    config.admission = admission;
    config.cede_bin = dir.join("cede");
    config.politeness = PolitenessConfig {
        max_cpu_some_avg10: f64::MAX,
        max_io_some_avg10: f64::MAX,
        max_memory_some_avg10: f64::MAX,
        min_free_memory_mib: 0,
    };
    let backends = Backends {
        linux_direct: Arc::new(
            CloudHypervisorBackend::new(dir.join("fake-vmm")).with_cede_binary(dir.join("cede")),
        ),
        qemu_uefi: Arc::new(QemuDesktopBackend::default()),
    };
    Ok(LeaseManager::open(config, backends, Arc::new(FakeGuest::default())).await?)
}

async fn create(manager: &Arc<LeaseManager>, dir: &Path) -> TestResult<LeaseRecord> {
    let request: DaemonRequest = serde_json::from_value(json!({
        "type": "create_lease", "owner": OWNER, "os": "linux", "boot": boot_spec(dir),
        "vcpus": 1, "memory_mib": 64, "ttl_secs": 600, "idle_timeout_secs": 300,
        "clone_policy": "allow-full-copy",
    }))?;
    match manager.handle(request).await {
        DaemonResponse::LeaseCreated { lease, .. } => Ok(*lease),
        other => Err(format!("unexpected response: {other:?}").into()),
    }
}

/// Turns the lease of a running VM into what its daemon had recorded just before the boot.
fn forget_boot(store: &LeaseStore, lease: &LeaseRecord) -> TestResult {
    store.save(&LeaseRecord {
        state: LeaseState::Booting,
        pid: None,
        pid_start_ticks: None,
        cede_job_id: None,
        ..lease.clone()
    })?;
    Ok(())
}

/// Turns the marker of a running VM into the reservation that its driver made just before the start.
/// Returns the marker as it was.
fn forget_vmm(lease: &LeaseRecord, pending: &str) -> TestResult<Value> {
    let path = lease.runtime_dir.join(".instance.json");
    let marker: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let mut reserved = marker.clone();
    for field in ["pid", "pid_start_ticks", "cede_job_id"] {
        reserved[field].take();
    }
    reserved[pending] = json!(true);
    fs::write(&path, reserved.to_string())?;
    Ok(marker)
}

#[tokio::test]
async fn a_vm_whose_boot_the_daemon_did_not_survive_is_destroyed_unless_unproven() -> TestResult {
    for (admission, launch_mode, pending) in [
        (AdmissionMode::Cede, LaunchMode::Cede, "cede_job_pending"),
        (
            AdmissionMode::FallbackHost,
            LaunchMode::Direct,
            "spawn_pending",
        ),
    ] {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        install(&dir.join("fake-vmm"), FAKE_VMM)?;
        install(&dir.join("cede"), &FAKE_CEDE.replace("JOB", JOB))?;
        fs::write(dir.join("base.raw"), "disk")?;
        let manager = open(dir, admission).await?;
        let lease = create(&manager, dir).await?;
        drop(manager);
        assert_eq!(lease.launch_mode, launch_mode);
        assert!(lease.boot_id.is_some() && is_running(&lease));

        // The driver had not recorded what it was about to start.
        let store = LeaseStore::open(dir.join("state"))?;
        let stored =
            || -> TestResult<LeaseRecord> { Ok(store.get(&lease.lease_id)?.ok_or("no lease")?) };
        forget_boot(&store, &lease)?;
        let marker = forget_vmm(&lease, pending)?;
        let manager = open(dir, admission).await?;
        assert_eq!(stored()?.state, LeaseState::Destroying);
        assert!(is_running(&lease) && lease.runtime_dir.join("rootfs.raw").exists());
        assert_eq!(store.total_committed_memory_mib()?, 64);
        assert!(!dir.join("cancelled").exists());
        drop(manager);

        // It had, but the daemon had not.
        let path = lease.runtime_dir.join(".instance.json");
        fs::write(path, marker.to_string())?;
        open(dir, admission).await?;
        let released = stored()?;
        assert_eq!(released.state, LeaseState::Released);
        assert_eq!(released.boot_id, None);
        assert!(!is_running(&lease));
        assert_eq!(
            dir.join("stopped").exists(),
            admission == AdmissionMode::Cede
        );
        assert_eq!(runtime_files(&lease)?, NO_FILES);
    }
    Ok(())
}

/// Intentional fail-closed recovery boundaries when a daemon crashes after persisting
/// `Booting` + `LaunchMode::Cede` (`cede_job_id: None`) without a verifiable clean prepared
/// marker or Cede job ID: the lease stays `Destroying`, its disk is preserved, committed memory
/// remains accounted, and nothing is blindly released or cancelled.
#[tokio::test]
async fn a_cede_boot_crash_without_verifiable_marker_fails_closed_with_committed_memory()
-> TestResult {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let (store, lease) = crash_during_cede_boot(dir).await?;
    let stored =
        || -> TestResult<LeaseRecord> { Ok(store.get(&lease.lease_id)?.ok_or("no lease")?) };
    let marker_path = lease.runtime_dir.join(".instance.json");
    let original_marker = fs::read(&marker_path)?;

    let assert_failed_closed = |case: &str| -> TestResult {
        assert_eq!(stored()?.state, LeaseState::Destroying, "{case}");
        assert!(
            is_running(&lease) && lease.runtime_dir.join("rootfs.raw").exists(),
            "{case}"
        );
        assert_eq!(store.total_committed_memory_mib()?, 64, "{case}");
        assert!(!dir.join("cancelled").exists(), "{case}");
        Ok(())
    };

    // 1. Pre-boot ledger write (`Booting`, `LaunchMode::Cede`, `cede_job_id: None`) with missing
    //    `.instance.json`: cannot prove `boot()` never reserved a Cede launch.
    fs::remove_file(&marker_path)?;
    let manager = open(dir, AdmissionMode::Cede).await?;
    assert_failed_closed("missing marker")?;
    drop(manager);

    // 2. Marker records `boot_id` + `launch_mode: "cede"` with no `cede_job_pending`,
    //    `spawn_pending`, `cede_job_id`, `pid`, or `pid_start_ticks`.
    forget_boot(&store, &stored()?)?;
    let unconfirmed_cede_marker = json!({
        "instance_id": lease.instance_id,
        "boot_id": lease.boot_id,
        "pid": null,
        "pid_start_ticks": null,
        "aux_pid": null,
        "aux_pid_start_ticks": null,
        "cede_job_id": null,
        "launch_mode": "cede",
    });
    fs::write(&marker_path, unconfirmed_cede_marker.to_string())?;
    let manager = open(dir, AdmissionMode::Cede).await?;
    assert_failed_closed("cede marker without job id")?;
    drop(manager);

    // 3. Prepared-only `.instance.json` (no `boot_id`, `launch_mode: "unknown"`, no pending
    //    flags/pids/job) cannot clear a planned `LaunchMode::Cede` lease that lacks `boot_id`.
    store.save(&LeaseRecord {
        state: LeaseState::Booting,
        boot_id: None,
        pid: None,
        pid_start_ticks: None,
        cede_job_id: None,
        ..stored()?
    })?;
    let prepared_only_marker = json!({
        "instance_id": lease.instance_id,
        "pid": null,
        "pid_start_ticks": null,
        "aux_pid": null,
        "aux_pid_start_ticks": null,
        "cede_job_id": null,
        "launch_mode": "unknown",
    });
    fs::write(&marker_path, prepared_only_marker.to_string())?;
    let manager = open(dir, AdmissionMode::Cede).await?;
    assert_failed_closed("prepared-only marker without lease boot_id")?;
    drop(manager);

    // Restore `boot_id` and the recorded marker so the test stops its fake VMM cleanly.
    store.save(&LeaseRecord {
        state: LeaseState::Booting,
        boot_id: lease.boot_id.clone(),
        pid: None,
        pid_start_ticks: None,
        cede_job_id: None,
        ..stored()?
    })?;
    fs::write(&marker_path, &original_marker)?;
    open(dir, AdmissionMode::Cede).await?;
    assert_eq!(stored()?.state, LeaseState::Released);
    assert!(!is_running(&lease) && dir.join("stopped").exists());
    assert_eq!(store.total_committed_memory_mib()?, 0);
    assert_eq!(runtime_files(&lease)?, NO_FILES);
    Ok(())
}

/// Boots a VM under Cede whose daemon dies before it can record the outcome. Only the marker of the
/// driver names the job.
async fn crash_during_cede_boot(dir: &Path) -> TestResult<(LeaseStore, LeaseRecord)> {
    install(&dir.join("fake-vmm"), FAKE_VMM)?;
    install(&dir.join("cede"), &FAKE_CEDE.replace("JOB", JOB))?;
    fs::write(dir.join("base.raw"), "disk")?;
    let manager = open(dir, AdmissionMode::Cede).await?;
    let lease = create(&manager, dir).await?;
    drop(manager);
    let store = LeaseStore::open(dir.join("state"))?;
    forget_boot(&store, &lease)?;
    Ok((store, lease))
}

fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

/// The driver deletes its marker with the VM. The teardown then fails, and a later daemon has to
/// finish it from the lease alone.
#[tokio::test]
async fn a_recovered_job_is_still_known_after_the_driver_has_forgotten_it() -> TestResult {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let (store, lease) = crash_during_cede_boot(dir).await?;
    let stored =
        || -> TestResult<LeaseRecord> { Ok(store.get(&lease.lease_id)?.ok_or("no lease")?) };
    assert_eq!(stored()?.cede_job_id, None);
    store.save(&LeaseRecord {
        cleanup_artifacts_on_release: true,
        ..stored()?
    })?;
    // Nothing can be deleted from here.
    let artifacts = dir.join("state/artifacts");
    set_mode(&artifacts, 0o555)?;
    let manager = open(dir, AdmissionMode::Cede).await?;
    drop(manager);
    let pending = stored()?;
    set_mode(&artifacts, 0o755)?;
    assert!(!is_running(&lease) && dir.join("stopped").exists());
    assert_eq!(runtime_files(&lease)?, NO_FILES);
    assert_eq!(pending.state, LeaseState::Destroying);
    assert_eq!(pending.cede_job_id.as_deref(), Some(JOB));
    assert_eq!(store.total_committed_memory_mib()?, 64);

    open(dir, AdmissionMode::Cede).await?;
    assert_eq!(stored()?.state, LeaseState::Released);
    assert_eq!(store.total_committed_memory_mib()?, 0);
    assert!(!lease.artifact_dir.ok_or("no artifacts")?.exists());
    Ok(())
}

#[tokio::test]
async fn a_recovered_job_is_not_stopped_before_it_is_recorded() -> TestResult {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let (store, lease) = crash_during_cede_boot(dir).await?;
    let stored =
        || -> TestResult<LeaseRecord> { Ok(store.get(&lease.lease_id)?.ok_or("no lease")?) };
    // A daemon that cannot save leases does not even start, so the ledger fails once it has. Until
    // then an incomplete marker keeps it from tearing the VM down.
    let complete = forget_vmm(&lease, "cede_job_pending")?.to_string();
    let manager = open(dir, AdmissionMode::Cede).await?;
    let marker = lease.runtime_dir.join(".instance.json");
    fs::write(&marker, &complete)?;

    let leases = dir.join("state/leases");
    set_mode(&leases, 0o555)?;
    let swept = manager.sweep().await;
    set_mode(&leases, 0o755)?;
    let (released, pending) = swept?;
    assert_eq!((released.len(), pending), (0, vec![lease.lease_id.clone()]));
    assert!(is_running(&lease) && !dir.join("cancelled").exists());
    assert!(lease.runtime_dir.join("rootfs.raw").exists());
    assert_eq!(fs::read_to_string(&marker)?, complete);
    let unchanged = stored()?;
    assert_eq!(unchanged.state, LeaseState::Destroying);
    assert_eq!((unchanged.pid, unchanged.cede_job_id), (None, None));

    let (released, _) = manager.sweep().await?;
    assert_eq!(released, [lease.lease_id.as_str()]);
    assert_eq!(stored()?.state, LeaseState::Released);
    assert!(!is_running(&lease) && dir.join("stopped").exists());
    assert_eq!(runtime_files(&lease)?, NO_FILES);
    Ok(())
}

/// The lease still says that Cede was to launch the VM. Without the marker, nothing would show that
/// it never did.
#[tokio::test]
async fn a_failed_cede_boot_that_was_not_recorded_keeps_the_marker() -> TestResult {
    let host = Host::start_with(FakeGuest::default(), |config| {
        config.admission = AdmissionMode::Cede;
    })
    .await?;
    let state_dir = host.config.state_dir.clone();
    *host.backend.refuse.lock().map_err(|err| err.to_string())? = Some(1);
    *host
        .backend
        .lose_ledger
        .lock()
        .map_err(|err| err.to_string())? = Some(state_dir.clone());
    assert!(host.create(json!({})).await.is_err());
    assert_eq!(host.backend.destroys.load(Ordering::Relaxed), 0);
    restore_ledger(&state_dir)?;
    let lease = host.only_lease()?;
    assert_eq!(lease.launch_mode, LaunchMode::Cede);
    assert_eq!(runtime_files(&lease)?, [".instance.json", "rootfs.raw"]);

    host.reconcile().await?;
    assert_eq!(host.only_lease()?.state, LeaseState::Released);
    assert_eq!(runtime_files(&lease)?, NO_FILES);
    Ok(())
}

/// Like the last one, but the daemon that knew of the failure is gone. All that shows it is the marker,
/// which names no boot.
#[tokio::test]
async fn a_failed_cede_boot_that_was_not_recorded_is_released_by_a_later_daemon() -> TestResult {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let (leases, artifacts) = (dir.join("state/leases"), dir.join("state/artifacts"));
    // Cede defers the job, and from then on no lease can be saved.
    let script = "#!/bin/sh\nchmod 555 \"$(dirname \"$0\")/state/leases\"\nexit 75\n";
    install(&dir.join("cede"), script)?;
    fs::write(dir.join("base.raw"), "disk")?;
    let manager = open(dir, AdmissionMode::Cede).await?;
    assert!(create(&manager, dir).await.is_err());
    drop(manager);
    let store = LeaseStore::open(dir.join("state"))?;
    let stored = || -> TestResult<LeaseRecord> {
        let lease = store.list(None)?.into_iter().next();
        Ok(lease.ok_or("no lease")?)
    };
    let lease = stored()?;
    assert_eq!(lease.launch_mode, LaunchMode::Cede);
    assert!(lease.boot_id.is_some() && lease.cede_job_id.is_none() && lease.pid.is_none());
    let marker = lease.runtime_dir.join(".instance.json");
    let clean = fs::read_to_string(&marker)?;
    let recorded: Value = serde_json::from_str(&clean)?;
    assert!(recorded.get("boot_id").is_none(), "{clean}");
    assert_eq!(
        recorded["instance_id"].as_str(),
        lease.instance_id.as_deref()
    );

    // No daemon starts without a ledger. One that loses it later must not delete the marker first.
    let refused = open(dir, AdmissionMode::Cede).await;
    set_mode(&leases, 0o755)?;
    assert!(refused.is_err());
    assert_eq!(fs::read_to_string(&marker)?, clean);
    let mut pending = recorded.clone();
    pending["cede_job_pending"] = json!(true);
    fs::write(&marker, pending.to_string())?;
    let manager = open(dir, AdmissionMode::Cede).await?;
    fs::write(&marker, &clean)?;
    set_mode(&leases, 0o555)?;
    let swept = manager.sweep().await;
    set_mode(&leases, 0o755)?;
    assert_eq!(swept?, (vec![], vec![lease.lease_id.clone()]));
    assert_eq!(fs::read_to_string(&marker)?, clean);
    assert!(lease.runtime_dir.join("rootfs.raw").exists());
    assert_eq!(stored()?.launch_mode, LaunchMode::Cede);
    drop(manager);

    // Once it can, it records the launch before the marker is gone. The artifacts hold up the rest.
    store.save(&LeaseRecord {
        cleanup_artifacts_on_release: true,
        ..stored()?
    })?;
    set_mode(&artifacts, 0o555)?;
    let manager = open(dir, AdmissionMode::Cede).await;
    set_mode(&artifacts, 0o755)?;
    drop(manager?);
    let recovered = stored()?;
    assert_eq!(recovered.state, LeaseState::Destroying);
    assert_eq!(recovered.launch_mode, LaunchMode::Unknown);
    assert_eq!(runtime_files(&lease)?, NO_FILES);

    open(dir, AdmissionMode::Cede).await?;
    assert_eq!(stored()?.state, LeaseState::Released);
    assert_eq!(store.total_committed_memory_mib()?, 0);
    Ok(())
}

/// The real driver refuses to destroy a VM whose handle does not match its own marker.
#[tokio::test]
async fn the_real_driver_can_destroy_what_an_earlier_daemon_booted() -> TestResult {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    install(&dir.join("fake-vmm"), FAKE_VMM)?;
    fs::write(dir.join("base.raw"), "disk")?;
    let manager = open(dir, AdmissionMode::FallbackHost).await?;
    let died = create(&manager, dir).await?;
    let booting = create(&manager, dir).await?;
    let ready = create(&manager, dir).await?;
    drop(manager);

    kill(&died).await?;
    // As if an older daemon, which did not record boot IDs, had died during the boot.
    let store = LeaseStore::open(dir.join("state"))?;
    let unidentified = LeaseRecord {
        boot_id: None,
        ..booting.clone()
    };
    forget_boot(&store, &unidentified)?;
    assert!(is_running(&booting));

    let manager = open(dir, AdmissionMode::FallbackHost).await?;
    let state = |lease: &LeaseRecord| -> TestResult<LeaseState> {
        Ok(store.get(&lease.lease_id)?.ok_or("no lease")?.state)
    };
    assert_eq!(state(&died)?, LeaseState::Released);
    // The lease does not name its VMM, so that must not be guessed: its disk stays while it runs.
    assert_eq!(state(&booting)?, LeaseState::Destroying);
    assert!(is_running(&booting) && booting.runtime_dir.join("rootfs.raw").exists());

    assert_eq!(state(&ready)?, LeaseState::Ready);
    let destroy = json!({"type": "destroy_lease", "lease_id": ready.lease_id, "owner": OWNER});
    let response = manager.handle(serde_json::from_value(destroy)?).await;
    assert!(
        matches!(response, DaemonResponse::LeaseDestroyed { .. }),
        "{response:?}"
    );
    assert!(!is_running(&ready) && runtime_files(&ready)?.is_empty());

    kill(&booting).await?;
    manager.sweep().await?;
    assert_eq!(state(&booting)?, LeaseState::Released);
    assert_eq!(runtime_files(&booting)?, NO_FILES);
    Ok(())
}

struct FaultyBackend {
    inner: Arc<FakeBackend>,
    panic_screenshot_for: Mutex<Option<String>>,
    panic_screenshot_except: Mutex<Option<String>>,
    panic_destroy_for: Mutex<Option<String>>,
    panic_boot: AtomicBool,
    gate_boot: AtomicBool,
    entered_boot: Arc<tokio::sync::Notify>,
    release_boot: Arc<tokio::sync::Notify>,
    gate_screenshot: AtomicBool,
    entered_screenshot: Arc<tokio::sync::Notify>,
    release_screenshot: Arc<tokio::sync::Notify>,
}

impl FaultyBackend {
    fn new(inner: Arc<FakeBackend>) -> Self {
        Self {
            inner,
            panic_screenshot_for: Mutex::new(None),
            panic_screenshot_except: Mutex::new(None),
            panic_destroy_for: Mutex::new(None),
            panic_boot: AtomicBool::new(false),
            gate_boot: AtomicBool::new(false),
            entered_boot: Arc::new(tokio::sync::Notify::new()),
            release_boot: Arc::new(tokio::sync::Notify::new()),
            gate_screenshot: AtomicBool::new(false),
            entered_screenshot: Arc::new(tokio::sync::Notify::new()),
            release_screenshot: Arc::new(tokio::sync::Notify::new()),
        }
    }
}

#[async_trait]
impl VmBackend for FaultyBackend {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn supported_os(&self) -> GuestOs {
        self.inner.supported_os()
    }

    fn probe(&self, data_dir: &Path) -> HostReadiness {
        self.inner.probe(data_dir)
    }

    async fn prepare(&self, spec: &VmSpec) -> Result<VmHandle, VmError> {
        self.inner.prepare(spec).await
    }

    async fn boot(&self, handle: &mut VmHandle, spec: &VmSpec) -> Result<(), VmError> {
        if self.gate_boot.swap(false, Ordering::AcqRel) {
            self.entered_boot.notify_one();
            self.release_boot.notified().await;
        }
        if self.panic_boot.load(Ordering::Acquire) {
            std::panic::resume_unwind(Box::new("injected boot panic"));
        }
        self.inner.boot(handle, spec).await
    }

    async fn inspect(&self, handle: &VmHandle) -> Result<VmRuntimeState, VmError> {
        self.inner.inspect(handle).await
    }

    async fn wait(&self, handle: &VmHandle) -> Result<VmExitStatus, VmError> {
        self.inner.wait(handle).await
    }

    async fn screenshot(&self, handle: &VmHandle, output_path: &Path) -> Result<(), VmError> {
        let should_panic = self
            .panic_screenshot_for
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_deref()
            == Some(handle.vm_id.as_str())
            || self
                .panic_screenshot_except
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_deref()
                .is_some_and(|keep| handle.vm_id != keep);
        if should_panic {
            if self.gate_screenshot.swap(false, Ordering::AcqRel) {
                self.entered_screenshot.notify_one();
                self.release_screenshot.notified().await;
            }
            std::panic::resume_unwind(Box::new("injected screenshot panic"));
        }
        self.inner.screenshot(handle, output_path).await
    }

    async fn destroy(&self, handle: &VmHandle) -> Result<(), VmError> {
        let should_panic = self
            .panic_destroy_for
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_deref()
            == Some(handle.vm_id.as_str());
        if should_panic {
            std::panic::resume_unwind(Box::new("injected destroy panic"));
        }
        self.inner.destroy(handle).await
    }
}

#[derive(Clone, Copy)]
enum MalformedFrame {
    InvalidMagic,
    OversizedLength,
    InvalidJson,
}

struct MalformedGuest {
    inner: Arc<FakeGuest>,
}

#[async_trait]
impl GuestConnector for MalformedGuest {
    async fn connect(&self, lease: &LeaseRecord) -> Result<Box<dyn AsyncIo>, ProtocolError> {
        let kind = match lease.idempotency_key.as_deref() {
            Some("bad-magic") => Some(MalformedFrame::InvalidMagic),
            Some("bad-oversized") => Some(MalformedFrame::OversizedLength),
            Some("bad-json") => Some(MalformedFrame::InvalidJson),
            _ => None,
        };
        let Some(kind) = kind else {
            return self.inner.connect(lease).await;
        };
        let (host, mut guest) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let Ok(frame) = read_frame(&mut guest).await else {
                return;
            };
            let Ok(RpcRequest {
                id,
                body: AgentRequest::Ping,
            }) = serde_json::from_slice(&frame.payload)
            else {
                return;
            };
            let ready = AgentResponse::Ready {
                protocol_version: PROTOCOL_VERSION,
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
                agent_version: "rogue".to_owned(),
                desktop_state: DesktopState::ServiceReady,
                capabilities: Vec::new(),
            };
            if let Ok(reply) = Frame::control(&RpcResponse { id, body: ready }) {
                let _ = write_frame(&mut guest, &reply).await;
            }
            if read_frame(&mut guest).await.is_err() {
                return;
            }
            match kind {
                MalformedFrame::InvalidMagic => {
                    let _ = guest
                        .write_all(b"NOPE\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
                        .await;
                }
                MalformedFrame::OversizedLength => {
                    let hdr = [
                        b'G', b'N', b'T', b'R', 1, 1, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff,
                    ];
                    let _ = guest.write_all(&hdr).await;
                }
                MalformedFrame::InvalidJson => {
                    let frame = Frame::new(FrameKind::Control, 0, b"{not json".to_vec());
                    let _ = write_frame(&mut guest, &frame).await;
                }
            }
        });
        Ok(Box::new(host))
    }
}

async fn start_containment_server(
    dir: &Path,
    backend: Arc<FaultyBackend>,
    connector: Arc<dyn GuestConnector>,
) -> TestResult<(DaemonClient, tokio::task::JoinHandle<()>, Arc<LeaseManager>)> {
    let mut config = DaemonConfig::new(dir.join("state"));
    config.admission = AdmissionMode::FallbackHost;
    config.politeness = PolitenessConfig {
        max_cpu_some_avg10: f64::MAX,
        max_io_some_avg10: f64::MAX,
        max_memory_some_avg10: f64::MAX,
        min_free_memory_mib: 0,
    };
    config.cede_bin = dir.join("no-cede-here");
    config.ready_timeout = Duration::from_secs(2);
    let backends = Backends {
        linux_direct: Arc::clone(&backend) as Arc<dyn VmBackend>,
        qemu_uefi: backend as Arc<dyn VmBackend>,
    };
    let manager = LeaseManager::open(config.clone(), backends, connector).await?;
    let socket = config.state_dir.join("gantryd.sock");
    let server = DaemonServer::bind(&socket, Arc::clone(&manager)).await?;
    let handle = tokio::spawn(server.run());
    Ok((DaemonClient::new(socket), handle, manager))
}

async fn create_via_client(client: &DaemonClient, key: Option<&str>) -> TestResult<LeaseRecord> {
    let request: DaemonRequest = serde_json::from_value(json!({
        "type": "create_lease", "owner": OWNER, "os": "linux", "boot": crate::support::boot(),
        "idempotency_key": key, "vcpus": 1, "memory_mib": 64, "ttl_secs": 600,
        "idle_timeout_secs": 300,
    }))?;
    match client.request(&request).await? {
        DaemonResponse::LeaseCreated { lease, .. } => Ok(*lease),
        other => Err(format!("unexpected response: {other:?}").into()),
    }
}

async fn stop_containment_server(
    client: &DaemonClient,
    handle: tokio::task::JoinHandle<()>,
) -> TestResult {
    let _ = client.request(&DaemonRequest::Shutdown).await;
    Ok(tokio::time::timeout(Duration::from_secs(10), handle).await??)
}

#[tokio::test]
async fn a_panicking_lease_request_does_not_abort_sibling_leases() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let backend = Arc::new(FaultyBackend::new(Arc::default()));
    let guest = Arc::new(FakeGuest::default());
    let (client, server, _) =
        start_containment_server(tmp.path(), Arc::clone(&backend), guest).await?;

    let lease_a = create_via_client(&client, None).await?;
    let lease_b = create_via_client(&client, None).await?;
    *backend
        .panic_screenshot_for
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(lease_a.lease_id.clone());

    let shot_a: DaemonRequest = serde_json::from_value(json!({
        "type": "screenshot", "lease_id": lease_a.lease_id, "owner": OWNER,
        "name": "boom", "source": "host",
    }))?;
    let err = client
        .request(&shot_a)
        .await
        .err()
        .ok_or("expected panicked request to return undetermined error")?;
    assert_eq!(err.exit_code, GantryExitCode::Undetermined);

    assert!(matches!(
        client.request(&DaemonRequest::Ping).await?,
        DaemonResponse::Pong { .. }
    ));
    let exec_b: DaemonRequest = serde_json::from_value(exec(&lease_b, "echo ok", json!({})))?;
    match client.request(&exec_b).await? {
        DaemonResponse::ExecFinished(res) => {
            assert_eq!(res.exit_code, GantryExitCode::Ok);
            assert_eq!(res.stdout, "ok\n");
        }
        other => return Err(format!("unexpected response: {other:?}").into()),
    }

    stop_containment_server(&client, server).await
}

#[tokio::test]
async fn a_panicking_reap_task_reports_pending_and_still_reaps_siblings() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let backend = Arc::new(FaultyBackend::new(Arc::default()));
    let guest = Arc::new(FakeGuest::default());
    let (client, server, _) =
        start_containment_server(tmp.path(), Arc::clone(&backend), guest).await?;

    let lease_a = create_via_client(&client, None).await?;
    let lease_b = create_via_client(&client, None).await?;
    let store = LeaseStore::open(tmp.path().join("state"))?;
    for id in [&lease_a.lease_id, &lease_b.lease_id] {
        let mut lease = store.get(id)?.ok_or("missing lease")?;
        lease.last_active_epoch_s -= 1000;
        store.save(&lease)?;
    }
    *backend
        .panic_destroy_for
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(lease_a.lease_id.clone());

    match client.request(&DaemonRequest::Reconcile).await? {
        DaemonResponse::Reconciled { released, pending } => {
            assert!(released.contains(&lease_b.lease_id), "{released:?}");
            assert!(pending.contains(&lease_a.lease_id), "{pending:?}");
        }
        other => return Err(format!("unexpected response: {other:?}").into()),
    }
    assert!(matches!(
        client.request(&DaemonRequest::Ping).await?,
        DaemonResponse::Pong { .. }
    ));

    *backend
        .panic_destroy_for
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = None;
    match client.request(&DaemonRequest::Reconcile).await? {
        DaemonResponse::Reconciled { released, pending } => {
            assert!(released.contains(&lease_a.lease_id), "{released:?}");
            assert!(pending.is_empty(), "{pending:?}");
        }
        other => return Err(format!("unexpected response: {other:?}").into()),
    }

    stop_containment_server(&client, server).await
}

#[tokio::test]
async fn malformed_guest_frames_on_one_lease_do_not_affect_sibling_leases() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let backend = Arc::new(FaultyBackend::new(Arc::default()));
    let guest = Arc::new(MalformedGuest {
        inner: Arc::default(),
    });
    let (client, server, _) =
        start_containment_server(tmp.path(), Arc::clone(&backend), guest).await?;

    let sibling = create_via_client(&client, Some("healthy")).await?;
    for (key, expected_detail) in [
        ("bad-magic", "invalid frame magic"),
        ("bad-oversized", "payload exceeds 4 MiB"),
        ("bad-json", "invalid stream frame or control envelope"),
    ] {
        let bad = create_via_client(&client, Some(key)).await?;
        let req: DaemonRequest = serde_json::from_value(exec(&bad, "true", json!({})))?;
        let (exit_code, detail) = match client.request(&req).await {
            Ok(DaemonResponse::ExecFinished(res)) => (res.exit_code, res.detail),
            Err(err) => (err.exit_code, err.message),
            Ok(other) => return Err(format!("{key}: unexpected response: {other:?}").into()),
        };
        assert_eq!(exit_code, GantryExitCode::Undetermined, "{key}: {detail}");
        assert!(detail.contains(expected_detail), "{key}: {detail}");
    }

    let exec_b: DaemonRequest = serde_json::from_value(exec(&sibling, "echo alive", json!({})))?;
    match client.request(&exec_b).await? {
        DaemonResponse::ExecFinished(res) => {
            assert_eq!(res.exit_code, GantryExitCode::Ok);
            assert_eq!(res.stdout, "alive\n");
        }
        other => return Err(format!("unexpected response: {other:?}").into()),
    }

    stop_containment_server(&client, server).await
}

#[tokio::test]
async fn a_panicking_screenshot_inside_a_run_destroys_its_vm_and_saves_an_undetermined_receipt()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let backend = Arc::new(FaultyBackend::new(Arc::default()));
    let guest = Arc::new(FakeGuest::default());
    let (client, server, _) =
        start_containment_server(tmp.path(), Arc::clone(&backend), guest).await?;

    let sibling = create_via_client(&client, Some("healthy-sibling")).await?;
    *backend
        .panic_screenshot_except
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(sibling.lease_id.clone());

    let run_spec = spec(
        json!([{"kind": "screenshot", "name": "boom", "source": "host"}]),
        json!({"idempotency_key": "panic-run"}),
    );
    let run_req: DaemonRequest = serde_json::from_value(json!({"type": "run", "spec": run_spec}))?;
    let err = client
        .request(&run_req)
        .await
        .err()
        .ok_or("expected panicked run to return undetermined error")?;
    let receipt = err.receipt.as_deref().ok_or("missing receipt")?;
    assert_eq!(err.exit_code, GantryExitCode::Undetermined);
    assert_eq!(receipt.exit_code, 3);
    assert!(receipt.host_observed.destroyed);
    let artifacts = receipt
        .host_observed
        .artifact_dir
        .as_ref()
        .ok_or("missing artifact_dir")?;
    let saved: gantry_vm::GantryReceipt =
        serde_json::from_slice(&fs::read(artifacts.join("receipt.json"))?)?;
    assert_eq!(&saved, receipt);

    let store = LeaseStore::open(tmp.path().join("state"))?;
    let run_lease = store
        .get(&receipt.lease_id)?
        .ok_or("missing run lease in store")?;
    assert_eq!(run_lease.state, LeaseState::Released);
    assert_eq!(runtime_files(&run_lease)?, NO_FILES);
    assert_eq!(run_lease.pid, None);

    // A sequential retry after release creates a fresh run lease and still returns exit 3
    // (never `InfraFailed` 70 from an abandoned lease left `Running`).
    let retry = client
        .request(&run_req)
        .await
        .err()
        .ok_or("expected retry of panicked keyed run to return undetermined")?;
    let retry_receipt = retry.receipt.as_deref().ok_or("missing retry receipt")?;
    assert_eq!(retry.exit_code, GantryExitCode::Undetermined);
    assert_eq!(retry_receipt.exit_code, 3);
    assert!(retry_receipt.host_observed.destroyed);
    assert_ne!(retry_receipt.lease_id, receipt.lease_id);
    assert_eq!(
        store
            .get(&retry_receipt.lease_id)?
            .ok_or("missing retry lease")?
            .state,
        LeaseState::Released
    );

    let exec_b: DaemonRequest = serde_json::from_value(exec(&sibling, "echo ok", json!({})))?;
    match client.request(&exec_b).await? {
        DaemonResponse::ExecFinished(res) => {
            assert_eq!(res.exit_code, GantryExitCode::Ok);
            assert_eq!(res.stdout, "ok\n");
        }
        other => return Err(format!("unexpected response: {other:?}").into()),
    }

    stop_containment_server(&client, server).await
}

/// Relies on the caller parking the active lease in `Running` or `Booting` (skipping
/// `credit_pauses`) with `admission` uncontended, so `slot.owner.lock_owned().await` is the first
/// await reached during the initial poll of `manager.handle(request)`.
async fn spawn_queued_request(
    manager: &Arc<LeaseManager>,
    request: DaemonRequest,
) -> TestResult<tokio::task::JoinHandle<DaemonResponse>> {
    let queued = Arc::new(tokio::sync::Notify::new());
    let was_queued = Arc::new(AtomicBool::new(false));
    let task = tokio::spawn({
        let manager = Arc::clone(manager);
        let queued = Arc::clone(&queued);
        let was_queued = Arc::clone(&was_queued);
        async move {
            let fut = manager.handle(request);
            let mut fut = std::pin::pin!(fut);
            let mut polled = false;
            poll_fn(|cx| {
                let state = fut.as_mut().poll(cx);
                if !polled {
                    polled = true;
                    was_queued.store(state.is_pending(), Ordering::Release);
                    queued.notify_one();
                }
                state
            })
            .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), queued.notified()).await?;
    assert!(
        was_queued.load(Ordering::Acquire),
        "second request completed without queuing behind the active owner"
    );
    Ok(task)
}

#[tokio::test]
async fn concurrent_waiter_during_panicking_execute_gets_exit_3_receipt() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let backend = Arc::new(FaultyBackend::new(Arc::default()));
    let guest = Arc::new(FakeGuest::default());
    let (client, server, manager) =
        start_containment_server(tmp.path(), Arc::clone(&backend), guest).await?;

    *backend
        .panic_screenshot_except
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some("none".to_owned());
    backend.gate_screenshot.store(true, Ordering::Release);

    let run_spec = spec(
        json!([{"kind": "screenshot", "name": "boom", "source": "host"}]),
        json!({"idempotency_key": "concurrent-exec-panic"}),
    );
    let run_req: DaemonRequest = serde_json::from_value(json!({"type": "run", "spec": run_spec}))?;
    let first = {
        let client = client.clone();
        let run_req = run_req.clone();
        tokio::spawn(async move { client.request(&run_req).await })
    };
    tokio::time::timeout(
        Duration::from_secs(10),
        backend.entered_screenshot.notified(),
    )
    .await?;

    let second = spawn_queued_request(&manager, run_req).await?;
    backend.release_screenshot.notify_one();

    let first_err = tokio::time::timeout(Duration::from_secs(10), first)
        .await??
        .err()
        .ok_or("first run should return undetermined")?;
    let DaemonResponse::Error(second_err) =
        tokio::time::timeout(Duration::from_secs(10), second).await??
    else {
        return Err("queued waiter should return undetermined, not 70 or ok".into());
    };
    let first_receipt = first_err
        .receipt
        .as_deref()
        .ok_or("missing first receipt")?;
    let second_receipt = second_err
        .receipt
        .as_deref()
        .ok_or("missing second receipt")?;
    assert_eq!(first_err.exit_code, GantryExitCode::Undetermined);
    assert_eq!(second_err.exit_code, GantryExitCode::Undetermined);
    assert_eq!(first_receipt.lease_id, second_receipt.lease_id);
    assert!(first_receipt.host_observed.destroyed);
    assert!(second_receipt.host_observed.destroyed);

    let store = LeaseStore::open(tmp.path().join("state"))?;
    let lease = store
        .get(&first_receipt.lease_id)?
        .ok_or("missing lease in store")?;
    assert_eq!(lease.state, LeaseState::Released);
    assert_eq!(runtime_files(&lease)?, NO_FILES);
    stop_containment_server(&client, server).await
}

#[tokio::test]
async fn concurrent_waiter_during_panicking_start_gets_exit_3_receipt() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let backend = Arc::new(FaultyBackend::new(Arc::default()));
    let guest = Arc::new(FakeGuest::default());
    let (client, server, manager) =
        start_containment_server(tmp.path(), Arc::clone(&backend), guest).await?;

    backend.panic_boot.store(true, Ordering::Release);
    backend.gate_boot.store(true, Ordering::Release);

    let run_spec = spec(
        json!([sh("echo ok")]),
        json!({"idempotency_key": "concurrent-start-panic"}),
    );
    let run_req: DaemonRequest = serde_json::from_value(json!({"type": "run", "spec": run_spec}))?;
    let first = {
        let client = client.clone();
        let run_req = run_req.clone();
        tokio::spawn(async move { client.request(&run_req).await })
    };
    tokio::time::timeout(Duration::from_secs(10), backend.entered_boot.notified()).await?;

    let second = spawn_queued_request(&manager, run_req).await?;
    backend.release_boot.notify_one();

    let first_err = tokio::time::timeout(Duration::from_secs(10), first)
        .await??
        .err()
        .ok_or("first run should return undetermined")?;
    let DaemonResponse::Error(second_err) =
        tokio::time::timeout(Duration::from_secs(10), second).await??
    else {
        return Err("queued waiter should return undetermined, not 70 or ok".into());
    };
    let first_receipt = first_err
        .receipt
        .as_deref()
        .ok_or("missing first receipt")?;
    let second_receipt = second_err
        .receipt
        .as_deref()
        .ok_or("missing second receipt")?;
    assert_eq!(first_err.exit_code, GantryExitCode::Undetermined);
    assert_eq!(second_err.exit_code, GantryExitCode::Undetermined);
    assert_eq!(first_receipt.lease_id, second_receipt.lease_id);
    assert!(first_receipt.host_observed.destroyed);
    assert!(second_receipt.host_observed.destroyed);

    let store = LeaseStore::open(tmp.path().join("state"))?;
    let lease = store
        .get(&first_receipt.lease_id)?
        .ok_or("missing lease in store")?;
    assert_eq!(lease.state, LeaseState::Released);
    assert_eq!(runtime_files(&lease)?, NO_FILES);
    stop_containment_server(&client, server).await
}
