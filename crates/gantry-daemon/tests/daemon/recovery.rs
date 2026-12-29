//! What a new daemon does with the leases of one that died.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use gantry_daemon::{Backends, DaemonConfig, DaemonRequest, DaemonResponse, LeaseManager};
use gantry_policy::{AdmissionMode, PolitenessConfig};
use gantry_vm::{
    CloudHypervisorBackend, GantryExitCode, LaunchMode, LeaseRecord, LeaseState, LeaseStore,
    QemuDesktopBackend, pid_matches_live_process,
};
use serde_json::json;

use crate::support::{
    FakeGuest, Host, OWNER, TestResult, boot_spec, eventually, install, sh, spec,
};

fn is_running(lease: &LeaseRecord) -> bool {
    lease
        .pid
        .is_some_and(|pid| pid_matches_live_process(pid, lease.pid_start_ticks))
}

async fn kill(lease: &LeaseRecord) -> TestResult {
    let pid = lease.pid.ok_or("no pid")?.to_string();
    let killed = std::process::Command::new("kill")
        .args(["-9", &pid])
        .status()?;
    assert!(killed.success());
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
    assert!(!lease.runtime_dir.exists());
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

/// A manager with the real Cloud Hypervisor driver, which shares no memory with an earlier one.
async fn open(dir: &Path) -> TestResult<Arc<LeaseManager>> {
    let mut config = DaemonConfig::new(dir.join("state"));
    config.admission = AdmissionMode::FallbackHost;
    config.politeness = PolitenessConfig {
        max_cpu_some_avg10: f64::MAX,
        max_io_some_avg10: f64::MAX,
        max_memory_some_avg10: f64::MAX,
        min_free_memory_mib: 0,
    };
    let backends = Backends {
        linux_direct: Arc::new(CloudHypervisorBackend::new(dir.join("fake-vmm"))),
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

/// The real driver refuses to destroy a VM whose handle does not match its own marker.
#[tokio::test]
async fn the_real_driver_can_destroy_what_an_earlier_daemon_booted() -> TestResult {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    install(&dir.join("fake-vmm"), FAKE_VMM)?;
    fs::write(dir.join("base.raw"), "disk")?;
    let manager = open(dir).await?;
    let died = create(&manager, dir).await?;
    let booting = create(&manager, dir).await?;
    let ready = create(&manager, dir).await?;
    drop(manager);

    kill(&died).await?;
    // As if the daemon had died before it recorded what it booted.
    let store = LeaseStore::open(dir.join("state"))?;
    store.save(&LeaseRecord {
        state: LeaseState::Booting,
        pid: None,
        pid_start_ticks: None,
        launch_mode: LaunchMode::Unknown,
        ..booting.clone()
    })?;
    assert!(is_running(&booting));

    let manager = open(dir).await?;
    let state = |lease: &LeaseRecord| -> TestResult<LeaseState> {
        Ok(store.get(&lease.lease_id)?.ok_or("no lease")?.state)
    };
    assert_eq!(state(&died)?, LeaseState::Released);
    assert_eq!(state(&booting)?, LeaseState::Released);
    assert!(!is_running(&booting) && !booting.runtime_dir.exists());

    assert_eq!(state(&ready)?, LeaseState::Ready);
    let destroy = json!({"type": "destroy_lease", "lease_id": ready.lease_id, "owner": OWNER});
    let response = manager.handle(serde_json::from_value(destroy)?).await;
    assert!(
        matches!(response, DaemonResponse::LeaseDestroyed { .. }),
        "{response:?}"
    );
    assert!(!is_running(&ready) && !ready.runtime_dir.exists());
    Ok(())
}
