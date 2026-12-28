use std::error::Error;
use std::process::Command;
use std::time::{Duration, Instant};

use gantry_vm::{
    CreateLeaseRequest, GantryExitCode, GantryReceipt, GuestOs, GuestReportedEvidence, LeaseRecord,
    LeaseState, LeaseStore, RunSpec, ScreenshotEvidence, ScreenshotSource, check_owner_permission,
    parse_proc_stat_start_ticks, pid_matches_live_process, read_linux_pid_start_ticks,
};
use serde_json::{Value, json};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const NOW: u64 = 1_100;

fn merge(base: &mut Value, patch: &Value) {
    if let (Some(base), Some(patch)) = (base.as_object_mut(), patch.as_object()) {
        base.extend(patch.clone());
    }
}

/// Saves a lease created at t=1000 with a 600 s idle timer and 1800 s TTL, with `patch` applied.
fn seed(store: &LeaseStore, patch: &Value) -> TestResult<LeaseRecord> {
    let (lease, _) = store.create_or_get(&CreateLeaseRequest {
        owner: "run_1".to_owned(),
        idempotency_key: None,
        os: GuestOs::Linux,
        backend: "cloud-hypervisor".to_owned(),
        memory_mib: 2048,
        vcpus: 2,
        ttl_secs: 1800,
        idle_timeout_secs: 600,
        keep_on_fail_secs: Some(3600),
        now_epoch_s: 1_000,
    })?;
    let mut value = serde_json::to_value(lease)?;
    merge(&mut value, patch);
    let lease = serde_json::from_value(value)?;
    store.save(&lease)?;
    Ok(lease)
}

fn own_pid() -> TestResult<(u32, u64)> {
    let pid = std::process::id();
    let ticks = read_linux_pid_start_ticks(pid).ok_or("no /proc entry for this process")?;
    Ok((pid, ticks))
}

#[test]
fn receipt_json_separates_host_facts_from_guest_claims() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let store = LeaseStore::open(tmp.path())?;
    let lease = seed(&store, &json!({"artifact_dir": "/artifacts"}))?;
    let released = store.mark_released(&lease.lease_id, 1_200)?;

    let sources = [
        (ScreenshotSource::HostQmp, "host_qmp"),
        (ScreenshotSource::GuestDxgi, "guest_dxgi"),
        (ScreenshotSource::GuestWgc, "guest_wgc"),
        (ScreenshotSource::GuestOther, "guest_other"),
    ];
    let screenshots = sources.map(|(source, _)| ScreenshotEvidence {
        path: "a.png".into(),
        source,
        captured_at_epoch_s: 1_150,
        width: Some(1280),
        height: None,
    });
    let screenshots_json = sources.map(|(_, name)| {
        json!({"path": "a.png", "source": name, "captured_at_epoch_s": 1_150, "width": 1280, "height": null})
    });
    let guest = GuestReportedEvidence {
        exit_code: Some(101),
        stdout_tail: Some("out".to_owned()),
        ..GuestReportedEvidence::default()
    };
    let receipt = GantryReceipt::from_lease(&released, GantryExitCode::GuestNonZero, "none", 1_190)
        .with_host_details(
            Some("sha256:abc".to_owned()),
            Some("DesktopReady".to_owned()),
            screenshots.to_vec(),
            Some("run.diff".into()),
        )
        .with_guest_reported(guest);

    let value = serde_json::to_value(&receipt)?;
    assert_eq!(
        value,
        json!({
            "schema": "gantry.receipt/v1", "lease_id": lease.lease_id, "owner": "run_1",
            "os": "linux", "backend": "cloud-hypervisor",
            "outcome_kind": "guest_nonzero", "exit_code": 1, "retryable": false,
            "host_observed": {
                "effective_memory_mib": 2048, "effective_vcpus": 2, "egress_mode": "none",
                "image_digest": "sha256:abc", "desktop_state": "DesktopReady",
                "started_at_epoch_s": 1_000, "finished_at_epoch_s": 1_190,
                "screenshots": screenshots_json, "diff_path": "run.diff",
                "artifact_dir": "/artifacts", "destroyed": true, "kept_until_epoch_s": null
            },
            "guest_reported": {
                "exit_code": 101, "stdout_tail": "out", "stderr_tail": null, "timed_out": false
            },
            "permitted_next_actions": []
        })
    );
    assert_eq!(serde_json::from_value::<GantryReceipt>(value)?, receipt);
    Ok(())
}

#[test]
fn receipt_next_actions_follow_lease_state_and_outcome() -> TestResult {
    use GantryExitCode as Exit;
    let tmp = tempfile::tempdir()?;
    let store = LeaseStore::open(tmp.path())?;
    for (state, exit, expected) in [
        ("released", Exit::Ok, json!([])),
        ("released", Exit::Deferred, json!(["retry"])),
        ("released", Exit::InfraFailed, json!(["retry"])),
        ("destroying", Exit::TimedOut, json!(["inspect"])),
        (
            "kept_for_forensics",
            Exit::GuestNonZero,
            json!(["inspect", "destroy"]),
        ),
        (
            "kept_for_forensics",
            Exit::InfraFailed,
            json!(["retry", "inspect", "destroy"]),
        ),
    ] {
        let lease = seed(&store, &json!({"state": state}))?;
        let receipt = GantryReceipt::from_lease(&lease, exit, "none", NOW);
        assert_eq!(json!(receipt.permitted_next_actions), expected, "{state}");
        assert_eq!(receipt.retryable, expected[0] == "retry");
        let host = &receipt.host_observed;
        assert_eq!(host.destroyed, state == "released");
        let kept_until = (state == "kept_for_forensics").then_some(4_600);
        assert_eq!(host.kept_until_epoch_s, kept_until);
        let replaced = receipt.with_next_actions(["inspect"]);
        assert_eq!(replaced.permitted_next_actions, ["inspect"]);
    }
    Ok(())
}

#[test]
fn proc_stat_parser_handles_hostile_process_names() {
    let tail = "S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 20 21";
    for name in ["qemu", "tmux: server", "a) R 1 (b", "))) ((("] {
        let line = format!("42 ({name}) {tail}");
        assert_eq!(parse_proc_stat_start_ticks(&line), Some(987_654), "{name}");
    }
    let bad_ticks = format!("42 (qemu) {}", tail.replace("987654", "-1"));
    for line in [
        "",
        "42 qemu S 1",
        "42 (qemu)",
        "42 (qemu) S 1 2",
        &bad_ticks,
    ] {
        assert_eq!(parse_proc_stat_start_ticks(line), None, "{line}");
    }
}

#[test]
fn pid_match_requires_a_live_process_with_the_same_start_time() -> TestResult {
    let (me, ticks) = own_pid()?;
    assert!(pid_matches_live_process(me, Some(ticks)));
    assert!(pid_matches_live_process(me, None));
    assert!(!pid_matches_live_process(me, Some(ticks + 1)));
    assert!(!pid_matches_live_process(u32::MAX, None));

    // An exited child stays a zombie until this test reaps it.
    let mut child = Command::new("true").spawn()?;
    let stat_path = format!("/proc/{}/stat", child.id());
    let deadline = Instant::now() + Duration::from_secs(10);
    while !std::fs::read_to_string(&stat_path)?.contains(") Z ") {
        assert!(Instant::now() < deadline, "child never became a zombie");
        std::thread::sleep(Duration::from_millis(5));
    }
    let zombie_ticks = read_linux_pid_start_ticks(child.id());
    assert!(zombie_ticks.is_some());
    assert!(!pid_matches_live_process(child.id(), zombie_ticks));
    child.wait()?;
    assert!(!pid_matches_live_process(child.id(), zombie_ticks));
    Ok(())
}

#[test]
fn startup_reconciliation_reclaims_only_orphaned_leases() -> TestResult {
    let (me, ticks) = own_pid()?;
    let dead = u32::MAX;
    // Each patch applies on top of a running lease whose VMM is this live test process.
    let cases = json!([
        ["live VMM", false, {}],
        ["live helper", false, {"aux_pid": me, "aux_pid_start_ticks": ticks}],
        ["released", false, {"state": "released", "pid": null}],
        ["kept", false, {"state": "kept_for_forensics", "pid": null}],
        ["kept too long", true, {"state": "kept_for_forensics", "pid": null, "keep_on_fail_secs": 100}],
        ["crashed reserved", true, {"state": "reserved", "pid": null}],
        ["crashed preparing", true, {"state": "preparing", "pid": null}],
        ["running without pid", true, {"pid": null}],
        ["stuck destroying", true, {"state": "destroying"}],
        ["past hard TTL", true, {"hard_deadline_epoch_s": NOW}],
        ["idle", true, {"idle_timeout_secs": 100}],
        ["dead VMM", true, {"pid": dead}],
        ["reused pid", true, {"pid_start_ticks": ticks + 1}],
        ["dead helper", true, {"aux_pid": dead}],
    ]);
    for case in cases.as_array().ok_or("not a table")? {
        let (name, patch) = (&case[0], &case[2]);
        let tmp = tempfile::tempdir()?;
        let store = LeaseStore::open(tmp.path())?;
        let mut fields = json!({"state": "running", "pid": me, "pid_start_ticks": ticks});
        merge(&mut fields, patch);
        let before = seed(&store, &fields)?;
        let returned = store.reconcile_on_startup(NOW)?;
        let after = store.get(&before.lease_id)?.ok_or("lease missing")?;
        if case[1] == true {
            assert_eq!(after.state, LeaseState::Destroying, "{name}");
            // Teardown signals these PIDs, so only verified ones may remain.
            let owns_pid = before.pid == Some(me) && before.pid_start_ticks == Some(ticks);
            assert_eq!(after.pid, owns_pid.then_some(me), "{name}");
            assert_eq!(after.aux_pid, None, "{name}");
            assert_eq!(returned, [after], "{name}");
        } else {
            assert_eq!(returned, [], "{name}");
            assert_eq!(after, before, "{name}");
        }
    }
    Ok(())
}

#[test]
fn kept_lease_drops_pids_and_is_reclaimed_after_its_deadline() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let store = LeaseStore::open(tmp.path())?;
    let tracked = json!({"pid": 1, "pid_start_ticks": 2, "aux_pid": 3, "aux_pid_start_ticks": 4});
    let mut expected = seed(&store, &tracked)?;
    let id = expected.lease_id.clone();

    let kept = store.mark_kept_for_forensics(&id, 1_500)?;
    expected.state = LeaseState::KeptForForensics;
    expected.last_active_epoch_s = 1_500;
    (expected.pid, expected.pid_start_ticks) = (None, None);
    (expected.aux_pid, expected.aux_pid_start_ticks) = (None, None);
    assert_eq!(kept, expected);
    // Keeping it again must not extend retention.
    assert!(store.mark_kept_for_forensics(&id, 2_000).is_err());

    // Retention outlives the hard TTL at 2800.
    assert_eq!(store.reconcile_on_startup(5_099)?, []);
    assert_eq!(store.mark_expired_for_reconciliation(5_099)?, []);
    let reclaimed = store.mark_expired_for_reconciliation(5_100)?;
    assert_eq!(reclaimed.len(), 1);
    assert_eq!(reclaimed[0].state, LeaseState::Destroying);

    expected.state = LeaseState::Released;
    expected.last_active_epoch_s = 5_200;
    assert_eq!(store.mark_released(&id, 5_200)?, expected);
    assert_eq!(store.mark_released(&id, 9_000)?, expected);
    assert!(store.mark_kept_for_forensics(&id, 9_000).is_err());
    assert!(store.mark_released("missing", NOW).is_err());

    for keep in [json!(null), json!(0)] {
        let lease = seed(&store, &json!({"keep_on_fail_secs": keep}))?;
        assert!(store.mark_kept_for_forensics(&lease.lease_id, NOW).is_err());
        assert_eq!(store.get(&lease.lease_id)?, Some(lease));
    }
    Ok(())
}

#[test]
fn release_clears_live_pids_and_committed_memory() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let store = LeaseStore::open(tmp.path())?;
    let (me, ticks) = own_pid()?;
    let tracked = json!({"state": "running", "pid": me, "pid_start_ticks": ticks});
    let lease = seed(&store, &tracked)?;
    let released = store.mark_released(&lease.lease_id, 1_200)?;
    assert_eq!(released.state, LeaseState::Released);
    assert_eq!((released.pid, released.pid_start_ticks), (None, None));
    assert_eq!(store.total_committed_memory_mib()?, 0);
    Ok(())
}

#[test]
fn lock_file_left_by_a_crashed_daemon_does_not_block_startup() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let store = LeaseStore::open(tmp.path())?;
    std::fs::write(tmp.path().join(".leases.lock"), b"")?;
    assert_eq!(store.reconcile_on_startup(NOW)?, []);
    Ok(())
}

#[test]
fn only_the_owner_has_permission() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let lease = seed(&LeaseStore::open(tmp.path())?, &json!({}))?;
    assert!(check_owner_permission(&lease, "run_1").is_ok());
    for caller in ["", "  ", "run_2", "run_1 ", "RUN_1"] {
        assert!(check_owner_permission(&lease, caller).is_err(), "{caller}");
    }
    Ok(())
}

/// Builds a minimal valid spec with `patch` applied.
fn spec(patch: &Value) -> serde_json::Result<RunSpec> {
    let mut value = json!({
        "schema": "gantry.run/v1", "owner": "run_1", "os": "windows", "template": "win11-pro",
        "vcpus": 4, "memory_mib": 8192,
        "steps": [{"kind": "exec", "argv": ["cargo", "test"], "timeout_secs": 60}]
    });
    merge(&mut value, patch);
    serde_json::from_value(value)
}

fn linux_boot() -> Value {
    json!({"kind": "linux-direct", "kernel_path": "vmlinux", "base_rootfs_path": "base.raw"})
}

fn uefi_boot() -> Value {
    json!({
        "kind": "qemu-uefi", "base_disk_path": "d", "ovmf_code_path": "c", "base_nvram_path": "n",
        "secure_boot": true, "hyperv_enlightenments": true
    })
}

fn macos_boot() -> Value {
    json!({"kind": "mac-os-vz", "bundle_path": "b", "auxiliary_storage_path": "a"})
}

#[test]
fn run_spec_defaults_roundtrip_and_redact_secrets() -> TestResult {
    let minimal = spec(&json!({}))?;
    minimal.validate()?;
    let defaults = json!({
        "idempotency_key": null, "boot": null, "network": {"mode": "none"},
        "display": {"kind": "none"}, "clone_policy": "reflink-only", "ttl_secs": 1800,
        "idle_timeout_secs": 600, "keep_on_fail_secs": null, "workspace_in": null,
        "workspace_out": null, "compute_diff": false, "secret_env": {}
    });
    assert_eq!(spec(&defaults)?, minimal);

    let full = spec(&json!({
        "compute_diff": true, "workspace_in": "/src", "workspace_out": "/out",
        "network": {"mode": "mediated", "vsock_cid": 3, "services": ["oap-proxy"]},
        "secret_env": {"API_TOKEN": "hunter2"},
        "steps": [
            {"kind": "gui_launch", "argv": ["app.exe"], "env": {"LANG": "C"}, "wait_ms": 500},
            {"kind": "screenshot", "name": "ready.png"},
            {"kind": "screenshot", "name": "host.png", "source": "host"}
        ]
    }))?;
    full.validate()?;
    let encoded = serde_json::to_value(&full)?;
    assert_eq!(encoded["steps"][1]["source"], "auto");
    assert_eq!(serde_json::from_value::<RunSpec>(encoded)?, full);
    let debug = format!("{full:?}");
    assert!(debug.contains("API_TOKEN"));
    assert!(!debug.contains("hunter2"));

    assert!(spec(&json!({"ttl_sec": 60})).is_err());
    Ok(())
}

#[test]
fn run_spec_accepts_only_boot_kinds_that_support_the_os() -> TestResult {
    for (boot, supported) in [
        (linux_boot(), &["linux"][..]),
        (uefi_boot(), &["linux", "windows"]),
        (macos_boot(), &["mac-os"]),
    ] {
        for os in ["linux", "windows", "mac-os"] {
            let run = spec(&json!({"os": os, "template": null, "boot": boot}))?;
            assert_eq!(
                run.validate().is_ok(),
                supported.contains(&os),
                "{os} {boot}"
            );
        }
    }
    Ok(())
}

#[test]
fn run_spec_rejects_each_invalid_field() -> TestResult {
    let shot = |name: &str| json!([{"kind": "screenshot", "name": name}]);
    let filtered = |tap: &str| {
        json!({"mode": "filtered", "tap_device": tap, "guest_ip": "169.254.100.2",
            "host_ip": "169.254.100.1", "cache_proxy_port": null, "allow_host_dns": false})
    };
    spec(&json!({"network": filtered("gantry0")}))?.validate()?;
    let cases = json!([
        ["schema must be", {"schema": "gantry.run/v2"}],
        ["owner must not be empty", {"owner": " "}],
        ["idempotency_key", {"idempotency_key": ""}],
        ["exactly one of", {"template": null}],
        ["exactly one of", {"boot": uefi_boot()}],
        ["template must not be empty", {"template": ""}],
        ["ttl_secs must be positive", {"ttl_secs": 0}],
        ["idle_timeout_secs must be positive", {"idle_timeout_secs": 0}],
        ["must not exceed ttl_secs", {"idle_timeout_secs": 1801}],
        ["keep_on_fail_secs", {"keep_on_fail_secs": 0}],
        ["compute_diff requires", {"compute_diff": true, "workspace_in": "/src"}],
        ["compute_diff requires", {"compute_diff": true, "workspace_out": "/out"}],
        ["vsock_cid", {"network": {"mode": "mediated", "vsock_cid": 2, "services": []}}],
        ["vsock_cid", {"network": {"mode": "mediated", "vsock_cid": u32::MAX, "services": []}}],
        ["tap_device", {"network": filtered("")}],
        ["tap_device", {"network": filtered("tap0,script=/x")}],
        ["tap_device", {"network": filtered("sixteen-chars-xx")}],
        ["steps must not be empty", {"steps": []}],
        ["steps[0]: argv", {"steps": [{"kind": "exec", "argv": [], "timeout_secs": 1}]}],
        ["steps[0]: argv", {"steps": [{"kind": "exec", "argv": [""], "timeout_secs": 1}]}],
        ["steps[0]: argv", {"steps": [{"kind": "gui_launch", "argv": []}]}],
        ["steps[0]: timeout_secs", {"steps": [{"kind": "exec", "argv": ["a"], "timeout_secs": 0}]}],
        ["steps[0]: name must be", {"steps": shot("")}],
        ["steps[0]: name must be", {"steps": shot("a/b")}],
        ["steps[0]: name must be", {"steps": shot("a..b")}],
        ["steps[0]: name must be", {"steps": shot(".hidden")}],
        ["steps[1]: name is already used", {"steps": [shot("a")[0], shot("a")[0]]}],
    ]);
    for case in cases.as_array().ok_or("not a table")? {
        let expected = case[0].as_str().ok_or("not a string")?;
        let patch = &case[1];
        let result = spec(patch)?.validate();
        let message = result.err().ok_or_else(|| format!("accepted {patch}"))?;
        assert!(message.to_string().contains(expected), "{message}");
    }
    Ok(())
}
