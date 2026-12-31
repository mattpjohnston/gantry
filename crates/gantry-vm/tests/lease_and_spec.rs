use std::error::Error;
use std::fs;
use std::path::Path;

use gantry_vm::{
    CreateLeaseRequest, GantryExitCode, GantryReceipt, GuestOs, GuestReportedEvidence, LaunchMode,
    LeaseRecord, LeaseState, LeaseStore, PidCheck, RunSpec, ScreenshotEvidence, ScreenshotSource,
    VmError, check_owner_permission, check_pid, parse_proc_stat_start_ticks, remove_dir_if_exists,
    sanitize_guest_output,
};
use serde_json::{Value, json};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const NOW: u64 = 1_100;

fn merge(base: &mut Value, patch: &Value) {
    if let (Some(base), Some(patch)) = (base.as_object_mut(), patch.as_object()) {
        base.extend(patch.clone());
    }
}

/// A lease created at `now` with a 600 s idle timer and 1800 s TTL.
fn request(idempotency_key: Option<&str>, now: u64) -> CreateLeaseRequest {
    CreateLeaseRequest {
        owner: "run_1".to_owned(),
        idempotency_key: idempotency_key.map(str::to_owned),
        os: GuestOs::Linux,
        backend: "cloud-hypervisor".to_owned(),
        memory_mib: 2048,
        vcpus: 2,
        ttl_secs: 1800,
        idle_timeout_secs: 600,
        keep_on_fail_secs: Some(3600),
        now_epoch_s: now,
    }
}

/// Saves a lease created at t=1000 by [`request`], with `patch` applied.
fn seed(store: &LeaseStore, patch: &Value) -> TestResult<LeaseRecord> {
    let (lease, _) = store.create_or_get(&request(None, 1_000))?;
    let mut value = serde_json::to_value(lease)?;
    merge(&mut value, patch);
    Ok(store.save(&serde_json::from_value(value)?)?)
}

#[cfg(target_os = "linux")]
fn own_pid() -> TestResult<(u32, u64)> {
    let pid = std::process::id();
    let ticks =
        gantry_vm::read_linux_pid_start_ticks(pid).ok_or("no /proc entry for this process")?;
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
    let shot = |source| ScreenshotEvidence {
        path: "a.png".into(),
        source,
        captured_at_epoch_s: 1_150,
        width: Some(1280),
        height: None,
    };
    let [host_shot, dxgi, wgc, other] = sources.map(|(_, name)| {
        json!({"path": "a.png", "source": name, "captured_at_epoch_s": 1_150, "width": 1280, "height": null})
    });
    // The guest claims one real capture and one forged host capture.
    let guest = GuestReportedEvidence {
        exit_code: Some(101),
        stdout_tail: Some("out".to_owned()),
        screenshots: vec![
            shot(ScreenshotSource::GuestOther),
            shot(ScreenshotSource::HostQmp),
        ],
        ..GuestReportedEvidence::default()
    };
    let receipt = GantryReceipt::from_lease(&released, GantryExitCode::GuestNonZero, "none", 1_190)
        .with_host_details(
            Some("sha256:abc".to_owned()),
            Some("DesktopReady".to_owned()),
            sources.map(|(source, _)| shot(source)).to_vec(),
            Some("run.diff".into()),
        )
        .with_guest_reported(guest, &[]);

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
                "screenshots": [host_shot], "diff_path": "run.diff",
                "artifact_dir": "/artifacts", "destroyed": true, "kept_until_epoch_s": null
            },
            "guest_reported": {
                "exit_code": 101, "stdout_tail": "out", "stderr_tail": null, "timed_out": false,
                "screenshots": [dxgi, wgc, other, other]
            },
            "permitted_next_actions": []
        })
    );
    assert_eq!(serde_json::from_value::<GantryReceipt>(value)?, receipt);
    Ok(())
}

#[test]
fn receipt_hides_secrets_in_guest_output() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let lease = seed(&LeaseStore::open(tmp.path())?, &json!({}))?;
    let guest = GuestReportedEvidence {
        stdout_tail: Some("token=CANARY-1 ok".to_owned()),
        stderr_tail: Some("bad token CANARY-1".to_owned()),
        ..GuestReportedEvidence::default()
    };
    assert!(!format!("{guest:?} {guest:#?}").contains("CANARY"));

    let receipt = GantryReceipt::from_lease(&lease, GantryExitCode::Ok, "none", NOW)
        .with_guest_reported(guest, &["", "CANARY-1"]);
    let encoded = serde_json::to_string(&receipt)?;
    assert!(encoded.contains("token=[REDACTED] ok"));
    assert!(encoded.contains("bad token [REDACTED]"));
    assert!(!format!("{encoded} {receipt:?}").contains("CANARY"));

    for (text, secrets, expected) in [
        ("plain", &["", "x"][..], "plain"),
        ("abab", &["ab"], "[REDACTED][REDACTED]"),
        ("key-long!", &["key", "key-long"], "[REDACTED]!"),
        ("abcdef", &["abcd", "cdef"], "[REDACTED]"),
        ("é pässwörd é", &["pässwörd"], "é [REDACTED] é"),
    ] {
        assert_eq!(sanitize_guest_output(text, secrets), expected);
    }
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
fn receipt_reports_no_resources_when_no_vm_ran() -> TestResult {
    use GantryExitCode as Exit;
    let tmp = tempfile::tempdir()?;
    let lease = seed(&LeaseStore::open(tmp.path())?, &json!({}))?;
    for (exit, expected) in [
        (Exit::Usage, (0, 0)),
        (Exit::Deferred, (0, 0)),
        (Exit::PolicyDenied, (0, 0)),
        (Exit::Ok, (2048, 2)),
        (Exit::GuestNonZero, (2048, 2)),
        (Exit::Undetermined, (2048, 2)),
        (Exit::InfraFailed, (2048, 2)),
        (Exit::TimedOut, (2048, 2)),
    ] {
        let host = GantryReceipt::from_lease(&lease, exit, "none", NOW).host_observed;
        let effective = (host.effective_memory_mib, host.effective_vcpus);
        assert_eq!(effective, expected, "{exit:?}");
    }
    Ok(())
}

#[test]
fn expired_lease_is_neither_reacquired_nor_renewed() -> TestResult {
    let renewed_until_ttl = [1_500, 2_000, 2_500];
    // Idle since t=1000, or kept busy until the hard TTL.
    for (touches, expiry) in [(&[][..], 1_600), (&renewed_until_ttl, 2_800)] {
        let tmp = tempfile::tempdir()?;
        let store = LeaseStore::open(tmp.path())?;
        let (first, _) = store.create_or_get(&request(Some("key"), 1_000))?;
        for now in touches {
            store.touch(&first.lease_id, *now)?;
        }
        let (mut same, created) = store.create_or_get(&request(Some("key"), expiry - 1))?;
        assert!(!created);
        assert_eq!(same.lease_id, first.lease_id);

        assert!(store.touch(&first.lease_id, expiry).is_err());
        let (fresh, created) = store.create_or_get(&request(Some("key"), expiry))?;
        assert!(created);
        assert_ne!(fresh.lease_id, first.lease_id);
        // The expired lease is only marked, and is still there to be reclaimed.
        same.superseded = true;
        same.revision += 1;
        assert_eq!(store.get(&first.lease_id)?, Some(same));
        let reclaimed = store.mark_expired_for_reconciliation(expiry)?;
        assert_eq!(reclaimed.len(), 1);
        assert_eq!(reclaimed[0].lease_id, first.lease_id);

        let (again, created) = store.create_or_get(&request(Some("key"), expiry))?;
        assert!(!created);
        assert_eq!(again, fresh);
    }
    Ok(())
}

#[test]
fn delayed_renewal_cannot_revive_a_superseded_lease() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let store = LeaseStore::open(tmp.path())?;
    // The first lease goes idle at 1600, with its hard TTL at 2800.
    let (first, _) = store.create_or_get(&request(Some("key"), 1_000))?;
    let (second, created) = store.create_or_get(&request(Some("key"), 1_600))?;
    assert!(created);

    // Both callers read the clock before the replacement, and got the store lock after it.
    let renewal = store.touch(&first.lease_id, 1_599);
    assert!(renewal.is_err(), "{renewal:?}");
    let (current, created) = store.create_or_get(&request(Some("key"), 1_599))?;
    assert!(!created);
    assert_eq!(current, second);

    // Only the mark was saved. The first lease still holds memory until it is reclaimed.
    let expected = LeaseRecord {
        superseded: true,
        revision: first.revision + 1,
        ..first.clone()
    };
    assert_eq!(store.get(&first.lease_id)?, Some(expected));
    assert_eq!(store.total_committed_memory_mib()?, 2 * 2048);
    let reclaimed = store.mark_expired_for_reconciliation(1_600)?;
    assert_eq!(reclaimed.len(), 1);
    assert_eq!(reclaimed[0].lease_id, first.lease_id);
    store.mark_released(&first.lease_id, 1_600)?;
    assert_eq!(store.total_committed_memory_mib()?, 2048);
    Ok(())
}

#[test]
fn superseded_lease_without_a_replacement_is_reclaimed_at_startup() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let store = LeaseStore::open(tmp.path())?;
    let (first, _) = store.create_or_get(&request(Some("key"), 1_000))?;
    // What is left if the daemon dies between marking a lease and saving its replacement.
    let marked = store.save(&LeaseRecord {
        superseded: true,
        ..first
    })?;
    assert!(store.touch(&marked.lease_id, NOW).is_err());
    let (second, created) = store.create_or_get(&request(Some("key"), NOW))?;
    assert!(created);
    store.mark_released(&second.lease_id, NOW)?;

    let reclaimed = store.reconcile_on_startup(NOW)?;
    assert_eq!(reclaimed.len(), 1);
    assert_eq!(reclaimed[0].lease_id, marked.lease_id);
    assert_eq!(reclaimed[0].state, LeaseState::Destroying);
    Ok(())
}

#[test]
fn stale_save_cannot_overwrite_a_newer_record() -> TestResult {
    type Change = fn(&LeaseStore, &LeaseRecord) -> Result<LeaseRecord, VmError>;
    let changes: [(&str, Change); 5] = [
        ("save", LeaseStore::save),
        ("touch", |store, lease| store.touch(&lease.lease_id, NOW)),
        ("keep", |store, lease| {
            store.mark_kept_for_forensics(&lease.lease_id, NOW)
        }),
        ("release", |store, lease| {
            store.mark_released(&lease.lease_id, NOW)
        }),
        ("expire", |store, _| {
            let mut expired = store.mark_expired_for_reconciliation(9_000)?;
            assert_eq!(expired.len(), 1);
            Ok(expired.remove(0))
        }),
    ];
    for (name, change) in changes {
        let tmp = tempfile::tempdir()?;
        let store = LeaseStore::open(tmp.path())?;
        let mut stale = seed(&store, &json!({}))?;
        let newer = change(&store, &stale)?;
        assert_eq!(newer.revision, stale.revision + 1, "{name}");
        stale.state = LeaseState::Running;
        assert!(store.save(&stale).is_err(), "{name}");
        // Nor can a record claim a revision that was never stored.
        stale.revision = newer.revision + 1;
        assert!(store.save(&stale).is_err(), "{name}");
        assert_eq!(store.get(&stale.lease_id)?, Some(newer), "{name}");
    }
    Ok(())
}

#[test]
fn lease_with_no_revisions_left_is_not_saved() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let store = LeaseStore::open(tmp.path())?;
    let mut last = seed(&store, &json!({}))?;
    last.revision = u64::MAX;
    let path = tmp.path().join("leases");
    let path = path.join(format!("{}.json", last.lease_id));
    fs::write(path, serde_json::to_vec(&last)?)?;

    // A revision that stopped counting could not tell a stale copy from the stored record.
    assert!(store.save(&last).is_err());
    assert!(store.touch(&last.lease_id, NOW).is_err());
    assert_eq!(store.get(&last.lease_id)?, Some(last));
    Ok(())
}

#[test]
fn lease_written_before_revisions_existed_is_guarded_from_its_first_save() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let store = LeaseStore::open(tmp.path())?;
    let id = seed(&store, &json!({}))?.lease_id;
    let path = tmp.path().join("leases").join(format!("{id}.json"));
    let mut value: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let fields = value.as_object_mut().ok_or("not an object")?;
    assert!(fields.remove("revision").is_some());
    assert!(fields.remove("superseded").is_some());
    fs::write(&path, value.to_string())?;

    let legacy = store.get(&id)?.ok_or("lease missing")?;
    assert_eq!(legacy.revision, 0);
    assert!(!legacy.superseded);
    assert_eq!(store.save(&legacy)?.revision, 1);
    assert!(store.save(&legacy).is_err());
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

#[cfg(target_os = "linux")]
#[test]
fn pid_match_requires_a_live_process_with_the_same_start_time() -> TestResult {
    use gantry_vm::{pid_matches_live_process, read_linux_pid_start_ticks};
    use std::time::{Duration, Instant};

    let (me, ticks) = own_pid()?;
    assert!(pid_matches_live_process(me, Some(ticks)));
    assert!(!pid_matches_live_process(me, None));
    assert!(!pid_matches_live_process(me, Some(ticks + 1)));
    assert!(!pid_matches_live_process(u32::MAX, Some(ticks)));

    // An exited child stays a zombie until this test reaps it.
    let mut child = std::process::Command::new("true").spawn()?;
    let stat_path = format!("/proc/{}/stat", child.id());
    let deadline = Instant::now() + Duration::from_secs(10);
    while !fs::read_to_string(&stat_path)?.contains(") Z ") {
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

/// Builds a procfs with a live process 10 (start time 987), a zombie 11, a malformed 12, a
/// process 13 whose stat file cannot be read, and a process 14 whose main thread has exited while
/// another thread runs.
fn fake_proc(root: &Path) -> TestResult {
    let tail = |threads| format!("1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 {threads} 18 987 20");
    for (pid, stat) in [
        ("self", String::new()),
        ("10", format!("10 (qemu) S {}", tail(1))),
        ("11", format!("11 (qemu) Z {}", tail(1))),
        ("12", "12 (qemu) S".to_owned()),
        ("14", format!("14 (qemu) Z {}", tail(2))),
    ] {
        fs::create_dir_all(root.join(pid))?;
        fs::write(root.join(pid).join("stat"), stat)?;
    }
    // Reading a directory fails for every user, including root.
    fs::create_dir_all(root.join("13/stat"))?;
    Ok(())
}

#[test]
fn pid_check_separates_absence_mismatch_and_read_errors() -> TestResult {
    let tmp = tempfile::tempdir()?;
    fake_proc(tmp.path())?;
    for (pid, ticks, expected) in [
        (10, Some(987), PidCheck::Match),
        (10, Some(1), PidCheck::Mismatch),
        (10, None, PidCheck::Unverifiable),
        (11, Some(987), PidCheck::Dead),
        (12, Some(987), PidCheck::Mismatch),
        (14, Some(987), PidCheck::Match),
        (14, Some(1), PidCheck::Mismatch),
        (99, Some(987), PidCheck::Dead),
    ] {
        assert_eq!(check_pid(tmp.path(), pid, ticks), expected, "{pid}");
    }
    let no_procfs = tmp.path().join("missing");
    for (root, pid) in [(tmp.path(), 13), (&no_procfs, 10)] {
        let check = check_pid(root, pid, Some(987));
        assert!(matches!(check, PidCheck::ProbeError(_)), "{check:?}");
    }
    Ok(())
}

#[test]
fn unreadable_process_is_never_marked_for_teardown() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let proc_root = tmp.path().join("proc");
    fake_proc(&proc_root)?;
    let store = LeaseStore::open(tmp.path())?.with_proc_root(&proc_root);
    let live = json!({"state": "running", "pid": 10, "pid_start_ticks": 987});
    for patch in [
        json!({"pid": 13}),
        json!({"aux_pid": 13, "aux_pid_start_ticks": 987}),
    ] {
        let mut fields = live.clone();
        merge(&mut fields, &patch);
        let unreadable = seed(&store, &fields)?;
        let unverified = seed(&store, &json!({"pid": 10, "aux_pid": 10}))?;
        let before = store.list(None)?;

        // Startup fails as a whole, before and after expiry.
        assert!(store.reconcile_on_startup(NOW).is_err());
        assert!(store.reconcile_on_startup(9_000).is_err());
        assert_eq!(store.list(None)?, before);

        // Expiry skips the unreadable lease and still reclaims the other one.
        let expired = store.mark_expired_for_reconciliation(9_000)?;
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].lease_id, unverified.lease_id);
        // Kept without a start time, so that teardown refuses them instead of forgetting them.
        assert_eq!((expired[0].pid, expired[0].aux_pid), (Some(10), Some(10)));
        assert_eq!(store.get(&unverified.lease_id)?, Some(expired[0].clone()));
        assert_eq!(store.get(&unreadable.lease_id)?, Some(unreadable.clone()));

        store.mark_released(&unreadable.lease_id, NOW)?;
        store.mark_released(&unverified.lease_id, NOW)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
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
        ["dead helper", true, {"aux_pid": dead, "aux_pid_start_ticks": 1}],
        ["VMM without start time", true, {"pid_start_ticks": null}],
        ["helper without start time", true, {"aux_pid": me}],
        ["live Cede client", false, {"cede_job_id": "job-1", "launch_mode": "cede"}],
        ["dead Cede client", true, {"pid": dead, "cede_job_id": "job-1", "launch_mode": "cede"}],
        ["dead Cede client without a job", true, {"pid": dead, "launch_mode": "cede"}],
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
            // Only PIDs proven dead or reused are dropped. One without a start time may still be
            // the VM. It stays recorded, so that teardown refuses to delete the disk.
            let may_own = |pid, start| pid == Some(me) && [None, Some(ticks)].contains(&start);
            let owns_pid = may_own(before.pid, before.pid_start_ticks);
            assert_eq!(after.pid, owns_pid.then_some(me), "{name}");
            let owns_aux = may_own(before.aux_pid, before.aux_pid_start_ticks);
            assert_eq!(after.aux_pid, owns_aux.then_some(me), "{name}");
            // The job can outlive its client.
            assert_eq!(after.cede_job_id, before.cede_job_id, "{name}");
            assert_eq!(after.launch_mode, before.launch_mode, "{name}");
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
    let tracked = json!({"pid": 1, "pid_start_ticks": 2, "aux_pid": 3, "aux_pid_start_ticks": 4, "cede_job_id": "job-1", "launch_mode": "cede"});
    let mut expected = seed(&store, &tracked)?;
    let id = expected.lease_id.clone();

    let kept = store.mark_kept_for_forensics(&id, 1_500)?;
    expected.state = LeaseState::KeptForForensics;
    expected.last_active_epoch_s = 1_500;
    expected.revision += 1;
    (expected.pid, expected.pid_start_ticks) = (None, None);
    (expected.aux_pid, expected.aux_pid_start_ticks) = (None, None);
    assert_eq!(expected.cede_job_id.take().as_deref(), Some("job-1"));
    assert_eq!(std::mem::take(&mut expected.launch_mode), LaunchMode::Cede);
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
    // Reclaimed, then released.
    expected.revision += 2;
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
fn retention_marked_beforehand_can_be_completed_during_teardown() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let store = LeaseStore::open(tmp.path())?;
    for state in ["running", "destroying"] {
        let marked = json!({"state": state, "retain_for_forensics": true, "instance_id": "i",
            "boot_id": "b", "image_digest": "d", "egress_mode": "none", "config_fingerprint": "f"});
        let lease = seed(&store, &marked)?;
        let kept = store.complete_forensic_retention(&lease.lease_id, 1_500)?;
        assert_eq!(kept.kept_until_epoch_s(), Some(5_100));
        assert!(!kept.retain_for_forensics);
        assert_eq!((&kept.instance_id, &kept.boot_id), (&None, &None));
        // What the VM was stays known for receipts.
        assert_eq!(
            (
                &kept.image_digest,
                &kept.egress_mode,
                &kept.config_fingerprint
            ),
            (
                &lease.image_digest,
                &lease.egress_mode,
                &lease.config_fingerprint
            )
        );
        // Keeping it again must not extend retention.
        let again = store.complete_forensic_retention(&lease.lease_id, 2_000);
        assert!(again.is_err());
    }
    for refused in [
        json!({"state": "destroying"}),
        json!({"state": "destroying", "retain_for_forensics": true, "keep_on_fail_secs": null}),
        json!({"state": "destroying", "retain_for_forensics": true, "keep_on_fail_secs": 0}),
        json!({"state": "released", "retain_for_forensics": true}),
    ] {
        let lease = seed(&store, &refused)?;
        let kept = store.complete_forensic_retention(&lease.lease_id, NOW);
        assert!(kept.is_err(), "{refused}");
        assert_eq!(store.get(&lease.lease_id)?, Some(lease));
    }
    Ok(())
}

type Reconcile = fn(&LeaseStore) -> Result<Vec<LeaseRecord>, VmError>;

#[test]
fn only_the_end_of_retention_marks_artifacts_for_deletion() -> TestResult {
    let reconcile: [Reconcile; 2] = [
        |store| store.reconcile_on_startup(NOW),
        |store| store.mark_expired_for_reconciliation(NOW),
    ];
    for reconcile in reconcile {
        let tmp = tempfile::tempdir()?;
        let store = LeaseStore::open(tmp.path())?;
        let kept = seed(
            &store,
            &json!({"state": "kept_for_forensics", "keep_on_fail_secs": 1}),
        )?;
        let expired = seed(
            &store,
            &json!({"state": "running", "idle_timeout_secs": 1,
            "retain_for_forensics": true}),
        )?;
        assert_eq!(reconcile(&store)?.len(), 2);
        let load = |lease: &LeaseRecord| -> TestResult<LeaseRecord> {
            Ok(store.get(&lease.lease_id)?.ok_or("lease missing")?)
        };
        let flags = |lease: LeaseRecord| {
            (
                lease.state,
                lease.cleanup_artifacts_on_release,
                lease.retain_for_forensics,
            )
        };
        assert_eq!(flags(load(&kept)?), (LeaseState::Destroying, true, false));
        assert_eq!(
            flags(load(&expired)?),
            (LeaseState::Destroying, false, true)
        );
        // Another restart does not lose the mark. The release does.
        store.reconcile_on_startup(NOW)?;
        assert_eq!(flags(load(&kept)?), (LeaseState::Destroying, true, false));
        let released = store.mark_released(&kept.lease_id, NOW)?;
        assert_eq!(flags(released), (LeaseState::Released, false, false));
    }
    Ok(())
}

#[test]
fn release_clears_live_pids_and_committed_memory() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let store = LeaseStore::open(tmp.path())?;
    let tracked =
        json!({"state": "running", "pid": 1, "pid_start_ticks": 2, "launch_mode": "direct"});
    let lease = seed(&store, &tracked)?;
    let released = store.mark_released(&lease.lease_id, 1_200)?;
    assert_eq!(released.state, LeaseState::Released);
    assert_eq!((released.pid, released.pid_start_ticks), (None, None));
    assert_eq!(released.launch_mode, LaunchMode::Unknown);
    assert_eq!(store.total_committed_memory_mib()?, 0);
    Ok(())
}

#[test]
fn release_clears_all_launch_and_retention_fields() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let store = LeaseStore::open(tmp.path())?;
    let seeded = json!({
        "state": "destroying",
        "pid": 11,
        "aux_pid": 22,
        "pid_start_ticks": 111,
        "aux_pid_start_ticks": 222,
        "cede_job_id": "job-99",
        "launch_mode": "cede",
        "instance_id": "inst-1",
        "boot_id": "boot-1",
        "retain_for_forensics": true,
        "cleanup_artifacts_on_release": true,
    });
    let lease = seed(&store, &seeded)?;
    let released = store.mark_released(&lease.lease_id, 1_200)?;

    assert_eq!(released.state, LeaseState::Released);
    assert_eq!(released.pid, None);
    assert_eq!(released.aux_pid, None);
    assert_eq!(released.pid_start_ticks, None);
    assert_eq!(released.aux_pid_start_ticks, None);
    assert_eq!(released.cede_job_id, None);
    assert_eq!(released.launch_mode, LaunchMode::Unknown);
    assert_eq!(released.instance_id, None);
    assert_eq!(released.boot_id, None);
    assert!(!released.retain_for_forensics);
    assert!(!released.cleanup_artifacts_on_release);
    assert_eq!(store.get(&lease.lease_id)?, Some(released));
    Ok(())
}

#[test]
fn directory_that_cannot_be_reached_is_not_reported_as_removed() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir()?;
    let (sealed, file) = (tmp.path().join("sealed"), tmp.path().join("file"));
    let artifacts = sealed.join("artifacts");
    fs::create_dir_all(artifacts.join("run"))?;
    fs::write(&file, "")?;
    remove_dir_if_exists(&tmp.path().join("missing"))?;

    fs::set_permissions(&sealed, fs::Permissions::from_mode(0o000))?;
    let unreachable = remove_dir_if_exists(&artifacts);
    fs::set_permissions(&sealed, fs::Permissions::from_mode(0o700))?;
    let not_a_dir = remove_dir_if_exists(&file.join("artifacts"));
    for result in [unreachable, not_a_dir] {
        assert!(matches!(result, Err(VmError::Io { .. })), "{result:?}");
    }
    remove_dir_if_exists(&artifacts)?;
    assert!(!artifacts.exists());
    Ok(())
}

#[test]
fn lease_that_cannot_be_read_is_not_reported_as_missing() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let store = LeaseStore::open(tmp.path())?;
    let lease = seed(&store, &json!({}))?;
    let leases = tmp.path().join("leases");
    fs::rename(&leases, tmp.path().join("moved"))?;
    fs::write(&leases, "")?;
    assert!(store.get(&lease.lease_id).is_err());
    Ok(())
}

#[test]
fn lock_file_left_by_a_crashed_daemon_does_not_block_startup() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let store = LeaseStore::open(tmp.path())?;
    fs::write(tmp.path().join(".leases.lock"), b"")?;
    assert_eq!(store.reconcile_on_startup(NOW)?, []);
    Ok(())
}

#[test]
fn only_the_owner_has_permission() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let lease = seed(&LeaseStore::open(tmp.path())?, &json!({}))?;
    assert!(check_owner_permission(&lease, "run_1").is_ok());
    for caller in ["", "  ", "run_2", "run_1 ", "RUN_1"] {
        let denied = check_owner_permission(&lease, caller);
        assert!(
            matches!(denied, Err(VmError::PermissionDenied(_))),
            "{caller}: {denied:?}"
        );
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

    Ok(())
}

#[test]
fn run_spec_rejects_misspelled_fields_at_every_level() -> TestResult {
    let mut boot = linux_boot();
    merge(&mut boot, &json!({"extra_cmdlin": "quiet"}));
    let cases = json!([
        ["ttl_sec", {"ttl_sec": 60}],
        ["extra_cmdlin", {"os": "linux", "template": null, "boot": boot}],
        ["service", {"network": {"mode": "mediated", "vsock_cid": 3, "services": [], "service": []}}],
        ["tap_devic", {"network": {"mode": "filtered", "tap_device": "tap0", "tap_devic": "tap1",
            "guest_ip": "169.254.100.2", "host_ip": "169.254.100.1", "allow_host_dns": false}}],
        ["heigth", {"display": {"kind": "virtual-console", "width": 1, "height": 1, "heigth": 1}}],
        ["timeout_sec", {"steps": [{"kind": "exec", "argv": ["a"], "timeout_secs": 1, "timeout_sec": 1}]}],
    ]);
    for case in cases.as_array().ok_or("not a table")? {
        let field = case[0].as_str().ok_or("not a string")?;
        let error = spec(&case[1]).err().ok_or("accepted a misspelled field")?;
        let expected = format!("unknown field `{field}`");
        assert!(error.to_string().contains(&expected), "{error}");
    }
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
            let result = run.validate();
            assert_eq!(result.is_ok(), supported.contains(&os), "{os} {boot}");
            if let Err(error) = result {
                let kind = boot["kind"].as_str().ok_or("no kind")?;
                let named = format!("`{kind}` does not support os {:?}", run.os);
                assert!(error.to_string().contains(&named), "{error}");
            }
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
    let mut no_port = filtered("gantry0");
    spec(&json!({"network": no_port}))?.validate()?;
    merge(&mut no_port, &json!({"cache_proxy_port": 0}));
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
        ["cache_proxy_port", {"network": no_port}],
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

#[cfg(unix)]
#[test]
fn lease_store_open_creates_private_0700_directories() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("state");
    let _store = LeaseStore::open(&root)?;
    for path in [root.as_path(), &root.join("leases"), &root.join("runtime")] {
        let mode = fs::metadata(path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "{}", path.display());
    }
    Ok(())
}
