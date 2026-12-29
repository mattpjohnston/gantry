use std::fs;
use std::num::NonZeroU16;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use gantry_daemon::{CedePauseStatus, DaemonConfig, DaemonResponse, parse_pause_status};
use gantry_policy::AdmissionMode;
use gantry_vm::{GantryExitCode, LeaseRecord, LeaseState, VmRuntimeState};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::support::{FakeGuest, Host, OWNER, TestResult, eventually, exec, install, merge};

fn on(lease: &LeaseRecord, kind: &str, fields: Value) -> Value {
    let request = json!({"type": kind, "lease_id": lease.lease_id, "owner": lease.owner});
    merge(request, fields)
}

#[tokio::test]
async fn an_idempotency_key_returns_the_same_lease() -> TestResult {
    let host = Host::start().await?;
    let key = json!({"idempotency_key": "k"});
    let (first, second) = tokio::join!(host.create(key.clone()), host.create(key.clone()));
    let (first, second) = (first?, second?);
    assert_eq!(first.0.lease_id, second.0.lease_id);
    assert!(first.1 != second.1, "exactly one request creates the lease");
    assert_eq!(host.create(key).await?.0.state, LeaseState::Ready);

    let resized = json!({"type": "create_lease", "owner": OWNER, "os": "linux",
        "boot": crate::support::boot(), "vcpus": 2, "memory_mib": 64, "ttl_secs": 600,
        "idle_timeout_secs": 300, "idempotency_key": "k"});
    assert_eq!(
        host.refused(resized).await?.exit_code,
        GantryExitCode::Usage
    );
    let other = host
        .create(json!({"idempotency_key": "k", "owner": "run-2"}))
        .await?;
    assert!(other.1);
    Ok(())
}

#[tokio::test]
async fn only_the_owner_can_use_a_lease() -> TestResult {
    let host = Host::start().await?;
    let (lease, _) = host.create(json!({})).await?;
    let intruder = LeaseRecord {
        owner: "run-2".to_owned(),
        ..lease.clone()
    };
    let dir = host.path("dir");
    for request in [
        on(&intruder, "inspect_lease", json!({})),
        on(
            &intruder,
            "sync_in",
            json!({"host_dir": dir, "guest_dir": "/x"}),
        ),
        on(
            &intruder,
            "sync_out",
            json!({"host_dir": dir, "guest_dir": "/x"}),
        ),
        on(
            &intruder,
            "diff",
            json!({"baseline_dir": dir, "guest_dir": "/x"}),
        ),
        exec(&intruder, "true", json!({})),
        on(&intruder, "gui_launch", json!({"argv": ["x"]})),
        on(&intruder, "screenshot", json!({"name": "x"})),
        on(&intruder, "tcp_forward", json!({"guest_port": 1})),
        on(&intruder, "destroy_lease", json!({"force": true})),
    ] {
        let err = host.refused(request.clone()).await?;
        assert_eq!(err.exit_code, GantryExitCode::PolicyDenied, "{request}");
    }
    assert_eq!(
        host.shell(&lease, "true").await?.exit_code,
        GantryExitCode::Ok
    );
    let mine = host
        .request(json!({"type": "list_leases", "owner": OWNER}))
        .await?;
    let theirs = host
        .request(json!({"type": "list_leases", "owner": "run-2"}))
        .await?;
    assert!(matches!(mine, DaemonResponse::Leases { leases } if leases.len() == 1));
    assert!(matches!(theirs, DaemonResponse::Leases { leases } if leases.is_empty()));
    Ok(())
}

#[tokio::test]
async fn commands_share_one_guest_connection_and_reveal_no_secrets() -> TestResult {
    let host = Host::start().await?;
    let (lease, _) = host.create(json!({})).await?;
    let secret = json!({"secret_env": {"KEY": "hunter2-canary"}, "env": {"PLAIN": "p"}});
    let request = exec(
        &lease,
        "echo \"$PLAIN $KEY\"; echo oops >&2; exit 3",
        secret,
    );
    let DaemonResponse::ExecFinished(result) = host.request(request).await? else {
        return Err("unexpected response".into());
    };
    assert_eq!(result.exit_code, GantryExitCode::GuestNonZero);
    assert_eq!(result.guest_exit_code, Some(3));
    assert_eq!(
        (result.stdout.as_str(), result.stderr.as_str()),
        ("p [REDACTED]\n", "oops\n")
    );

    // The limit cuts the secret in two.
    let cut = json!({"secret_env": {"KEY": "hunter2-canary"}, "max_output_bytes": 10});
    let request = exec(&lease, "printf \"ab $KEY\"", cut);
    let DaemonResponse::ExecFinished(result) = host.request(request).await? else {
        return Err("unexpected response".into());
    };
    assert_eq!((result.stdout.as_str(), result.truncated), ("ab ", true));

    let missing = host.shell(&lease, "exec /no/such/program").await?;
    assert_eq!(missing.guest_exit_code, Some(127));
    assert_eq!(host.guest.connections.load(Ordering::Relaxed), 1);
    Ok(())
}

#[tokio::test]
async fn workspaces_are_copied_and_compared_on_the_host() -> TestResult {
    let host = Host::start().await?;
    let (lease, _) = host.create(json!({})).await?;
    let (base, out, guest) = (host.path("base"), host.path("out"), host.path("guest/w"));
    fs::create_dir_all(base.join(".git"))?;
    fs::write(base.join(".git/HEAD"), "ref")?;
    fs::write(base.join("f"), "one\n")?;
    host.request(on(
        &lease,
        "sync_in",
        json!({"host_dir": base, "guest_dir": guest}),
    ))
    .await?;
    assert!(!guest.join(".git").exists());
    host.shell(&lease, &format!("echo two >> {}/f", guest.display()))
        .await?;

    let diff = on(
        &lease,
        "diff",
        json!({"baseline_dir": base, "guest_dir": guest}),
    );
    let DaemonResponse::DiffReady { diff_path, .. } = host.request(diff).await? else {
        return Err("unexpected response".into());
    };
    assert!(fs::read_to_string(&diff_path)?.contains("+two\n"));
    let artifacts = lease.artifact_dir.clone().ok_or("no artifacts")?;
    assert_eq!(fs::read_dir(artifacts)?.count(), 1, "the export is removed");

    let export = on(
        &lease,
        "sync_out",
        json!({"host_dir": out, "guest_dir": guest}),
    );
    host.request(export.clone()).await?;
    assert_eq!(fs::read_to_string(out.join("f"))?, "one\ntwo\n");
    // It never writes over earlier files.
    assert_eq!(host.refused(export).await?.exit_code, GantryExitCode::Usage);

    let again = on(
        &lease,
        "sync_in",
        json!({"host_dir": base, "guest_dir": guest}),
    );
    assert_eq!(
        host.refused(again).await?.exit_code,
        GantryExitCode::InfraFailed
    );
    Ok(())
}

#[tokio::test]
async fn leases_run_in_parallel_and_destroy_waits_unless_forced() -> TestResult {
    let host = Host::start().await?;
    let (one, _) = host.create(json!({})).await?;
    let (two, _) = host.create(json!({})).await?;
    // Each command waits for the file that the other one creates.
    let meet = |mine: &str, other: &str| {
        let (mine, other) = (host.path(mine), host.path(other));
        let (mine, other) = (mine.display(), other.display());
        format!("touch {mine}; while [ ! -e {other} ]; do sleep 0.01; done")
    };
    let (a, b) = (meet("a", "b"), meet("b", "a"));
    let (a, b) = tokio::join!(host.shell(&one, &a), host.shell(&two, &b));
    assert_eq!(
        (a?.exit_code, b?.exit_code),
        (GantryExitCode::Ok, GantryExitCode::Ok)
    );

    let started = host.path("started");
    let slow = format!("touch {}; sleep 1; echo done", started.display());
    let destroy = async {
        eventually("command started", || Ok(started.exists())).await?;
        host.request(on(&one, "destroy_lease", json!({}))).await
    };
    let (finished, destroyed) = tokio::join!(host.shell(&one, &slow), destroy);
    assert_eq!(finished?.stdout, "done\n");
    destroyed?;

    fs::remove_file(&started)?;
    let begun = Instant::now();
    let hung = format!("touch {}; sleep 30", started.display());
    let destroy = async {
        eventually("command started", || Ok(started.exists())).await?;
        host.request(on(&two, "destroy_lease", json!({"force": true})))
            .await
    };
    let (interrupted, destroyed) =
        tokio::join!(host.refused(exec(&two, &hung, json!({}))), destroy);
    assert_eq!(interrupted?.exit_code, GantryExitCode::Undetermined);
    let DaemonResponse::LeaseDestroyed { lease } = destroyed? else {
        return Err("unexpected response".into());
    };
    assert_eq!(lease.state, LeaseState::Released);
    assert!(begun.elapsed() < Duration::from_secs(10));
    assert_eq!(
        host.refused(exec(&two, "true", json!({}))).await?.exit_code,
        GantryExitCode::Usage
    );
    // Destroying it again changes nothing.
    host.request(on(&two, "destroy_lease", json!({}))).await?;
    Ok(())
}

#[tokio::test]
async fn a_tcp_forward_carries_bytes_both_ways_until_the_lease_ends() -> TestResult {
    let host = Host::start().await?;
    let (lease, _) = host.create(json!({})).await?;
    let service = TcpListener::bind("127.0.0.1:0").await?;
    let port = NonZeroU16::new(service.local_addr()?.port()).ok_or("no port")?;
    let echo = tokio::spawn(async move {
        while let Ok((mut socket, _)) = service.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = socket.split();
                tokio::io::copy(&mut reader, &mut writer).await
            });
        }
    });
    let mut proxy = host
        .client
        .tcp_forward(&lease.lease_id, OWNER, port)
        .await?;
    let sent: Vec<u8> = (0..200_000_u32).map(|n| n.to_le_bytes()[0]).collect();
    let mut received = vec![0; sent.len()];
    let (mut reader, mut writer) = proxy.split();
    let (written, read) = tokio::join!(writer.write_all(&sent), reader.read_exact(&mut received));
    written?;
    read?;
    assert!(received == sent, "echoed bytes differ");
    // The forward does not hold up other operations.
    assert_eq!(host.shell(&lease, "echo hi").await?.stdout, "hi\n");
    writer.shutdown().await?;
    assert_eq!(reader.read(&mut received).await?, 0);

    let mut proxy = host
        .client
        .tcp_forward(&lease.lease_id, OWNER, port)
        .await?;
    host.request(on(&lease, "destroy_lease", json!({}))).await?;
    let closed = tokio::time::timeout(Duration::from_secs(5), proxy.read(&mut received)).await?;
    assert_eq!(closed?, 0);
    echo.abort();
    Ok(())
}

#[tokio::test]
async fn an_idle_lease_is_reaped_but_a_busy_one_is_not() -> TestResult {
    let host = Host::start().await?;
    let (busy, _) = host.create(json!({"idle_timeout_secs": 1})).await?;
    let (idle, _) = host.create(json!({"idle_timeout_secs": 1})).await?;
    let sweep = async {
        tokio::time::sleep(Duration::from_millis(2100)).await;
        host.reconcile().await
    };
    let (finished, swept) = tokio::join!(host.shell(&busy, "sleep 3; echo done"), sweep);
    assert_eq!(finished?.stdout, "done\n");
    assert!(!swept?.0.contains(&busy.lease_id));
    assert_eq!(host.stored(&idle.lease_id)?.state, LeaseState::Released);
    Ok(())
}

fn set_pause(dir: &Path, view: &Value) -> TestResult {
    // Renamed into place, so that it is never read half-written.
    fs::write(dir.join("pause.tmp"), json!({"view": view}).to_string())?;
    Ok(fs::rename(dir.join("pause.tmp"), dir.join("pause.json"))?)
}

/// Uses a `cede` that reports whatever `set_pause` last wrote.
fn with_cede(config: &mut DaemonConfig, dir: &Path) -> TestResult {
    config.admission = AdmissionMode::Cede;
    config.cede_bin = dir.join("cede");
    let script = "#!/bin/sh\n[ \"$1 $3\" = 'inspect --json' ] || exit 2\n\
                  cat \"$(dirname \"$0\")/pause.json\"\n";
    install(&config.cede_bin, script)
}

#[tokio::test]
async fn time_paused_by_cede_is_neither_idle_time_nor_command_time() -> TestResult {
    let mut installed = Ok(());
    let bin = tempfile::tempdir()?;
    let host = Host::start_with(FakeGuest::default(), |config| {
        installed = with_cede(config, bin.path());
    })
    .await?;
    installed?;
    let view = |paused, total: u64| {
        json!({"stale": false, "paused": paused,
               "guard": {"stopped": false, "pause_count": 1, "pause_total_ms": total}})
    };
    set_pause(bin.path(), &view(false, 0))?;
    let (lease, _) = host.create(json!({"idle_timeout_secs": 2})).await?;

    set_pause(bin.path(), &view(true, 1000))?;
    let inspected = host.request(on(&lease, "inspect_lease", json!({}))).await?;
    let DaemonResponse::Lease {
        vm_state,
        cede_pause,
        ..
    } = inspected
    else {
        return Err("unexpected response".into());
    };
    assert_eq!(vm_state, Some(VmRuntimeState::Running));
    assert!(cede_pause.paused && cede_pause.pause_total_ms == 1000);
    tokio::time::sleep(Duration::from_millis(3100)).await;
    host.reconcile().await?;
    assert_eq!(host.stored(&lease.lease_id)?.state, LeaseState::Ready);

    // The command needs 2 seconds of its 1, but Cede paused the VM for 5 of them.
    let run = host.request(exec(
        &lease,
        "sleep 2; echo done",
        json!({"timeout_secs": 1}),
    ));
    let pause = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        set_pause(bin.path(), &view(false, 6000))
    };
    let (finished, paused) = tokio::join!(run, pause);
    paused?;
    let DaemonResponse::ExecFinished(result) = finished? else {
        return Err("unexpected response".into());
    };
    assert_eq!(
        (result.exit_code, result.stdout.as_str()),
        (GantryExitCode::Ok, "done\n")
    );

    let slow = exec(&lease, "sleep 30", json!({"timeout_secs": 1}));
    let DaemonResponse::ExecFinished(result) = host.request(slow).await? else {
        return Err("unexpected response".into());
    };
    assert_eq!(result.exit_code, GantryExitCode::TimedOut);

    // Once the pauses are counted, the timer runs out.
    eventually("idle lease is reaped", || {
        Ok(host.stored(&lease.lease_id)?.state == LeaseState::Released)
    })
    .await?;
    Ok(())
}

#[test]
fn pause_reports_never_mistake_a_killed_or_past_job_for_a_paused_one() {
    let killed = r#"{"view": {"stale": false, "guard": {"stopped": true, "pause_count": 2,
        "pause_total_ms": 700}}}"#;
    let status = parse_pause_status(killed);
    assert_eq!(
        (status.paused, status.pause_count, status.pause_total_ms),
        (false, 2, 700)
    );
    assert!(!parse_pause_status(r#"{"view": {"stale": true, "paused": true}}"#).paused);
    for garbage in [
        "",
        "[]",
        "null",
        r#"{"view": 3}"#,
        r#"{"guard": {"pause_count": -1}}"#,
    ] {
        assert_eq!(parse_pause_status(garbage), CedePauseStatus::default());
    }
}
