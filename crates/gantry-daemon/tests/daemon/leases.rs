use std::fs;
use std::num::NonZeroU16;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use gantry_daemon::{
    Backends, CedePauseStatus, DaemonConfig, DaemonResponse, GuestConnector, LeaseManager,
    parse_pause_status,
};
use gantry_guest_protocol::{
    AgentRequest, AgentResponse, AsyncIo, DesktopState, Frame, PROTOCOL_VERSION, ProtocolError,
    RpcRequest, RpcResponse, read_frame, write_frame,
};
use gantry_policy::AdmissionMode;
use gantry_vm::{
    GantryExitCode, LeaseRecord, LeaseState, QemuDesktopBackend, ScreenshotSource, VmRuntimeState,
    pid_matches_live_process,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixStream};
use tokio::task::JoinHandle;

use crate::support::{
    FakeBackend, FakeGuest, Host, OWNER, TestResult, eventually, exec, install, merge,
    runtime_files, sh, spec,
};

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
        host.refused(resized.clone()).await?.exit_code,
        GantryExitCode::Usage
    );
    for changed in [
        json!({"display": {"kind": "virtual-console", "width": 1024, "height": 768}}),
        json!({"clone_policy": "allow-full-copy"}),
    ] {
        let changed = merge(changed, json!({"idempotency_key": "k"}));
        let request = merge(resized.clone(), json!({"vcpus": 1}));
        let err = host.refused(merge(request, changed)).await?;
        assert_eq!(err.exit_code, GantryExitCode::Usage);
        assert!(err.message.contains("display or clone policy"), "{err}");
    }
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

/// A guest service that sends back whatever it gets.
async fn echo_service() -> TestResult<(NonZeroU16, JoinHandle<()>)> {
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
    Ok((port, echo))
}

/// A TCP forward that has carried bytes both ways and stays open.
async fn active_forward(host: &Host, lease: &LeaseRecord) -> TestResult<UnixStream> {
    let (port, _) = echo_service().await?;
    let mut proxy = host
        .client
        .tcp_forward(&lease.lease_id, OWNER, port)
        .await?;
    proxy.write_all(b"hello").await?;
    let mut received = [0; 5];
    proxy.read_exact(&mut received).await?;
    assert_eq!(&received, b"hello");
    Ok(proxy)
}

async fn assert_disconnected(mut proxy: UnixStream) {
    let closed = tokio::time::timeout(Duration::from_secs(2), proxy.read(&mut [0; 8])).await;
    assert!(matches!(closed, Ok(Ok(0) | Err(_))), "{closed:?}");
}

#[tokio::test]
async fn a_tcp_forward_carries_bytes_both_ways_until_the_lease_ends() -> TestResult {
    let host = Host::start().await?;
    let (lease, _) = host.create(json!({})).await?;
    let (port, echo) = echo_service().await?;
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

/// The guest service sees the end of input, but neither replies nor closes its side.
#[tokio::test]
async fn a_tcp_forward_ends_after_the_caller_even_if_the_service_stays() -> TestResult {
    let host = Host::start_with(FakeGuest::default(), |config| {
        config.half_closed_timeout = Duration::from_secs(1);
    })
    .await?;
    let (lease, _) = host.create(json!({})).await?;
    let service = TcpListener::bind("127.0.0.1:0").await?;
    let port = NonZeroU16::new(service.local_addr()?.port()).ok_or("no port")?;
    let request = tokio::spawn(async move {
        let (mut socket, _) = service.accept().await?;
        let mut request = String::new();
        socket.read_to_string(&mut request).await?;
        std::io::Result::Ok((socket, request))
    });
    let mut proxy = host
        .client
        .tcp_forward(&lease.lease_id, OWNER, port)
        .await?;
    proxy.write_all(b"request").await?;
    proxy.shutdown().await?;
    let (_socket, request) = tokio::time::timeout(Duration::from_secs(5), request).await???;
    assert_eq!(request, "request");
    let closed = tokio::time::timeout(Duration::from_secs(10), proxy.read(&mut [0; 8])).await?;
    assert_eq!(closed?, 0);
    Ok(())
}

/// After a late reply arrives on a half-closed forward, the stream stays open for a single
/// `half_closed_timeout` rather than polling into a second full interval.
#[tokio::test]
async fn a_tcp_forward_waits_one_half_closed_timeout_after_the_last_late_byte() -> TestResult {
    let host = Host::start_with(FakeGuest::default(), |config| {
        config.half_closed_timeout = Duration::from_millis(800);
    })
    .await?;
    let (lease, _) = host.create(json!({})).await?;
    let service = TcpListener::bind("127.0.0.1:0").await?;
    let port = NonZeroU16::new(service.local_addr()?.port()).ok_or("no port")?;
    let server = tokio::spawn(async move {
        let (mut socket, _) = service.accept().await?;
        let mut request = String::new();
        socket.read_to_string(&mut request).await?;
        tokio::time::sleep(Duration::from_millis(50)).await;
        socket.write_all(b"late").await?;
        socket.flush().await?;
        std::io::Result::Ok((socket, request))
    });
    let mut proxy = host
        .client
        .tcp_forward(&lease.lease_id, OWNER, port)
        .await?;
    proxy.write_all(b"request").await?;
    proxy.shutdown().await?;
    let (socket, request) = tokio::time::timeout(Duration::from_secs(5), server).await???;
    assert_eq!(request, "request");
    let mut late = [0; 4];
    tokio::time::timeout(Duration::from_secs(5), proxy.read_exact(&mut late)).await??;
    assert_eq!(&late, b"late");
    let after_late = Instant::now();
    let closed = tokio::time::timeout(Duration::from_secs(5), proxy.read(&mut [0; 8])).await?;
    let elapsed = after_late.elapsed();
    drop(socket);
    assert_eq!(closed?, 0);
    assert!(
        elapsed >= Duration::from_millis(650) && elapsed < Duration::from_millis(1300),
        "expected EOF ~800ms after the late byte, got {elapsed:?}"
    );
    Ok(())
}

#[tokio::test]
async fn gui_launch_errors_reveal_no_secrets() -> TestResult {
    let host = Host::start_with(FakeGuest::with_desktop().await?, |_| {}).await?;
    let (lease, _) = host.create(json!({})).await?;
    for (program, exit_code) in [
        ("exits", GantryExitCode::GuestNonZero),
        ("refuse", GantryExitCode::InfraFailed),
    ] {
        let launch = json!({"argv": [program], "secret_env": {"KEY": "hunter2-canary"}});
        let err = host.refused(on(&lease, "gui_launch", launch)).await?;
        assert_eq!(err.exit_code, exit_code);
        assert!(
            err.message.contains("cannot start with [REDACTED]"),
            "{err}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn releasing_a_lease_leaves_the_files_of_another_vm_alone() -> TestResult {
    let host = Host::start().await?;
    let (lease, _) = host.create(json!({})).await?;
    // The runtime directory was taken over after the VM of the lease was gone.
    let other = json!({"instance_id": "other", "pid": null, "pid_start_ticks": null,
        "aux_pid": null, "aux_pid_start_ticks": null});
    fs::write(lease.runtime_dir.join(".instance.json"), other.to_string())?;
    fs::write(lease.runtime_dir.join("other.raw"), "other disk")?;
    host.request(on(&lease, "destroy_lease", json!({}))).await?;
    assert_eq!(host.stored(&lease.lease_id)?.state, LeaseState::Released);
    assert_eq!(runtime_files(&lease)?, [".instance.json", "other.raw"]);
    Ok(())
}

#[tokio::test]
async fn expired_and_replaced_leases_take_no_new_operations() -> TestResult {
    let host = Host::start_with(FakeGuest::with_desktop().await?, |_| {}).await?;
    let (replaced, _) = host.create(json!({})).await?;
    let (idle, _) = host.create(json!({})).await?;
    let replaced = host.edit(&replaced.lease_id, |lease| lease.superseded = true)?;
    let idle = host.edit(&idle.lease_id, |lease| lease.last_active_epoch_s -= 301)?;
    let dir = host.path("dir");
    for (lease, reason) in [(&replaced, "replaced"), (&idle, "expired")] {
        for request in [
            exec(lease, "true", json!({})),
            on(
                lease,
                "sync_in",
                json!({"host_dir": dir, "guest_dir": "/x"}),
            ),
            on(
                lease,
                "sync_out",
                json!({"host_dir": dir, "guest_dir": "/x"}),
            ),
            on(
                lease,
                "diff",
                json!({"baseline_dir": dir, "guest_dir": "/x"}),
            ),
            on(lease, "gui_launch", json!({"argv": ["x"]})),
            on(lease, "screenshot", json!({"name": "x", "source": "host"})),
            on(lease, "tcp_forward", json!({"guest_port": 1})),
        ] {
            let err = host.refused(request.clone()).await?;
            assert_eq!(err.exit_code, GantryExitCode::Usage, "{request}");
            assert!(err.message.contains(reason), "{err}");
        }
        assert_eq!(
            host.stored(&lease.lease_id)?.last_active_epoch_s,
            lease.last_active_epoch_s
        );
    }
    Ok(())
}

#[tokio::test]
async fn the_idle_timer_starts_again_when_an_operation_ends() -> TestResult {
    let host = Host::start().await?;
    let (lease, _) = host.create(json!({"idle_timeout_secs": 1})).await?;
    host.shell(&lease, "sleep 2.5").await?;
    assert_eq!(host.shell(&lease, "echo hi").await?.stdout, "hi\n");
    Ok(())
}

#[tokio::test]
async fn an_idle_lease_is_reaped_but_a_busy_one_is_not() -> TestResult {
    let host = Host::start().await?;
    // `busy` comes last, so that creating `idle` uses up none of its idle time.
    let (idle, _) = host.create(json!({"idle_timeout_secs": 2})).await?;
    let (busy, _) = host.create(json!({"idle_timeout_secs": 2})).await?;
    let sweep = async {
        tokio::time::sleep(Duration::from_millis(3100)).await;
        let (released, _) = host.reconcile().await?;
        TestResult::Ok((released, host.stored(&busy.lease_id)?))
    };
    let (finished, swept) = tokio::join!(host.shell(&busy, "sleep 4; echo done"), sweep);
    assert_eq!(finished?.stdout, "done\n");
    let (released, renewed) = swept?;
    assert!(!released.contains(&busy.lease_id));
    // More than the start of the command did.
    assert!(renewed.last_active_epoch_s >= busy.last_active_epoch_s + 2);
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
    let (host, bin) = cede_host().await?;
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

fn view(paused: bool, total_ms: u64) -> Value {
    json!({"stale": false, "paused": paused,
           "guard": {"stopped": false, "pause_count": 1, "pause_total_ms": total_ms}})
}

/// A host with a `cede` that reports no pause yet, and the directory for `set_pause`.
async fn cede_host() -> TestResult<(Host, TempDir)> {
    cede_host_with(FakeGuest::default()).await
}

async fn cede_host_with(guest: FakeGuest) -> TestResult<(Host, TempDir)> {
    let mut installed = Ok(());
    let bin = tempfile::tempdir()?;
    let host = Host::start_with(guest, |config| {
        installed = with_cede(config, bin.path());
    })
    .await?;
    installed?;
    set_pause(bin.path(), &view(false, 0))?;
    Ok((host, bin))
}

fn windows_lease(display: &Value) -> Value {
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
async fn windows_auto_screenshot_enforces_wall_clock_deadline_during_cede_pause() -> TestResult {
    let mut installed = Ok(());
    let bin = tempfile::tempdir()?;
    let host = Host::start_with(
        FakeGuest::with_delayed_desktop(Duration::from_secs(60))?,
        |config| {
            config.ready_timeout = Duration::from_secs(300);
            installed = with_cede(config, bin.path());
        },
    )
    .await?;
    installed?;
    set_pause(bin.path(), &view(true, 1000))?;
    let mut changes =
        windows_lease(&json!({"kind": "virtual-console", "width": 1280, "height": 720}));
    changes["ttl_secs"] = json!(7);
    changes["idle_timeout_secs"] = json!(7);
    let begun = Instant::now();
    let (receipt, _) = host
        .run(spec(
            json!([{"kind": "screenshot", "name": "auto-paused", "source": "auto"}]),
            changes,
        ))
        .await?;
    assert_eq!(receipt.exit_code, 0);
    let [host_shot] = &receipt.host_observed.screenshots[..] else {
        return Err("expected one host screenshot".into());
    };
    assert_eq!(host_shot.source, ScreenshotSource::HostQmp);
    assert!(
        begun.elapsed() < Duration::from_secs(6),
        "auto screenshot took {:?} during Cede pause",
        begun.elapsed()
    );
    Ok(())
}

#[tokio::test]
async fn windows_diff_ignores_executable_mode_differences() -> TestResult {
    let host = Host::start().await?;
    let (lease, _) = host.create(windows_lease(&json!({"kind": "none"}))).await?;
    let (base, guest_dir) = (host.path("win-base"), host.path("win-guest"));
    fs::create_dir_all(&base)?;
    fs::create_dir_all(&guest_dir)?;
    let base_file = base.join("app.txt");
    let guest_file = guest_dir.join("app.txt");
    fs::write(&base_file, "same\n")?;
    fs::write(&guest_file, "same\n")?;
    fs::set_permissions(&base_file, fs::Permissions::from_mode(0o644))?;
    fs::set_permissions(&guest_file, fs::Permissions::from_mode(0o755))?;

    let diff = on(
        &lease,
        "diff",
        json!({"baseline_dir": base, "guest_dir": guest_dir}),
    );
    let DaemonResponse::DiffReady {
        diff_path,
        diff_bytes,
    } = host.request(diff).await?
    else {
        return Err("unexpected response".into());
    };
    assert_eq!(diff_bytes, 0);
    assert_eq!(fs::read_to_string(diff_path)?, "");
    Ok(())
}

#[tokio::test]
async fn windows_desktop_readiness_survives_a_cede_pause() -> TestResult {
    let (host, bin) = cede_host_with(FakeGuest::with_desktop().await?).await?;
    let (lease, _) = host
        .create(windows_lease(
            &json!({"kind": "virtual-console", "width": 1280, "height": 720}),
        ))
        .await?;
    set_pause(bin.path(), &view(true, 1000))?;
    host.guest
        .stall("desktop_state_query", Duration::from_millis(6500));
    let launched = host
        .request(on(
            &lease,
            "gui_launch",
            json!({"argv": ["ok"], "wait_ms": 0}),
        ))
        .await?;
    assert!(
        matches!(
            launched,
            DaemonResponse::GuiLaunched {
                desktop_state: DesktopState::DesktopReady,
                ..
            }
        ),
        "unexpected response: {launched:?}"
    );
    Ok(())
}

async fn fast_fail(host: &Host, request: Value) -> TestResult {
    let begun = Instant::now();
    let err = host.refused(request).await?;
    assert_eq!(err.exit_code, GantryExitCode::InfraFailed, "{err}");
    assert!(
        begun.elapsed() < Duration::from_secs(2),
        "took {:?}: {err}",
        begun.elapsed()
    );
    Ok(())
}

#[tokio::test]
async fn headless_windows_interactive_ops_fail_fast_without_waiting_for_desktop() -> TestResult {
    let guest = FakeGuest::with_delayed_desktop(Duration::from_secs(60))?;
    let host = Host::start_with(guest, |config| {
        config.ready_timeout = Duration::from_secs(300);
    })
    .await?;
    let (lease, _) = host.create(windows_lease(&json!({"kind": "none"}))).await?;

    fast_fail(
        &host,
        on(&lease, "gui_launch", json!({"argv": ["ok"], "wait_ms": 0})),
    )
    .await?;
    fast_fail(
        &host,
        on(
            &lease,
            "screenshot",
            json!({"name": "g", "source": "guest"}),
        ),
    )
    .await?;
    host.backend.no_display.store(true, Ordering::Relaxed);
    fast_fail(
        &host,
        on(&lease, "screenshot", json!({"name": "a", "source": "auto"})),
    )
    .await?;

    let host = host.restart().await?;
    fast_fail(
        &host,
        on(&lease, "gui_launch", json!({"argv": ["ok"], "wait_ms": 0})),
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn a_vm_that_cede_paused_survives_a_daemon_restart() -> TestResult {
    let (mut host, bin) = cede_host().await?;
    let (lease, _) = host.create(json!({})).await?;
    // The lease has been idle for 1000 of its 300 seconds. Cede paused the VM meanwhile, or not.
    for (paused, total_ms, survives) in [
        (true, 5000, true),
        (false, 1_005_000, true),
        (false, 1_005_000, false),
    ] {
        host.edit(&lease.lease_id, |lease| lease.last_active_epoch_s -= 1000)?;
        set_pause(bin.path(), &view(paused, total_ms))?;
        host = host.restart().await?;
        let stored = host.stored(&lease.lease_id)?;
        assert_eq!(stored.state == LeaseState::Ready, survives, "{stored:?}");
        let destroys = host.backend.destroys.load(Ordering::Relaxed);
        assert_eq!(destroys, usize::from(!survives));
    }
    Ok(())
}

#[tokio::test]
async fn a_pause_before_the_last_use_does_not_extend_the_idle_timer() -> TestResult {
    let (host, bin) = cede_host().await?;
    set_pause(bin.path(), &view(false, 5_000_000))?;
    let (at_ready, _) = host.create(json!({})).await?;
    assert_eq!(at_ready.pause_total_ms_baseline, 5_000_000);
    let (used, _) = host.create(json!({})).await?;
    set_pause(bin.path(), &view(false, 9_000_000))?;
    host.shell(&used, "true").await?;
    set_pause(bin.path(), &view(false, 9_001_000))?;
    let used = host.edit(&used.lease_id, |lease| lease.last_active_epoch_s -= 1000)?;
    host.reconcile().await?;
    assert_eq!(host.stored(&used.lease_id)?.state, LeaseState::Released);
    Ok(())
}

#[tokio::test]
async fn a_paused_keyed_lease_is_not_replaced() -> TestResult {
    let (host, bin) = cede_host().await?;
    let key = json!({"idempotency_key": "k"});
    let (lease, _) = host.create(key.clone()).await?;
    host.edit(&lease.lease_id, |lease| lease.last_active_epoch_s -= 1000)?;
    set_pause(bin.path(), &view(true, 5000))?;
    let (again, created) = host.create(key).await?;
    assert_eq!((again.lease_id, created), (lease.lease_id, false));
    Ok(())
}

/// The guest gets the request only after longer than a running guest may take to answer.
#[tokio::test]
async fn a_command_can_start_in_a_vm_that_cede_has_paused() -> TestResult {
    let (host, bin) = cede_host().await?;
    let (lease, _) = host.create(json!({})).await?;
    set_pause(bin.path(), &view(true, 1000))?;
    host.guest.stall("exec_start", Duration::from_millis(6500));
    let request = exec(&lease, "echo done", json!({"timeout_secs": 1}));
    let DaemonResponse::ExecFinished(result) = host.request(request).await? else {
        return Err("unexpected response".into());
    };
    assert_eq!(
        (result.exit_code, result.stdout.as_str()),
        (GantryExitCode::Ok, "done\n"),
        "{}",
        result.detail
    );
    Ok(())
}

/// Waiting for admission keeps the lease busy, but must not keep it alive.
#[tokio::test]
async fn an_expired_lease_is_not_renewed_while_an_operation_waits_for_admission() -> TestResult {
    let (host, bin) = cede_host().await?;
    let (lease, _) = host.create(json!({})).await?;
    // The next query to Cede waits until `hold` is gone. Later ones do not.
    let script = "#!/bin/sh\ncd \"$(dirname \"$0\")\"\n\
                  if mkdir waiting 2>/dev/null; then while [ -e hold ]; do sleep 0.01; done; fi\n\
                  cat pause.json\n";
    fs::write(bin.path().join("hold"), "")?;
    install(&host.config.cede_bin, script)?;
    let expired = host.edit(&lease.lease_id, |lease| lease.last_active_epoch_s -= 301)?;
    let sweep = async {
        eventually("the command waits for Cede", || {
            Ok(bin.path().join("waiting").exists())
        })
        .await?;
        host.reconcile().await?;
        let swept = host.stored(&lease.lease_id)?;
        fs::remove_file(bin.path().join("hold"))?;
        TestResult::Ok(swept)
    };
    let (refused, swept) = tokio::join!(host.refused(exec(&lease, "true", json!({}))), sweep);
    let (refused, swept) = (refused?, swept?);
    assert_eq!(swept.state, LeaseState::Ready);
    assert_eq!(swept.last_active_epoch_s, expired.last_active_epoch_s);
    assert_eq!(refused.exit_code, GantryExitCode::Usage);
    assert!(refused.message.contains("expired"), "{refused}");
    host.reconcile().await?;
    assert_eq!(host.stored(&lease.lease_id)?.state, LeaseState::Released);
    Ok(())
}

/// The guest gets the request only after the time of the command is up. One command would end at once.
/// The other would still run after the caller was told that it has timed out.
#[tokio::test]
async fn a_command_that_starts_too_late_has_timed_out() -> TestResult {
    const STALL: Duration = Duration::from_millis(1500);
    let direct = Host::start().await?;
    let (under_cede, _bin) = cede_host().await?;
    for host in [direct, under_cede] {
        let (lease, _) = host.create(json!({})).await?;
        host.guest.stall("exec_start", STALL);
        let late = host.path("late");
        let slow = format!("sleep 1; echo late > {}", late.display());
        for script in ["echo done", &slow] {
            let begun = Instant::now();
            let request = exec(&lease, script, json!({"timeout_secs": 1}));
            let DaemonResponse::ExecFinished(result) = host.request(request).await? else {
                return Err("unexpected response".into());
            };
            // Until the guest has the request, nobody can know that the command will not run.
            assert!(begun.elapsed() >= STALL);
            assert_eq!(result.exit_code, GantryExitCode::TimedOut);
            assert_eq!((result.guest_exit_code, result.stdout.as_str()), (None, ""));
        }
        tokio::time::sleep(Duration::from_millis(1300)).await;
        assert!(!late.exists(), "the command outlived its timeout");
        // The connection can still be used.
        let next = host.shell(&lease, "echo next").await?;
        assert_eq!(next.stdout, "next\n", "{}", next.detail);
        assert_eq!(host.guest.connections.load(Ordering::Relaxed), 1);
    }
    Ok(())
}

/// Whether the command has stopped is unknown, so nothing may use its connection again.
#[tokio::test]
async fn a_late_command_that_the_guest_does_not_confirm_is_undetermined() -> TestResult {
    let direct = Host::start().await?;
    let (under_cede, _bin) = cede_host().await?;
    // Without Cede the guest itself ends the command in time, so it is never asked to.
    let (cancel, _other_bin) = cede_host().await?;
    let check = async |host: &Host, stalled| {
        let (lease, _) = host.create(json!({})).await?;
        host.guest.stall(stalled, Duration::from_secs(6));
        let request = exec(&lease, "sleep 30", json!({"timeout_secs": 1}));
        let DaemonResponse::ExecFinished(result) = host.request(request).await? else {
            return Err("unexpected response".into());
        };
        assert_eq!(result.exit_code, GantryExitCode::Undetermined, "{stalled}");
        assert!(!result.timed_out && result.guest_exit_code.is_none());
        assert_eq!(host.guest.connections.load(Ordering::Relaxed), 1);

        host.guest.clear_stall();
        let next = host.shell(&lease, "echo next").await?;
        assert_eq!(next.stdout, "next\n", "{}", next.detail);
        assert_eq!(host.guest.connections.load(Ordering::Relaxed), 2);
        TestResult::Ok(())
    };
    let (one, two, three) = tokio::join!(
        check(&direct, "exec_start"),
        check(&under_cede, "exec_start"),
        check(&cancel, "exec_cancel"),
    );
    one.and(two).and(three)
}

/// The forward shares the connection of the command, and must not keep it open.
#[tokio::test]
async fn an_undetermined_command_closes_the_connection_of_an_open_tcp_forward() -> TestResult {
    let host = Host::start().await?;
    let (lease, _) = host.create(json!({})).await?;
    let proxy = active_forward(&host, &lease).await?;
    host.guest.stall("exec_start", Duration::from_secs(6));
    let result = host.shell(&lease, "true").await?;
    assert_eq!(result.exit_code, GantryExitCode::Undetermined);
    assert_disconnected(proxy).await;
    assert_eq!(host.guest.connections.load(Ordering::Relaxed), 1);

    host.guest.clear_stall();
    let next = host.shell(&lease, "echo next").await?;
    assert_eq!(next.stdout, "next\n", "{}", next.detail);
    assert_eq!(host.guest.connections.load(Ordering::Relaxed), 2);
    Ok(())
}

fn vmm_is_running(lease: &LeaseRecord) -> bool {
    lease
        .pid
        .is_some_and(|pid| pid_matches_live_process(pid, lease.pid_start_ticks))
}

/// The hard TTL ends the wait for the guest, which then never confirms that the command has stopped.
/// Only the end of the VM shows that.
#[tokio::test]
async fn a_command_cut_off_by_the_hard_ttl_has_timed_out_only_once_its_vm_is_gone() -> TestResult {
    let check = async |(host, stalled): (&Host, &'static str), destroyable: bool| {
        let limits = json!({"ttl_secs": 3, "idle_timeout_secs": 3});
        let (lease, _) = host.create(limits).await?;
        let proxy = active_forward(host, &lease).await?;
        host.backend
            .fail_destroy
            .store(!destroyable, Ordering::Relaxed);
        host.guest.stall(stalled, Duration::from_secs(6));
        let request = exec(&lease, "sleep 30", json!({"timeout_secs": 1}));
        let err = host.refused(request).await?;
        let stored = host.stored(&lease.lease_id)?;
        let expected = if destroyable {
            (GantryExitCode::TimedOut, LeaseState::Released)
        } else {
            (GantryExitCode::Undetermined, LeaseState::Destroying)
        };
        assert_eq!((err.exit_code, stored.state), expected, "{stalled}: {err}");
        assert!(err.message.contains("hard TTL"), "{err}");
        assert_eq!(vmm_is_running(&lease), !destroyable);
        assert!(host.backend.destroys.load(Ordering::Relaxed) > 0);
        assert_disconnected(proxy).await;
        TestResult::Ok(())
    };
    let (start, start_undestroyable) = (Host::start().await?, Host::start().await?);
    // Without Cede the guest itself ends the command in time, so it is never asked to.
    let (cancel, _bin) = cede_host().await?;
    let (cancel_undestroyable, _other_bin) = cede_host().await?;
    let (one, two, three, four) = tokio::join!(
        check((&start, "exec_start"), true),
        check((&start_undestroyable, "exec_start"), false),
        check((&cancel, "exec_cancel"), true),
        check((&cancel_undestroyable, "exec_cancel"), false),
    );
    one.and(two).and(three).and(four)
}

/// The run borrows the lease, so it normally leaves the VM to its creator.
#[tokio::test]
async fn a_run_cut_off_by_the_hard_ttl_of_a_borrowed_lease_destroys_its_vm() -> TestResult {
    let check = async |destroyable: bool| {
        let host = Host::start().await?;
        let lease = json!({"idempotency_key": "k", "ttl_secs": 3, "idle_timeout_secs": 3});
        let (lease, _) = host.create(lease).await?;
        let proxy = active_forward(&host, &lease).await?;
        host.backend
            .fail_destroy
            .store(!destroyable, Ordering::Relaxed);
        let run = spec(json!([sh("sleep 30")]), json!({"idempotency_key": "k"}));
        if destroyable {
            let (receipt, message) = host.run(run).await?;
            assert_eq!(receipt.lease_id, lease.lease_id);
            assert_eq!(receipt.exit_code, 124, "{message}");
        } else {
            let err = host.refused(json!({"type": "run", "spec": run})).await?;
            assert_eq!(err.exit_code, GantryExitCode::Undetermined, "{err}");
        }
        let state = host.stored(&lease.lease_id)?.state;
        assert_eq!(state == LeaseState::Released, destroyable, "{state:?}");
        assert_eq!(vmm_is_running(&lease), !destroyable);
        assert_disconnected(proxy).await;
        TestResult::Ok(())
    };
    let (one, two) = tokio::join!(check(true), check(false));
    one.and(two)
}

/// The guest agent of a borrowed lease can be used again, over a second connection.
async fn assert_reconnects(host: &Host, lease: &LeaseRecord) -> TestResult {
    assert_eq!(host.stored(&lease.lease_id)?.state, LeaseState::Ready);
    assert_eq!(host.guest.connections.load(Ordering::Relaxed), 1);
    host.guest.clear_stall();
    let next = host.shell(lease, "echo next").await?;
    assert_eq!(next.stdout, "next\n", "{}", next.detail);
    assert_eq!(host.guest.connections.load(Ordering::Relaxed), 2);
    Ok(())
}

/// That the output cannot be saved says nothing about whether the command has stopped.
#[tokio::test]
async fn an_undetermined_step_stays_so_if_its_output_cannot_be_saved() -> TestResult {
    let host = Host::start().await?;
    let key = json!({"idempotency_key": "k"});
    let (lease, _) = host.create(key.clone()).await?;
    let proxy = active_forward(&host, &lease).await?;
    let artifacts = lease.artifact_dir.as_ref().ok_or("no artifacts")?;
    fs::set_permissions(artifacts, fs::Permissions::from_mode(0o500))?;
    host.guest.stall("exec_start", Duration::from_secs(6));
    let run = spec(json!([sh("true")]), key);
    let err = host.refused(json!({"type": "run", "spec": run})).await?;
    assert_eq!(err.exit_code, GantryExitCode::Undetermined, "{err}");
    assert!(err.message.contains("Permission denied"), "{err}");
    assert_disconnected(proxy).await;

    fs::set_permissions(artifacts, fs::Permissions::from_mode(0o700))?;
    assert_reconnects(&host, &lease).await
}

/// The guest never answers the request for the workspace, whether or not the steps succeeded.
#[tokio::test]
async fn a_workspace_that_the_guest_never_sends_is_undetermined() -> TestResult {
    let check = async |step: &str| {
        let host = Host::start().await?;
        let key = json!({"idempotency_key": "k"});
        let (lease, _) = host.create(key.clone()).await?;
        let proxy = active_forward(&host, &lease).await?;
        host.guest.stall("copy_out_start", Duration::from_secs(6));
        let run = merge(
            spec(json!([sh(step)]), key),
            json!({"workspace_out": host.path("out")}),
        );
        let err = host.refused(json!({"type": "run", "spec": run})).await?;
        assert_eq!(err.exit_code, GantryExitCode::Undetermined, "{step}: {err}");
        let names_step = err.message.contains("exited with 7");
        assert_eq!(names_step, step == "exit 7", "{err}");
        assert_disconnected(proxy).await;
        assert_reconnects(&host, &lease).await
    };
    let (one, two) = tokio::join!(check("true"), check("exit 7"));
    one.and(two)
}

#[tokio::test]
async fn the_hard_ttl_of_a_borrowed_lease_ends_its_vm_during_collection() -> TestResult {
    let check = async |destroyable: bool| {
        let host = Host::start().await?;
        let limits = json!({"idempotency_key": "k", "ttl_secs": 3, "idle_timeout_secs": 3});
        let (lease, _) = host.create(limits).await?;
        let proxy = active_forward(&host, &lease).await?;
        host.backend
            .fail_destroy
            .store(!destroyable, Ordering::Relaxed);
        host.guest.stall("copy_out_start", Duration::from_secs(6));
        let changes = json!({"idempotency_key": "k", "workspace_out": host.path("out")});
        let run = spec(json!([sh("true")]), changes);
        if destroyable {
            let (receipt, message) = host.run(run).await?;
            assert_eq!(receipt.exit_code, 124, "{message}");
            assert!(message.contains("hard TTL"), "{message}");
        } else {
            let err = host.refused(json!({"type": "run", "spec": run})).await?;
            assert_eq!(err.exit_code, GantryExitCode::Undetermined, "{err}");
        }
        let state = host.stored(&lease.lease_id)?.state;
        assert_eq!(state == LeaseState::Released, destroyable, "{state:?}");
        assert_eq!(vmm_is_running(&lease), !destroyable);
        assert_disconnected(proxy).await;
        TestResult::Ok(())
    };
    let (one, two) = tokio::join!(check(true), check(false));
    one.and(two)
}

/// Gives the lease on disk a deadline that is far ahead once `started` exists. So it looks to every
/// later check of the deadline as if the wall clock had moved back.
async fn turn_back_clock(host: &Host, lease: &LeaseRecord, started: &Path) -> TestResult {
    eventually("the operation started", || Ok(started.exists())).await?;
    let edited = host.edit(&lease.lease_id, |lease| {
        lease.hard_deadline_epoch_s += 600;
        lease.idle_timeout_secs = 600;
    })?;
    let now = gantry_vm::now_epoch_secs();
    assert!(now < lease.hard_deadline_epoch_s, "turned back too late");
    assert!(!edited.is_expired_at(now));
    Ok(())
}

/// Lets the hard TTL cut off an export while the clock moves back.
async fn outlive_hard_ttl(host: &Host, lease: &LeaseRecord) -> TestResult {
    host.guest.stall("copy_out_start", Duration::from_secs(4));
    // The export creates this directory once it holds the lease.
    let export_dir = host.path("export");
    let fields = json!({"guest_dir": "/", "host_dir": export_dir});
    let export = host.refused(on(lease, "sync_out", fields));
    let (err, turned) = tokio::join!(export, turn_back_clock(host, lease, &export_dir));
    let err = err?;
    turned?;
    assert_eq!(err.exit_code, GantryExitCode::TimedOut, "{err}");
    assert!(err.message.contains("hard TTL"), "{err}");
    Ok(())
}

#[tokio::test]
async fn a_lease_past_its_hard_ttl_is_reaped_even_if_the_clock_moves_back() -> TestResult {
    let host = Host::start().await?;
    let limits = json!({"ttl_secs": 2, "idle_timeout_secs": 2});
    let (lease, _) = host.create(limits).await?;
    outlive_hard_ttl(&host, &lease).await?;
    host.reconcile().await?;
    assert_eq!(host.stored(&lease.lease_id)?.state, LeaseState::Released);
    assert!(!vmm_is_running(&lease));
    Ok(())
}

/// Both requests wait for the lease before the hard TTL is over, so they get it before any sweep can.
#[tokio::test]
async fn queued_operations_are_refused_past_the_hard_ttl_even_if_the_clock_moves_back() -> TestResult
{
    let host = Host::start().await?;
    let limits = json!({"idempotency_key": "k", "ttl_secs": 3, "idle_timeout_secs": 3});
    let (lease, _) = host.create(limits).await?;
    let ran = host.path("ran");
    let script = format!("echo ran >> {}", ran.display());
    let run = spec(json!([sh(&script)]), json!({"idempotency_key": "k"}));
    let queued = async |request: Value| {
        eventually("the export started", || Ok(host.path("export").exists())).await?;
        host.refused(request).await
    };
    let (outlived, exec_err, run_err) = tokio::join!(
        outlive_hard_ttl(&host, &lease),
        queued(exec(&lease, &script, json!({}))),
        queued(json!({"type": "run", "spec": run})),
    );
    outlived?;
    for err in [exec_err?, run_err?] {
        assert_eq!(err.exit_code, GantryExitCode::Usage, "{err}");
        assert!(err.message.contains("expired"), "{err}");
    }
    assert!(!ran.exists(), "a refused operation ran its command");
    // Neither the export that was cut off nor the refused operations restarted the idle timer.
    let stored = host.stored(&lease.lease_id)?;
    assert!(stored.last_active_epoch_s < lease.hard_deadline_epoch_s);

    host.reconcile().await?;
    assert_eq!(host.stored(&lease.lease_id)?.state, LeaseState::Released);
    assert!(!vmm_is_running(&lease));
    Ok(())
}

/// A command that creates the file, then runs for longer than any hard TTL here.
fn outlast_hard_ttl(started: &Path) -> String {
    format!("touch {}; sleep 30", started.display())
}

/// The run was admitted before the hard TTL, which then cuts it off.
#[tokio::test]
async fn a_run_ends_a_borrowed_vm_past_its_hard_ttl_even_if_the_clock_moves_back() -> TestResult {
    let check = async |destroyable: bool| {
        let host = Host::start().await?;
        let limits = json!({"idempotency_key": "k", "ttl_secs": 3, "idle_timeout_secs": 3});
        let (lease, _) = host.create(limits).await?;
        let proxy = active_forward(&host, &lease).await?;
        host.backend
            .fail_destroy
            .store(!destroyable, Ordering::Relaxed);
        let started = host.path("started");
        let steps = json!([sh(&outlast_hard_ttl(&started))]);
        let run = spec(steps, json!({"idempotency_key": "k"}));
        let run = async {
            if destroyable {
                let (receipt, message) = host.run(run).await?;
                assert_eq!(receipt.lease_id, lease.lease_id);
                assert_eq!(receipt.exit_code, 124, "{message}");
                assert!(message.contains("hard TTL"), "{message}");
                assert!(receipt.host_observed.destroyed);
            } else {
                let err = host.refused(json!({"type": "run", "spec": run})).await?;
                assert_eq!(err.exit_code, GantryExitCode::Undetermined, "{err}");
                assert!(err.message.contains("hard TTL"), "{err}");
                let receipt = err.receipt.ok_or("no receipt")?;
                assert_eq!(receipt.lease_id, lease.lease_id);
            }
            // At once, not by a later sweep.
            let state = host.stored(&lease.lease_id)?.state;
            assert_eq!(state == LeaseState::Released, destroyable, "{state:?}");
            assert_eq!(vmm_is_running(&lease), !destroyable);
            TestResult::Ok(())
        };
        let (ran, turned) = tokio::join!(run, turn_back_clock(&host, &lease, &started));
        turned.and(ran)?;
        assert_disconnected(proxy).await;
        TestResult::Ok(())
    };
    let (one, two) = tokio::join!(check(true), check(false));
    one.and(two)
}

/// The command was admitted before the hard TTL, which then cuts it off.
#[tokio::test]
async fn a_command_past_the_hard_ttl_ends_its_vm_even_if_the_clock_moves_back() -> TestResult {
    let check = async |destroyable: bool| {
        let host = Host::start().await?;
        let limits = json!({"ttl_secs": 3, "idle_timeout_secs": 3});
        let (lease, _) = host.create(limits).await?;
        let proxy = active_forward(&host, &lease).await?;
        host.backend
            .fail_destroy
            .store(!destroyable, Ordering::Relaxed);
        let started = host.path("started");
        let request = exec(&lease, &outlast_hard_ttl(&started), json!({}));
        let command = async {
            let err = host.refused(request).await?;
            // At once, not by a later sweep.
            let state = host.stored(&lease.lease_id)?.state;
            let expected = if destroyable {
                (GantryExitCode::TimedOut, LeaseState::Released)
            } else {
                (GantryExitCode::Undetermined, LeaseState::Destroying)
            };
            assert_eq!((err.exit_code, state), expected, "{err}");
            assert!(err.message.contains("hard TTL"), "{err}");
            assert_eq!(vmm_is_running(&lease), !destroyable);
            TestResult::Ok(())
        };
        let (ended, turned) = tokio::join!(command, turn_back_clock(&host, &lease, &started));
        turned.and(ended)?;
        assert_disconnected(proxy).await;
        TestResult::Ok(())
    };
    let (one, two) = tokio::join!(check(true), check(false));
    one.and(two)
}

/// Starts every command, and answers a cancel with the end of another one.
struct ConfusedGuest;

#[async_trait]
impl GuestConnector for ConfusedGuest {
    async fn connect(&self, _: &LeaseRecord) -> Result<Box<dyn AsyncIo>, ProtocolError> {
        let (host, mut guest) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            while let Ok(frame) = read_frame(&mut guest).await {
                // Anything else is not a request, such as the end of input.
                let Ok(RpcRequest { id, body }) = serde_json::from_slice(&frame.payload) else {
                    continue;
                };
                let body = match body {
                    AgentRequest::Ping => AgentResponse::Ready {
                        protocol_version: PROTOCOL_VERSION,
                        os: "linux".to_owned(),
                        arch: "x86_64".to_owned(),
                        agent_version: "test".to_owned(),
                        desktop_state: DesktopState::ServiceReady,
                        capabilities: Vec::new(),
                    },
                    AgentRequest::ExecStart { .. } => AgentResponse::ExecStarted {
                        stream_id: 1,
                        initial_window: 1024,
                    },
                    _ => AgentResponse::ExecExit {
                        stream_id: 2,
                        code: None,
                        signal: None,
                        timed_out: false,
                        truncated: false,
                    },
                };
                let reply = Frame::control(&RpcResponse { id, body })?;
                write_frame(&mut guest, &reply).await?;
            }
            Ok::<_, ProtocolError>(())
        });
        Ok(Box::new(host))
    }
}

#[tokio::test]
async fn the_end_of_another_command_does_not_confirm_a_timeout() -> TestResult {
    let host = Host::start().await?;
    let mut config = host.config.clone();
    config.state_dir = host.path("confused");
    let backends = Backends {
        linux_direct: Arc::new(FakeBackend::default()),
        qemu_uefi: Arc::new(QemuDesktopBackend::default()),
    };
    let manager = LeaseManager::open(config, backends, Arc::new(ConfusedGuest)).await?;
    let create = json!({"type": "create_lease", "owner": OWNER, "os": "linux",
        "boot": crate::support::boot(), "vcpus": 1, "memory_mib": 64, "ttl_secs": 600,
        "idle_timeout_secs": 300});
    let created = manager.handle(serde_json::from_value(create)?).await;
    let DaemonResponse::LeaseCreated { lease, .. } = created else {
        return Err(format!("unexpected response: {created:?}").into());
    };
    let request = exec(&lease, "sleep 30", json!({"timeout_secs": 1}));
    let finished = manager.handle(serde_json::from_value(request)?).await;
    let DaemonResponse::ExecFinished(result) = finished else {
        return Err(format!("unexpected response: {finished:?}").into());
    };
    assert_eq!(result.exit_code, GantryExitCode::Undetermined);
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
