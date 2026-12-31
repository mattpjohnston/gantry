use std::fs;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use gantry_daemon::{CedePauseStatus, DaemonRequest, DaemonResponse, read_message, write_message};
use gantry_vm::{GuestOs, LaunchMode, LeaseRecord, LeaseState, now_epoch_secs};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::oneshot;
use tokio::time::timeout;

use crate::support::{Host, TestResult, finish, gantry};

fn install_templates(host: &Host) -> TestResult {
    let linux = host.path("state/templates/linux");
    fs::create_dir_all(&linux)?;
    for name in ["rootfs.raw", "vmlinuz", "initrd.img"] {
        fs::write(linux.join(name), name)?;
    }
    let linux_manifest = json!({
        "schema": "gantry.template/v1",
        "os": "linux",
        "boot": {
            "kind": "linux-direct",
            "kernel_path": "vmlinuz",
            "initramfs_path": "initrd.img",
            "base_rootfs_path": "rootfs.raw"
        },
        "sha256": {
            "rootfs.raw": "a".repeat(64),
            "vmlinuz": "b".repeat(64),
            "initrd.img": "c".repeat(64)
        }
    });
    fs::write(linux.join("manifest.json"), linux_manifest.to_string())?;

    let win = host.path("state/templates/windows");
    fs::create_dir_all(win.join("base-tpm/state"))?;
    for name in [
        "base.qcow2",
        "base-nvram.qcow2",
        "base-tpm/state/tpm2-00.permall",
    ] {
        fs::write(win.join(name), name)?;
    }
    let win_manifest = json!({
        "schema": "gantry.template/v1",
        "os": "windows",
        "boot": {
            "kind": "qemu-uefi",
            "base_disk_path": "base.qcow2",
            "base_nvram_path": "base-nvram.qcow2",
            "base_tpm_dir": "base-tpm/state",
            "secure_boot": true
        },
        "installer_path": "windows-install-agent.ps1",
        "sha256": {
            "base.qcow2": "a".repeat(64),
            "base-nvram.qcow2": "b".repeat(64),
            "base-tpm/state/tpm2-00.permall": "c".repeat(64)
        }
    });
    fs::write(win.join("manifest.json"), win_manifest.to_string())?;
    Ok(())
}

/// Starts a local TCP listener that sends an SSH banner and echoes bytes back. When
/// `drop_first` is true, the first accepted connection closes immediately with zero bytes.
async fn fake_ssh(drop_first: bool) -> TestResult<(u16, Arc<AtomicUsize>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let accepts = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let n = seen.fetch_add(1, Ordering::Relaxed);
            if drop_first && n == 0 {
                drop(stream);
                continue;
            }
            tokio::spawn(async move {
                if stream.write_all(b"SSH-2.0-Fake\r\n").await.is_err() {
                    return;
                }
                let mut buf = [0u8; 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => {
                            if stream.write_all(&buf[..read]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    Ok((port, accepts))
}

#[tokio::test]
async fn vm_list_shows_both_vms_off_and_ready() -> TestResult {
    let host = Host::start().await?;
    install_templates(&host)?;
    let (port, _) = fake_ssh(false).await?;

    let off: Value = host.run("vm list --json").await?.exits(0).json()?;
    assert_eq!(off["vms"][0]["vm"], "linux-vm");
    assert_eq!(off["vms"][0]["state"], "off");
    assert_eq!(off["vms"][1]["vm"], "windows-vm");
    assert_eq!(off["vms"][1]["state"], "off");

    let human_off = host.run("vm list").await?.exits(0);
    assert!(human_off.stdout.contains("linux-vm"), "{human_off:?}");
    assert!(human_off.stdout.contains("windows-vm"), "{human_off:?}");

    host.run(&format!(
        "vm start linux --port {port} --vcpus 2 --memory-mib 512"
    ))
    .await?
    .exits(0);

    let on: Value = host.run("vm list --json").await?.exits(0).json()?;
    assert_eq!(on["vms"][0]["vm"], "linux-vm");
    assert_eq!(on["vms"][0]["state"], "ready");
    assert_eq!(on["vms"][0]["vcpus"], 2);
    assert_eq!(on["vms"][0]["memory_mib"], 512);
    assert_eq!(on["vms"][1]["vm"], "windows-vm");
    assert_eq!(on["vms"][1]["state"], "off");
    host.run("vm stop linux").await?.exits(0);
    host.run("daemon stop").await?.exits(0);
    host.stopped().await
}

#[tokio::test]
async fn vm_start_boots_retries_until_ssh_banner_and_reuses_active_lease() -> TestResult {
    let host = Host::start().await?;
    install_templates(&host)?;
    let (port, accepts) = fake_ssh(true).await?;

    let first: Value = host
        .run(&format!(
            "vm start linux-vm --port {port} --ssh-timeout-secs 15 --json"
        ))
        .await?
        .exits(0)
        .json()?;
    assert_eq!(first["vm"], "linux-vm");
    assert_eq!(first["created"], true);
    assert_eq!(first["ssh_ready"], true);
    assert!(
        accepts.load(Ordering::Relaxed) >= 2,
        "expected retry after empty first connection"
    );

    let second: Value = host
        .run(&format!(
            "vm start linux --port {port} --ssh-timeout-secs 15 --json"
        ))
        .await?
        .exits(0)
        .json()?;
    assert_eq!(second["created"], false);
    assert_eq!(second["lease_id"], first["lease_id"]);

    let human = host
        .run(&format!("vm start linux --port {port}"))
        .await?
        .exits(0);
    assert_eq!(human.stdout, "linux-vm is ready: ssh linux-vm\n");
    host.run("vm stop linux").await?.exits(0);
    host.run("daemon stop").await?.exits(0);
    host.stopped().await
}

#[tokio::test]
async fn vm_proxy_auto_starts_when_off_and_tunnels_bytes_both_ways() -> TestResult {
    let host = Host::start().await?;
    install_templates(&host)?;
    let (port, _) = fake_ssh(false).await?;

    let mut proxy = host.gantry([
        "vm",
        "proxy",
        "linux-vm",
        "--port",
        &port.to_string(),
        "--ssh-timeout-secs",
        "15",
    ]);
    let out = finish(&mut proxy, "ping-through-proxy\n").await?.exits(0);
    assert_eq!(out.stdout, "SSH-2.0-Fake\r\nping-through-proxy\n");

    let listed: Value = host.run("vm list --json").await?.exits(0).json()?;
    assert_eq!(listed["vms"][0]["state"], "ready");
    let first_lease = listed["vms"][0]["lease_id"].clone();

    // Reuse a custom-sized running VM via proxy without specifying size flags.
    host.run("vm reset linux").await?.exits(0);
    let custom: Value = host
        .run(&format!(
            "vm start linux --port {port} --vcpus 2 --memory-mib 256 --json"
        ))
        .await?
        .exits(0)
        .json()?;
    assert_ne!(custom["lease_id"], first_lease);
    let mut proxy2 = host.gantry(["vm", "proxy", "linux", "--port", &port.to_string()]);
    let out2 = finish(&mut proxy2, "custom-size-ok\n").await?.exits(0);
    assert_eq!(out2.stdout, "SSH-2.0-Fake\r\ncustom-size-ok\n");

    let listed2: Value = host.run("vm list --json").await?.exits(0).json()?;
    assert_eq!(listed2["vms"][0]["lease_id"], custom["lease_id"]);
    assert_eq!(listed2["vms"][0]["memory_mib"], 256);

    host.run("vm stop linux").await?.exits(0);
    host.run("daemon stop").await?.exits(0);
    host.stopped().await
}

#[tokio::test]
async fn vm_stop_and_reset_are_idempotent_and_destroy_leases() -> TestResult {
    let host = Host::start().await?;
    install_templates(&host)?;
    let (port, _) = fake_ssh(false).await?;

    let stopped_off: Value = host.run("vm stop linux --json").await?.exits(0).json()?;
    assert_eq!(stopped_off["was_running"], false);
    assert_eq!(stopped_off["destroyed_leases"], json!([]));

    let reset_off: Value = host.run("vm reset windows --json").await?.exits(0).json()?;
    assert_eq!(reset_off["action"], "reset");
    assert_eq!(reset_off["destroyed_leases"], json!([]));

    let started: Value = host
        .run(&format!("vm start windows --port {port} --json"))
        .await?
        .exits(0)
        .json()?;
    let lease_id = started["lease_id"].clone();

    let stopped: Value = host
        .run("vm stop windows-vm --json")
        .await?
        .exits(0)
        .json()?;
    assert_eq!(stopped["was_running"], true);
    assert_eq!(stopped["destroyed_leases"], json!([lease_id]));

    let started2: Value = host
        .run(&format!("vm start windows --port {port} --json"))
        .await?
        .exits(0)
        .json()?;
    let lease_id2 = started2["lease_id"].clone();
    let reset: Value = host.run("vm reset windows --json").await?.exits(0).json()?;
    assert_eq!(reset["destroyed_leases"], json!([lease_id2]));

    let human = host.run("vm reset windows").await?.exits(0);
    assert_eq!(human.stdout, "windows-vm is back to its clean base.\n");
    host.run("daemon stop").await?.exits(0);
    host.stopped().await
}

#[tokio::test]
async fn vm_screenshot_saves_png_and_errors_when_off() -> TestResult {
    let host = Host::start().await?;
    install_templates(&host)?;
    let (port, _) = fake_ssh(false).await?;
    let out_path = host.path("win.png");

    let off = host
        .run(&format!("vm screenshot windows {}", out_path.display()))
        .await?
        .exits(70);
    assert!(off.stderr.contains("is not running"), "{off:?}");

    host.run(&format!("vm start windows --port {port}"))
        .await?
        .exits(0);
    host.run(&format!(
        "vm screenshot windows {} --source guest",
        out_path.display()
    ))
    .await?
    .exits(0);
    assert_eq!(fs::read(&out_path)?, b"\x89PNG\r\n\x1a\nguest frame");

    host.run("vm stop windows").await?.exits(0);
    host.run("daemon stop").await?.exits(0);
    host.stopped().await
}

#[tokio::test]
async fn vm_invalid_name_exits_2() -> TestResult {
    let host = Host::start().await?;
    host.run("vm start macos").await?.exits(2);
    host.run("vm stop unknown --json").await?.exits(2);
    host.run("daemon stop").await?.exits(0);
    host.stopped().await
}

fn spawn_stand_in(
    socket: &std::path::Path,
    handler: impl Fn(DaemonRequest, tokio::net::UnixStream) + Send + Sync + 'static,
) -> TestResult {
    let listener = UnixListener::bind(socket)?;
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                if let Ok(req) = read_message(&mut stream, None).await {
                    handler(req, stream);
                }
            });
        }
    });
    Ok(())
}

fn sample_lease(id: &str, key: &str, state: LeaseState, now: u64) -> LeaseRecord {
    LeaseRecord {
        lease_id: id.to_owned(),
        owner: "gantry-vm".to_owned(),
        idempotency_key: Some(key.to_owned()),
        os: GuestOs::Linux,
        backend: "cloud-hypervisor".to_owned(),
        state,
        memory_mib: 4096,
        vcpus: 4,
        created_at_epoch_s: now,
        last_active_epoch_s: now,
        hard_deadline_epoch_s: now + 3600,
        idle_timeout_secs: 1800,
        keep_on_fail_secs: None,
        runtime_dir: format!("/var/tmp/fake/{id}").into(),
        pid: Some(1234),
        aux_pid: None,
        pid_start_ticks: Some(1),
        aux_pid_start_ticks: None,
        cede_job_id: None,
        launch_mode: LaunchMode::Direct,
        artifact_dir: None,
        revision: 1,
        superseded: false,
        instance_id: None,
        boot_id: None,
        retain_for_forensics: false,
        cleanup_artifacts_on_release: false,
        image_digest: None,
        egress_mode: Some("none".to_owned()),
        config_fingerprint: None,
        pause_total_ms_baseline: 0,
    }
}

/// Verifies guest EOF still exits promptly when a stand-in daemon never drains forwarded
/// stdin bytes, saturating the upload socket and `stdin` reader queue deterministically.
async fn assert_proxy_exits_under_backpressure() -> TestResult {
    let dir = tempfile::tempdir()?;
    let sock = dir.path().join("gantryd-bp.sock");
    let lease = sample_lease("l_bp", "vm:linux-vm", LeaseState::Ready, now_epoch_secs());
    let (forwarded_tx, forwarded_rx) = oneshot::channel::<()>();
    let (release_eof_tx, release_eof_rx) = oneshot::channel::<()>();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let gates = Arc::new(Mutex::new(Some((forwarded_tx, release_eof_rx, done_rx))));
    spawn_stand_in(&sock, move |req, mut stream| {
        let lease = lease.clone();
        let gates = Arc::clone(&gates);
        tokio::spawn(async move {
            match req {
                DaemonRequest::ListLeases { .. } => {
                    let _ = write_message(
                        &mut stream,
                        &DaemonResponse::Leases {
                            leases: vec![lease],
                        },
                    )
                    .await;
                }
                DaemonRequest::TcpForward { .. } => {
                    if write_message(&mut stream, &DaemonResponse::TcpForwardReady)
                        .await
                        .is_ok()
                        && stream
                            .write_all(b"SSH-2.0-Fake\r\nbackpressure-bye\n")
                            .await
                            .is_ok()
                        && stream.flush().await.is_ok()
                    {
                        let gate = gates.lock().unwrap_or_else(PoisonError::into_inner).take();
                        if let Some((forwarded_tx, release_eof_rx, done_rx)) = gate {
                            let _ = forwarded_tx.send(());
                            // Never read from `stream` so upload writes stall on full buffers.
                            let _ = release_eof_rx.await;
                            let _ = stream.shutdown().await;
                            let _ = done_rx.await;
                        }
                    }
                }
                _ => {}
            }
        });
    })?;

    let sock_str = sock.to_string_lossy();
    let mut bp_child = gantry(dir.path())
        .args(["vm", "proxy", "linux", "--socket", &sock_str])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    timeout(Duration::from_secs(5), forwarded_rx).await??;

    let mut stdin = bp_child.stdin.take().ok_or("missing backpressure stdin")?;
    let chunk = vec![b'x'; 64 * 1024];
    let mut chunks_written = 0usize;
    let mut saturated = false;
    for _ in 0..256 {
        match timeout(Duration::from_millis(500), stdin.write_all(&chunk)).await {
            Ok(Ok(())) => chunks_written += 1,
            Ok(Err(err)) => return Err(format!("unexpected stdin write error: {err}").into()),
            Err(_) => {
                saturated = true;
                break;
            }
        }
    }
    assert!(
        saturated && chunks_written >= 2,
        "expected deterministic backpressure after draining into proxy (saturated={saturated}, chunks_written={chunks_written})"
    );
    let _ = release_eof_tx.send(());
    // Keep `stdin` open until after `bp_child` exits on guest EOF.
    let bp_output = timeout(Duration::from_secs(3), bp_child.wait_with_output()).await??;
    drop(done_tx);
    drop(stdin);
    assert_eq!(bp_output.status.code(), Some(0));
    assert_eq!(bp_output.stderr, b"");
    assert_eq!(bp_output.stdout, b"SSH-2.0-Fake\r\nbackpressure-bye\n");
    Ok(())
}

#[tokio::test]
async fn vm_proxy_exits_promptly_on_guest_eof_with_open_stdin() -> TestResult {
    let host = Host::start().await?;
    install_templates(&host)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.write_all(b"SSH-2.0-Fake\r\nbye\n").await;
            let _ = stream.shutdown().await;
        }
    });

    let mut child = host
        .gantry(["vm", "proxy", "linux", "--port", &port.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // Keep stdin open across exit to verify the proxy never blocks runtime shutdown on stdin.
    let open_stdin = child.stdin.take();
    let output = timeout(Duration::from_secs(5), child.wait_with_output()).await??;
    drop(open_stdin);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stderr, b"");
    assert_eq!(output.stdout, b"SSH-2.0-Fake\r\nbye\n");

    assert_proxy_exits_under_backpressure().await?;

    host.run("vm stop linux").await?.exits(0);
    host.run("daemon stop").await?.exits(0);
    host.stopped().await
}

#[tokio::test]
async fn vm_proxy_reusing_lease_retries_until_ssh_banner_is_ready() -> TestResult {
    let host = Host::start().await?;
    install_templates(&host)?;
    let (ready_port, _) = fake_ssh(false).await?;
    let (flaky_port, accepts) = fake_ssh(true).await?;

    host.run(&format!("vm start linux --port {ready_port}"))
        .await?
        .exits(0);
    let mut proxy = host.gantry([
        "vm",
        "proxy",
        "linux",
        "--port",
        &flaky_port.to_string(),
        "--ssh-timeout-secs",
        "10",
    ]);
    let out = finish(&mut proxy, "reused-ok\n").await?.exits(0);
    assert_eq!(out.stdout, "SSH-2.0-Fake\r\nreused-ok\n");
    assert!(accepts.load(Ordering::Relaxed) >= 2);

    host.run("vm stop linux").await?.exits(0);
    host.run("daemon stop").await?.exits(0);
    host.stopped().await
}

fn spawn_deadline_stand_in(sock: &std::path::Path) -> TestResult {
    let lease = sample_lease("l_slow", "vm:linux-vm", LeaseState::Ready, now_epoch_secs());
    spawn_stand_in(sock, move |req, mut stream| {
        let lease = lease.clone();
        tokio::spawn(async move {
            match req {
                DaemonRequest::ListLeases { .. } => {
                    let _ = write_message(&mut stream, &DaemonResponse::Leases { leases: vec![] })
                        .await;
                }
                DaemonRequest::CreateLease { .. } => {
                    let _ = write_message(
                        &mut stream,
                        &DaemonResponse::LeaseCreated {
                            lease: Box::new(lease),
                            created: true,
                        },
                    )
                    .await;
                }
                DaemonRequest::TcpForward { guest_port, .. } if guest_port.get() == 2222 => {
                    tokio::time::sleep(Duration::from_millis(2500)).await;
                    let _ = write_message(&mut stream, &DaemonResponse::TcpForwardReady).await;
                }
                DaemonRequest::TcpForward { .. } => {
                    let _ = write_message(&mut stream, &DaemonResponse::ShuttingDown).await;
                }
                _ => {}
            }
        });
    })
}

#[tokio::test]
async fn vm_start_and_proxy_enforce_deadline_reject_overflow_and_preserve_exit_3() -> TestResult {
    let dir = tempfile::tempdir()?;
    let sock = dir.path().join("gantryd.sock");
    spawn_deadline_stand_in(&sock)?;

    let mut overflow_start = gantry(dir.path());
    overflow_start.args([
        "vm",
        "start",
        "linux",
        "--socket",
        &sock.to_string_lossy(),
        "--ssh-timeout-secs",
        "18446744073709551615",
    ]);
    finish(&mut overflow_start, "").await?.exits(2);

    let mut overflow_proxy = gantry(dir.path());
    overflow_proxy.args([
        "vm",
        "proxy",
        "linux",
        "--socket",
        &sock.to_string_lossy(),
        "--ssh-timeout-secs",
        "18446744073709551615",
    ]);
    finish(&mut overflow_proxy, "").await?.exits(2);

    let began = Instant::now();
    let mut timed = gantry(dir.path());
    timed.args([
        "vm",
        "start",
        "linux",
        "--socket",
        &sock.to_string_lossy(),
        "--port",
        "2222",
        "--ssh-timeout-secs",
        "1",
    ]);
    let timed_out = finish(&mut timed, "").await?.exits(124);
    assert!(
        began.elapsed() < Duration::from_millis(2000),
        "{:?}",
        began.elapsed()
    );
    assert!(
        timed_out.stderr.contains("gantry inspect") && !timed_out.stderr.contains("screenshot"),
        "{timed_out:?}"
    );

    let mut bad_proto = gantry(dir.path());
    bad_proto.args([
        "vm",
        "start",
        "linux",
        "--socket",
        &sock.to_string_lossy(),
        "--port",
        "2223",
        "--ssh-timeout-secs",
        "5",
    ]);
    finish(&mut bad_proto, "").await?.exits(3);

    let began_proxy = Instant::now();
    let mut timed_proxy = gantry(dir.path());
    timed_proxy.args([
        "vm",
        "proxy",
        "linux",
        "--socket",
        &sock.to_string_lossy(),
        "--port",
        "2222",
        "--ssh-timeout-secs",
        "1",
    ]);
    finish(&mut timed_proxy, "").await?.exits(124);
    assert!(
        began_proxy.elapsed() < Duration::from_millis(2000),
        "{:?}",
        began_proxy.elapsed()
    );
    Ok(())
}

#[tokio::test]
async fn vm_start_keeps_full_ssh_budget_after_slow_create() -> TestResult {
    let dir = tempfile::tempdir()?;
    let sock = dir.path().join("gantryd.sock");
    let now = now_epoch_secs();
    let lease = sample_lease("l_slow_create", "vm:linux-vm", LeaseState::Ready, now);
    spawn_stand_in(&sock, move |req, mut stream| {
        let lease = lease.clone();
        tokio::spawn(async move {
            match req {
                DaemonRequest::ListLeases { .. } => {
                    let _ = write_message(&mut stream, &DaemonResponse::Leases { leases: vec![] })
                        .await;
                }
                DaemonRequest::CreateLease { .. } => {
                    tokio::time::sleep(Duration::from_millis(1200)).await;
                    let _ = write_message(
                        &mut stream,
                        &DaemonResponse::LeaseCreated {
                            lease: Box::new(lease),
                            created: true,
                        },
                    )
                    .await;
                }
                DaemonRequest::TcpForward { .. } => {
                    if write_message(&mut stream, &DaemonResponse::TcpForwardReady)
                        .await
                        .is_ok()
                    {
                        let _ = stream.write_all(b"SSH-2.0-Fake\r\n").await;
                    }
                }
                _ => {}
            }
        });
    })?;

    let mut slow_start = gantry(dir.path());
    slow_start.args([
        "vm",
        "start",
        "linux",
        "--socket",
        &sock.to_string_lossy(),
        "--ssh-timeout-secs",
        "1",
    ]);
    finish(&mut slow_start, "").await?.exits(0);
    Ok(())
}

fn selection_leases(phase: usize, now: u64) -> Vec<LeaseRecord> {
    match phase {
        0 => {
            let mut old = sample_lease("l_old", "vm:linux-vm", LeaseState::Ready, now - 100);
            old.superseded = true;
            old.last_active_epoch_s = now - 2000;
            let new = sample_lease("l_new", "vm:linux-vm", LeaseState::Booting, now);
            vec![old, new]
        }
        1 => {
            let mut d = sample_lease("l_dest", "vm:linux-vm", LeaseState::Destroying, now);
            d.vcpus = 2;
            d.memory_mib = 256;
            vec![d]
        }
        _ => {
            let mut paused = sample_lease("l_paused", "vm:linux-vm", LeaseState::Ready, now);
            paused.last_active_epoch_s = now - 2000;
            paused.cede_job_id = Some("job-1".to_owned());
            vec![paused]
        }
    }
}

#[tokio::test]
async fn vm_selection_ignores_superseded_destroying_and_respects_cede_pause() -> TestResult {
    let dir = tempfile::tempdir()?;
    let sock = dir.path().join("gantryd.sock");
    let now = now_epoch_secs();
    let phase = Arc::new(AtomicUsize::new(0));
    let seen_create = Arc::new(tokio::sync::Mutex::new(None::<(u32, u32)>));
    let phase_h = Arc::clone(&phase);
    let seen_create_h = Arc::clone(&seen_create);

    spawn_stand_in(&sock, move |req, mut stream| {
        let phase_h = Arc::clone(&phase_h);
        let seen_create_h = Arc::clone(&seen_create_h);
        tokio::spawn(async move {
            match req {
                DaemonRequest::ListLeases { .. } => {
                    let leases = selection_leases(phase_h.load(Ordering::Relaxed), now);
                    let _ = write_message(&mut stream, &DaemonResponse::Leases { leases }).await;
                }
                DaemonRequest::InspectLease { lease_id, .. } => {
                    let mut paused = sample_lease(&lease_id, "vm:linux-vm", LeaseState::Ready, now);
                    paused.last_active_epoch_s = now - 2000;
                    paused.cede_job_id = Some("job-1".to_owned());
                    let _ = write_message(
                        &mut stream,
                        &DaemonResponse::Lease {
                            lease: Box::new(paused),
                            vm_state: None,
                            cede_pause: CedePauseStatus {
                                paused: true,
                                pause_count: 1,
                                pause_total_ms: 5000,
                            },
                        },
                    )
                    .await;
                }
                DaemonRequest::CreateLease {
                    vcpus, memory_mib, ..
                } => {
                    *seen_create_h.lock().await = Some((vcpus.get(), memory_mib.get()));
                    let _ = write_message(
                        &mut stream,
                        &DaemonResponse::LeaseCreated {
                            lease: Box::new(sample_lease(
                                "l_fresh",
                                "vm:linux-vm",
                                LeaseState::Ready,
                                now,
                            )),
                            created: true,
                        },
                    )
                    .await;
                }
                DaemonRequest::TcpForward { .. } => {
                    let _ = write_message(&mut stream, &DaemonResponse::ShuttingDown).await;
                }
                _ => {}
            }
        });
    })?;

    let mut list0 = gantry(dir.path());
    list0.args(["vm", "list", "--socket", &sock.to_string_lossy(), "--json"]);
    let out0: Value = finish(&mut list0, "").await?.exits(0).json()?;
    assert_eq!(out0["vms"][0]["state"], "booting");
    assert_eq!(out0["vms"][0]["lease_id"], "l_new");

    phase.store(1, Ordering::Relaxed);
    let mut list1 = gantry(dir.path());
    list1.args(["vm", "list", "--socket", &sock.to_string_lossy(), "--json"]);
    let out1: Value = finish(&mut list1, "").await?.exits(0).json()?;
    assert_eq!(out1["vms"][0]["state"], "off");

    let mut start1 = gantry(dir.path());
    start1.args(["vm", "start", "linux", "--socket", &sock.to_string_lossy()]);
    finish(&mut start1, "").await?.exits(3);
    assert_eq!(*seen_create.lock().await, Some((4, 4096)));

    phase.store(2, Ordering::Relaxed);
    let mut list2 = gantry(dir.path());
    list2.args(["vm", "list", "--socket", &sock.to_string_lossy(), "--json"]);
    let out2: Value = finish(&mut list2, "").await?.exits(0).json()?;
    assert_eq!(out2["vms"][0]["state"], "ready");
    assert_eq!(out2["vms"][0]["lease_id"], "l_paused");
    Ok(())
}

struct SshdGuard(std::process::Child);

impl Drop for SshdGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn find_sshd() -> Option<std::path::PathBuf> {
    ["/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd"]
        .into_iter()
        .map(std::path::PathBuf::from)
        .find(|cand| cand.is_file())
}

async fn start_real_sshd(
    sshd_bin: &std::path::Path,
    dir: &std::path::Path,
    host_key: &std::path::Path,
    authorized_keys: &std::path::Path,
    port: u16,
) -> TestResult<SshdGuard> {
    let cfg = dir.join(format!("sshd-{port}.conf"));
    fs::write(
        &cfg,
        format!(
            "AddressFamily inet\n\
             ListenAddress 127.0.0.1\n\
             Port {port}\n\
             HostKey {}\n\
             PidFile none\n\
             AuthorizedKeysFile {}\n\
             StrictModes no\n\
             UsePAM no\n\
             PasswordAuthentication no\n\
             KbdInteractiveAuthentication no\n\
             PubkeyAuthentication yes\n\
             AllowTcpForwarding no\n\
             AllowAgentForwarding no\n\
             AllowStreamLocalForwarding no\n\
             DisableForwarding yes\n\
             X11Forwarding no\n\
             GatewayPorts no\n\
             PermitTunnel no\n",
            host_key.display(),
            authorized_keys.display()
        ),
    )?;
    let err_log = dir.join(format!("sshd-{port}.err"));
    let err_file = fs::File::create(&err_log)?;
    let child = std::process::Command::new(sshd_bin)
        .args(["-D", "-e", "-f"])
        .arg(&cfg)
        .stderr(Stdio::from(err_file))
        .spawn()?;
    let mut guard = SshdGuard(child);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return Ok(guard);
        }
        if let Some(status) = guard.0.try_wait()? {
            let stderr = fs::read_to_string(&err_log).unwrap_or_default();
            return Err(format!("sshd on port {port} exited with {status}: {stderr}").into());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let stderr = fs::read_to_string(&err_log).unwrap_or_default();
    Err(format!("sshd on port {port} did not become ready: {stderr}").into())
}

fn free_loopback_port() -> TestResult<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

fn keygen_ed25519(path: &std::path::Path) -> TestResult {
    let status = std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(path)
        .status()?;
    assert!(status.success(), "ssh-keygen failed for {}", path.display());
    Ok(())
}

async fn ssh_exec(
    cfg: &std::path::Path,
    port: u16,
    command: &str,
) -> TestResult<std::process::Output> {
    let fut = tokio::process::Command::new("ssh")
        .args(["-F"])
        .arg(cfg)
        .args([
            "-p",
            &port.to_string(),
            "-o",
            "BatchMode=yes",
            "linux-vm",
            command,
        ])
        .stdin(Stdio::null())
        .env_remove("GANTRY_STATE_DIR")
        .env_remove("GANTRY_SOCKET")
        .kill_on_drop(true)
        .output();
    Ok(timeout(Duration::from_secs(15), fut).await??)
}

struct SshTestFixtures {
    client_key: std::path::PathBuf,
    k1: std::path::PathBuf,
    k2: std::path::PathBuf,
    k_rogue: std::path::PathBuf,
    auth_keys: std::path::PathBuf,
    k1_body: String,
    k2_body: String,
    revoked_line: String,
    ca_line: String,
}

fn ssh_e2e_sshd_bin() -> Option<std::path::PathBuf> {
    let Some(sshd_bin) = find_sshd() else {
        eprintln!(
            "SKIPPED vm_ssh_config_and_proxy_rotate_host_keys_across_disposable_leases: \
             sshd not found"
        );
        return None;
    };
    let has_ssh = std::process::Command::new("ssh")
        .arg("-V")
        .output()
        .is_ok_and(|out| out.status.success());
    let has_keygen = std::process::Command::new("ssh-keygen")
        .arg("-?")
        .output()
        .is_ok();
    if !has_ssh || !has_keygen || !std::path::Path::new("/run/sshd").is_dir() {
        eprintln!(
            "SKIPPED vm_ssh_config_and_proxy_rotate_host_keys_across_disposable_leases: \
             missing ssh/ssh-keygen or /run/sshd"
        );
        return None;
    }
    Some(sshd_bin)
}

fn prepare_ssh_test_fixtures(dir: &std::path::Path) -> TestResult<SshTestFixtures> {
    let (client_key, k1, k2, k_rogue) = (
        dir.join("client_ed25519"),
        dir.join("host_k1"),
        dir.join("host_k2"),
        dir.join("host_rogue"),
    );
    for key in [&client_key, &k1, &k2, &k_rogue] {
        keygen_ed25519(key)?;
    }
    let auth_keys = dir.join("authorized_keys");
    fs::copy(client_key.with_extension("pub"), &auth_keys)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&auth_keys, fs::Permissions::from_mode(0o600))?;
    }
    let pubkey_body = |path: &std::path::Path| -> TestResult<String> {
        Ok(fs::read_to_string(path.with_extension("pub"))?
            .split_whitespace()
            .nth(1)
            .ok_or("missing pubkey body")?
            .to_owned())
    };
    let dummy_body = pubkey_body(&client_key)?;
    Ok(SshTestFixtures {
        k1_body: pubkey_body(&k1)?,
        k2_body: pubkey_body(&k2)?,
        revoked_line: format!("@revoked linux-vm ssh-ed25519 {dummy_body}"),
        ca_line: format!("@cert-authority linux-vm ssh-ed25519 {dummy_body}"),
        client_key,
        k1,
        k2,
        k_rogue,
        auth_keys,
    })
}

fn assert_known_hosts_state(
    known_hosts: &std::path::Path,
    fx: &SshTestFixtures,
    expected: &str,
    forbidden: Option<&str>,
) -> TestResult {
    let text = fs::read_to_string(known_hosts)?;
    let lines: Vec<&str> = text.lines().collect();
    let expected_line = format!("linux-vm ssh-ed25519 {expected}");
    assert!(
        lines.len() == 4
            && lines.contains(&expected_line.as_str())
            && forbidden.is_none_or(|old| !text.contains(old))
            && lines.contains(&"windows-vm ssh-ed25519 AAAA-preserve-me")
            && lines.contains(&fx.revoked_line.as_str())
            && lines.contains(&fx.ca_line.as_str()),
        "{text}"
    );
    Ok(())
}

#[tokio::test]
async fn vm_ssh_config_and_proxy_rotate_host_keys_across_disposable_leases() -> TestResult {
    let Some(sshd_bin) = ssh_e2e_sshd_bin() else {
        return Ok(());
    };
    let host = Host::start().await?;
    install_templates(&host)?;
    let dir = host.path("ssh-e2e");
    fs::create_dir_all(&dir)?;

    let bad_kh = host
        .run("vm proxy linux --known-hosts ~other/hosts")
        .await?
        .exits(2);
    assert!(
        bad_kh.stderr.contains("invalid path for --known-hosts"),
        "{bad_kh:?}"
    );
    assert_eq!(
        host.run("vm list --json").await?.exits(0).json::<Value>()?["vms"][0]["state"],
        "off"
    );

    let fx = prepare_ssh_test_fixtures(&dir)?;
    let user = String::from_utf8(std::process::Command::new("id").arg("-un").output()?.stdout)?
        .trim()
        .to_owned();
    let known_hosts = dir.join("known_hosts");
    fs::write(
        &known_hosts,
        format!(
            "windows-vm ssh-ed25519 AAAA-preserve-me\n{}\n{}\n",
            fx.revoked_line, fx.ca_line
        ),
    )?;
    let mut generate = gantry(dir.as_path());
    generate
        .args([
            "vm",
            "ssh-config",
            "linux",
            "--user",
            &user,
            "--identity-file",
        ])
        .arg(&fx.client_key)
        .arg("--known-hosts")
        .arg(&known_hosts)
        .args(["--proxy-bin", env!("CARGO_BIN_EXE_gantry"), "--state-dir"])
        .arg(host.path("state"));
    let cfg_path = dir.join("ssh_config");
    fs::write(&cfg_path, finish(&mut generate, "").await?.exits(0).stdout)?;

    let p1 = free_loopback_port()?;
    let sshd1 = start_real_sshd(&sshd_bin, &dir, &fx.k1, &fx.auth_keys, p1).await?;
    let first_out = ssh_exec(&cfg_path, p1, "echo lease1-a").await?;
    assert!(
        first_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&first_out.stderr)
    );
    assert_eq!(String::from_utf8(first_out.stdout)?.trim(), "lease1-a");
    assert_known_hosts_state(&known_hosts, &fx, &fx.k1_body, None)?;
    let repeat_out = ssh_exec(&cfg_path, p1, "echo lease1-b").await?;
    assert!(repeat_out.status.success());
    assert_eq!(String::from_utf8(repeat_out.stdout)?.trim(), "lease1-b");

    drop(sshd1);
    let rogue = start_real_sshd(&sshd_bin, &dir, &fx.k_rogue, &fx.auth_keys, p1).await?;
    let tampered = ssh_exec(&cfg_path, p1, "echo tamper").await?;
    let tampered_err = String::from_utf8_lossy(&tampered.stderr);
    assert!(!tampered.status.success(), "expected host key mismatch");
    assert!(
        tampered_err.contains("REMOTE HOST IDENTIFICATION HAS CHANGED")
            || tampered_err.contains("Host key verification failed"),
        "{tampered_err}"
    );
    drop(rogue);

    host.run("vm stop linux").await?.exits(0);
    let p2 = free_loopback_port()?;
    let _sshd2 = start_real_sshd(&sshd_bin, &dir, &fx.k2, &fx.auth_keys, p2).await?;
    let next_out = ssh_exec(&cfg_path, p2, "echo lease2-ok").await?;
    assert!(
        next_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&next_out.stderr)
    );
    assert_eq!(String::from_utf8(next_out.stdout)?.trim(), "lease2-ok");
    assert_known_hosts_state(&known_hosts, &fx, &fx.k2_body, Some(&fx.k1_body))?;

    host.run("vm stop linux").await?.exits(0);
    host.run("daemon stop").await?.exits(0);
    host.stopped().await
}
