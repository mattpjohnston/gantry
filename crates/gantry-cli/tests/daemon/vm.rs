use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::support::{Host, TestResult, finish};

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
