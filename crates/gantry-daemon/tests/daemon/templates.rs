use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use gantry_daemon::load_template;
use gantry_vm::{BootSpec, GantryExitCode, GuestOs, LeaseState};
use serde_json::{Value, json};

use crate::support::{Host, TestResult, merge, sh, spec};

const OVMF: &str = "/ovmf.fd";

/// A template in the layout of `prepare-linux-template.sh`.
fn linux(dir: &Path) -> TestResult<Value> {
    fs::create_dir_all(dir)?;
    for name in ["rootfs.raw", "vmlinuz", "initrd.img"] {
        fs::write(dir.join(name), name)?;
    }
    let manifest = json!({
        "schema": "gantry.template/v1",
        "os": "linux",
        "boot": {"kind": "linux-direct", "kernel_path": "vmlinuz",
                 "initramfs_path": "initrd.img", "base_rootfs_path": "rootfs.raw"},
        "sha256": {"rootfs.raw": "a".repeat(64), "vmlinuz": "b".repeat(64),
                   "initrd.img": "c".repeat(64)},
    });
    fs::write(dir.join("manifest.json"), manifest.to_string())?;
    Ok(manifest)
}

#[test]
fn manifests_of_both_prepare_scripts_load() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = fs::canonicalize(temp.path())?;
    linux(&root.join("ubuntu-26.04"))?;
    let template = load_template(&root, "ubuntu-26.04", Path::new(OVMF))?;
    assert_eq!(template.os, GuestOs::Linux);
    let expected = BootSpec::LinuxDirect {
        kernel_path: root.join("ubuntu-26.04/vmlinuz"),
        initramfs_path: Some(root.join("ubuntu-26.04/initrd.img")),
        base_rootfs_path: root.join("ubuntu-26.04/rootfs.raw"),
        extra_cmdline: String::new(),
    };
    assert_eq!(template.boot, expected);
    let (a, b, c) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
    let digest = format!("initrd.img=sha256:{c},rootfs.raw=sha256:{a},vmlinuz=sha256:{b}");
    assert_eq!(template.image_digest, digest);

    let win = root.join("win11");
    fs::create_dir_all(win.join("base-tpm/state"))?;
    for name in [
        "base.qcow2",
        "base-nvram.qcow2",
        "base-tpm/state/tpm2-00.permall",
    ] {
        fs::write(win.join(name), name)?;
    }
    let manifest = json!({
        "schema": "gantry.template/v1",
        "os": "windows",
        "boot": {"kind": "qemu-uefi", "base_disk_path": "base.qcow2",
                 "base_nvram_path": "base-nvram.qcow2", "base_tpm_dir": "base-tpm/state",
                 "secure_boot": true},
        "installer_path": "windows-install-agent.ps1",
        "sha256": {"base.qcow2": a, "base-nvram.qcow2": b, "base-tpm/state/tpm2-00.permall": c},
    });
    fs::write(win.join("manifest.json"), manifest.to_string())?;
    let expected = BootSpec::QemuUefi {
        base_disk_path: win.join("base.qcow2"),
        ovmf_code_path: OVMF.into(),
        base_nvram_path: win.join("base-nvram.qcow2"),
        base_tpm_dir: Some(win.join("base-tpm/state")),
        secure_boot: true,
        hyperv_enlightenments: true,
    };
    assert_eq!(
        load_template(&root, "win11", Path::new(OVMF))?.boot,
        expected
    );
    // The digest of one file does not vouch for another in the same directory.
    fs::write(win.join("base-tpm/state/extra"), "")?;
    let err = load_template(&root, "win11", Path::new(OVMF)).err();
    let message = err.ok_or("loaded a file without a digest")?.to_string();
    assert!(message.contains("base-tpm/state/extra has no"), "{message}");
    Ok(())
}

#[test]
fn templates_cannot_reach_outside_their_directory() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let dir = root.join("t");
    let good = linux(&dir)?;
    fs::write(root.join("secret"), "host file")?;
    symlink(root.join("secret"), dir.join("link"))?;
    symlink("vmlinuz", dir.join("inner"))?;
    let load = |name: &str| load_template(root, name, Path::new(OVMF));
    let with_kernel = |kernel: &str| -> TestResult<bool> {
        let boot = merge(good["boot"].clone(), json!({"kernel_path": kernel}));
        let mut digests = good["sha256"].clone();
        digests[kernel] = json!("d".repeat(64));
        let manifest = merge(good.clone(), json!({"boot": boot, "sha256": digests}));
        fs::write(dir.join("manifest.json"), manifest.to_string())?;
        Ok(load("t").is_ok())
    };
    assert!(with_kernel("vmlinuz")? && with_kernel("inner")?);
    let absolute = root.join("secret").display().to_string();
    for kernel in [
        "../secret",
        "link",
        "x/../../secret",
        "./vmlinuz",
        "",
        ".",
        "gone",
        &absolute,
    ] {
        assert!(!with_kernel(kernel)?, "accepted {kernel:?}");
    }
    for changes in [
        json!({"schema": "gantry.template/v2"}),
        json!({"sha256": {}}),
        json!({"sha256": {"rootfs.raw": "short"}}),
        json!({"boot": {"kind": "linux-direct"}}),
    ] {
        fs::write(
            dir.join("manifest.json"),
            merge(good.clone(), changes).to_string(),
        )?;
        assert!(load("t").is_err());
    }
    fs::write(dir.join("manifest.json"), good.to_string())?;
    assert!(load("t").is_ok());
    symlink("t", root.join("alias"))?;
    assert!(load("alias").is_err());
    fs::rename(dir.join("manifest.json"), root.join("elsewhere.json"))?;
    symlink(root.join("elsewhere.json"), dir.join("manifest.json"))?;
    assert!(load("t").is_err());
    let long = "t".repeat(65);
    for name in [
        "", ".", "..", "../t", "t/", "t/../t", ".t", "a..b", "t\0", "t t", "absent", &long,
    ] {
        assert!(load(name).is_err(), "accepted {name:?}");
    }
    Ok(())
}

/// The receipt describes the VM that ran, so a request for another one cannot use it.
#[tokio::test]
async fn a_keyed_lease_is_reused_only_with_the_same_image_and_network() -> TestResult {
    let host = Host::start().await?;
    let dir = host.config.templates_dir.join("base");
    let manifest = linux(&dir)?;
    let named = json!({"boot": null, "template": "base", "idempotency_key": "k"});
    let (lease, _) = host.create(named.clone()).await?;
    let host = host.restart().await?;
    let (receipt, _) = host.run(spec(json!([sh("true")]), named.clone())).await?;
    assert_eq!(receipt.lease_id, lease.lease_id);
    assert_eq!(receipt.host_observed.image_digest, lease.image_digest);
    assert!(lease.image_digest.is_some());
    assert_eq!(receipt.host_observed.egress_mode, "none");

    let mediated = json!({"network": {"mode": "mediated", "vsock_cid": 7, "services": []}});
    let explicit = json!({"boot": crate::support::boot(), "template": null});
    let refused = async |changes: Value| -> TestResult {
        let steps = json!([sh("true")]);
        let run = json!({"type": "run", "spec": spec(steps, merge(named.clone(), changes))});
        let err = host.refused(run).await?;
        assert_eq!(err.exit_code, GantryExitCode::Usage);
        assert!(err.message.contains("another os, size"), "{err}");
        Ok(())
    };
    refused(mediated).await?;
    refused(explicit).await?;
    // The template was rebuilt under the same name.
    let mut digests = manifest["sha256"].clone();
    digests["rootfs.raw"] = json!("e".repeat(64));
    let rebuilt = merge(manifest, json!({"sha256": digests}));
    fs::write(dir.join("manifest.json"), rebuilt.to_string())?;
    refused(json!({})).await?;
    assert_eq!(host.only_lease()?.state, LeaseState::Ready);

    // Boot files without a template have no digest, so only their paths tell them apart.
    let key = json!({"idempotency_key": "paths"});
    host.create(key.clone()).await?;
    let other = merge(crate::support::boot(), json!({"kernel_path": "/other"}));
    let run = spec(json!([sh("true")]), merge(key, json!({"boot": other})));
    let err = host.refused(json!({"type": "run", "spec": run})).await?;
    assert_eq!(err.exit_code, GantryExitCode::Usage);
    Ok(())
}

#[tokio::test]
async fn a_run_records_the_digest_of_its_template() -> TestResult {
    let host = Host::start().await?;
    linux(&host.config.templates_dir.join("base"))?;
    let named = json!({"boot": null, "template": "base"});
    let (receipt, _) = host.run(spec(json!([sh("true")]), named.clone())).await?;
    let digest = receipt.host_observed.image_digest.ok_or("no digest")?;
    assert!(digest.starts_with("initrd.img=sha256:cccc"), "{digest}");

    let windows = spec(json!([sh("true")]), merge(named, json!({"os": "windows"})));
    let err = host
        .refused(json!({"type": "run", "spec": windows}))
        .await?;
    assert_eq!(err.exit_code, GantryExitCode::Usage);
    Ok(())
}
