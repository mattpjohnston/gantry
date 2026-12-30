use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use gantry_daemon::{load_template, verify_template};
use gantry_vm::{BootSpec, GantryExitCode, GuestOs, LeaseState, VmError};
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

const ROOTFS_SHA: &str = "b84f226b8b9f41131d31db0ad153a2f6787fc386b466b70e3c5414a3d8781405";
const ROOTFS_TAMPERED_SHA: &str =
    "782e631c06ccfaf24c5393b5ead20ace3132730f7c1622b05859e9ab516bdc31";
const VMLINUZ_SHA: &str = "42f083196bf0997a4f9c37295e311eb5012aa59e383c15b8ba466070af14cd8f";
const VMLINUZ_TAMPERED_SHA: &str =
    "cba0580b1c1ecd562b298f96f08cfb51e26e24543238d5346d5f79841547a7e8";
const INITRD_SHA: &str = "624440d5da7863dae160ded89728f18f353557a2e0f73ab137b7bd9272fde195";
const WIN_DISK_SHA: &str = "155faf2797f704d469cf4789d230da8bc5db14dcb5ec0b8f12fa756da3534e9b";
const WIN_NVRAM_SHA: &str = "8f30d93420b8934e5808252934ed121aaca0df263876a7ca511833e75ed79a5f";
const WIN_TPM_SHA: &str = "ec4528f27315791724e49ed08d26c23e79d74c58c030873d1d244c64fcfac9f2";
const WIN_INSTALLER_SHA: &str = "bcf4d36ca2739eed8a403e896b21c1c508e2a6961edea43c22c8303899b445ea";

fn linux_with_real_hashes(dir: &Path, uppercase_kernel: bool) -> TestResult<Value> {
    fs::create_dir_all(dir)?;
    for name in ["rootfs.raw", "vmlinuz", "initrd.img"] {
        fs::write(dir.join(name), name)?;
    }
    let vmlinuz_hex = if uppercase_kernel {
        VMLINUZ_SHA.to_ascii_uppercase()
    } else {
        VMLINUZ_SHA.to_owned()
    };
    let manifest = json!({
        "schema": "gantry.template/v1",
        "os": "linux",
        "boot": {"kind": "linux-direct", "kernel_path": "vmlinuz",
                 "initramfs_path": "initrd.img", "base_rootfs_path": "rootfs.raw"},
        "sha256": {
            "rootfs.raw": ROOTFS_SHA,
            "vmlinuz": vmlinuz_hex,
            "initrd.img": INITRD_SHA,
        },
    });
    fs::write(dir.join("manifest.json"), manifest.to_string())?;
    Ok(manifest)
}

#[test]
fn verify_template_hashes_linux_and_windows_files() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = fs::canonicalize(temp.path())?;
    linux_with_real_hashes(&root.join("linux"), true)?;
    let report = verify_template(&root, "linux")?;
    assert!(report.ok);
    assert_eq!(report.name, "linux");
    assert_eq!(report.dir, root.join("linux"));
    assert_eq!(report.os, GuestOs::Linux);
    assert_eq!(report.total_bytes, 27);
    assert_eq!(report.files.len(), 3);
    assert!(report.files.iter().all(|f| f.ok));
    assert_eq!(report.files[2].path, "vmlinuz");
    assert_eq!(report.files[2].expected_sha256, VMLINUZ_SHA);
    assert_eq!(report.files[2].actual_sha256, VMLINUZ_SHA);

    let win = root.join("win11");
    fs::create_dir_all(win.join("base-tpm/state"))?;
    for name in [
        "base.qcow2",
        "base-nvram.qcow2",
        "base-tpm/state/tpm2-00.permall",
        "windows-install-agent.ps1",
    ] {
        fs::write(win.join(name), name)?;
    }
    symlink("windows-install-agent.ps1", win.join("installer-link.ps1"))?;
    let manifest = json!({
        "schema": "gantry.template/v1",
        "os": "windows",
        "boot": {"kind": "qemu-uefi", "base_disk_path": "base.qcow2",
                 "base_nvram_path": "base-nvram.qcow2", "base_tpm_dir": "base-tpm/state",
                 "secure_boot": true},
        "installer_path": "windows-install-agent.ps1",
        "sha256": {
            "base.qcow2": WIN_DISK_SHA,
            "base-nvram.qcow2": WIN_NVRAM_SHA,
            "base-tpm/state/tpm2-00.permall": WIN_TPM_SHA,
            "windows-install-agent.ps1": WIN_INSTALLER_SHA,
            "installer-link.ps1": WIN_INSTALLER_SHA,
        },
    });
    fs::write(win.join("manifest.json"), manifest.to_string())?;
    let report = verify_template(&root, "win11")?;
    assert!(report.ok);
    assert_eq!(report.os, GuestOs::Windows);
    assert_eq!(report.files.len(), 5);
    assert!(report.files.iter().all(|f| f.ok));
    Ok(())
}

#[test]
fn verify_template_reports_all_mismatched_files() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let dir = root.join("t");
    linux_with_real_hashes(&dir, false)?;
    fs::write(dir.join("rootfs.raw"), "rootfs.raX")?;
    fs::write(dir.join("vmlinuz"), "vmlinuX")?;

    let report = verify_template(root, "t")?;
    assert!(!report.ok);
    assert_eq!(report.files.len(), 3);
    assert!(report.files[0].ok && report.files[0].path == "initrd.img");
    assert!(!report.files[1].ok && report.files[1].path == "rootfs.raw");
    assert_eq!(report.files[1].expected_sha256, ROOTFS_SHA);
    assert_eq!(report.files[1].actual_sha256, ROOTFS_TAMPERED_SHA);
    assert!(!report.files[2].ok && report.files[2].path == "vmlinuz");
    assert_eq!(report.files[2].expected_sha256, VMLINUZ_SHA);
    assert_eq!(report.files[2].actual_sha256, VMLINUZ_TAMPERED_SHA);
    Ok(())
}

#[test]
fn verify_and_load_reject_bad_non_boot_keys_missing_and_special_files() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let dir = root.join("t");
    let good = linux_with_real_hashes(&dir, false)?;
    fs::write(root.join("secret"), "host file")?;
    symlink(root.join("secret"), dir.join("escape"))?;
    fs::create_dir(dir.join("subdir"))?;

    let write_with_extra = |extra_key: &str| -> TestResult {
        let mut digests = good["sha256"].clone();
        digests[extra_key] = json!("d".repeat(64));
        let manifest = merge(good.clone(), json!({"sha256": digests}));
        fs::write(dir.join("manifest.json"), manifest.to_string())?;
        Ok(())
    };

    for bad_key in ["../secret", "./vmlinuz", "/etc/passwd", "bad\0key"] {
        write_with_extra(bad_key)?;
        assert!(
            matches!(
                load_template(root, "t", Path::new(OVMF)),
                Err(VmError::InvalidSpec(_))
            ),
            "load_template accepted {bad_key:?}"
        );
        assert!(
            matches!(verify_template(root, "t"), Err(VmError::InvalidSpec(_))),
            "verify_template accepted {bad_key:?}"
        );
    }

    for bad_target in ["missing.bin", "escape", "subdir"] {
        write_with_extra(bad_target)?;
        assert!(
            matches!(verify_template(root, "t"), Err(VmError::InvalidSpec(_))),
            "accepted {bad_target}"
        );
    }

    #[cfg(unix)]
    {
        let fifo = dir.join("pipe");
        let status = std::process::Command::new("mkfifo").arg(&fifo).status()?;
        assert!(status.success(), "mkfifo failed: {status}");
        write_with_extra("pipe")?;
        assert!(matches!(
            verify_template(root, "t"),
            Err(VmError::InvalidSpec(_))
        ));

        let is_root = std::process::Command::new("id")
            .arg("-u")
            .output()
            .is_ok_and(|out| out.status.success() && out.stdout.trim_ascii() == b"0");
        if !is_root {
            use std::os::unix::fs::PermissionsExt;
            fs::write(dir.join("manifest.json"), good.to_string())?;
            let kernel = dir.join("vmlinuz");
            let orig_mode = fs::metadata(&kernel)?.permissions().mode();
            fs::set_permissions(&kernel, fs::Permissions::from_mode(0o000))?;
            let result = verify_template(root, "t");
            fs::set_permissions(&kernel, fs::Permissions::from_mode(orig_mode))?;
            assert_io_context(result.map(|_| ()), "t", "vmlinuz")?;
        }
    }
    Ok(())
}

#[test]
fn verify_template_streams_files_larger_than_chunk_size() -> TestResult {
    const LARGE_SHA: &str = "febb198e5676ab1fb6d1c9f61f946e69bf2a9c0b8ae9fb22d052786df383858f";
    const LARGE_BYTES: usize = 150 * 1024;
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let dir = root.join("large");
    let mut manifest = linux_with_real_hashes(&dir, false)?;
    fs::write(dir.join("rootfs.raw"), vec![b'A'; LARGE_BYTES])?;
    manifest["sha256"]["rootfs.raw"] = json!(LARGE_SHA);
    fs::write(dir.join("manifest.json"), manifest.to_string())?;

    let report = verify_template(root, "large")?;
    assert!(report.ok);
    assert_eq!(report.total_bytes, LARGE_BYTES as u64 + 17);
    assert_eq!(report.files[1].path, "rootfs.raw");
    assert_eq!(report.files[1].bytes, LARGE_BYTES as u64);
    assert_eq!(report.files[1].actual_sha256, LARGE_SHA);
    Ok(())
}

#[cfg(unix)]
fn assert_io_context(result: Result<(), VmError>, name: &str, subject: &str) -> TestResult {
    let Err(VmError::Io { op, source }) = result else {
        return Err(format!("expected VmError::Io for {name}/{subject}, got {result:?}").into());
    };
    assert!(
        op.contains(name) && op.contains(subject),
        "expected template `{name}` and `{subject}` in `{op}`"
    );
    assert!(
        source.raw_os_error().is_some(),
        "expected raw OS errno to be preserved, got {source:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unreadable_manifest_and_tpm_dir_report_io_errors() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let is_root = std::process::Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|out| out.status.success() && out.stdout.trim_ascii() == b"0");
    if is_root {
        return Ok(());
    }
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let dir = root.join("t");
    linux_with_real_hashes(&dir, false)?;
    let manifest_path = dir.join("manifest.json");
    let orig_mode = fs::metadata(&manifest_path)?.permissions().mode();
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o000))?;
    let load_res = load_template(root, "t", Path::new(OVMF));
    let verify_res = verify_template(root, "t");
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(orig_mode))?;
    assert_io_context(load_res.map(|_| ()), "t", "manifest.json")?;
    assert_io_context(verify_res.map(|_| ()), "t", "manifest.json")?;

    let win = root.join("win");
    let tpm = win.join("base-tpm/state");
    fs::create_dir_all(&tpm)?;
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
        "boot": {"kind": "qemu-uefi", "base_disk_path": "base.qcow2",
                 "base_nvram_path": "base-nvram.qcow2", "base_tpm_dir": "base-tpm/state",
                 "secure_boot": true},
        "sha256": {
            "base.qcow2": WIN_DISK_SHA,
            "base-nvram.qcow2": WIN_NVRAM_SHA,
            "base-tpm/state/tpm2-00.permall": WIN_TPM_SHA,
        },
    });
    fs::write(win.join("manifest.json"), win_manifest.to_string())?;
    let orig_tpm_mode = fs::metadata(&tpm)?.permissions().mode();
    fs::set_permissions(&tpm, fs::Permissions::from_mode(0o000))?;
    let tpm_load = load_template(root, "win", Path::new(OVMF));
    let tpm_verify = verify_template(root, "win");
    fs::set_permissions(&tpm, fs::Permissions::from_mode(orig_tpm_mode))?;
    assert_io_context(tpm_load.map(|_| ()), "win", "base-tpm/state")?;
    assert_io_context(tpm_verify.map(|_| ()), "win", "base-tpm/state")?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn rejects_unix_domain_sockets_and_non_utf8_filenames() -> TestResult {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::net::UnixListener;

    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let dir = root.join("t");
    let good = linux_with_real_hashes(&dir, false)?;
    let _sock = UnixListener::bind(dir.join("sock"))?;

    let mut extra = good["sha256"].clone();
    extra["sock"] = json!("d".repeat(64));
    fs::write(
        dir.join("manifest.json"),
        merge(good.clone(), json!({"sha256": extra})).to_string(),
    )?;
    assert!(matches!(
        verify_template(root, "t"),
        Err(VmError::InvalidSpec(_))
    ));

    let mut sock_boot = good.clone();
    sock_boot["boot"]["kernel_path"] = json!("sock");
    sock_boot["sha256"]["sock"] = json!("d".repeat(64));
    fs::write(dir.join("manifest.json"), sock_boot.to_string())?;
    assert!(matches!(
        load_template(root, "t", Path::new(OVMF)),
        Err(VmError::InvalidSpec(_))
    ));
    assert!(matches!(
        verify_template(root, "t"),
        Err(VmError::InvalidSpec(_))
    ));

    let sock_dir = root.join("msock");
    fs::create_dir_all(&sock_dir)?;
    let _manifest_sock = UnixListener::bind(sock_dir.join("manifest.json"))?;
    assert!(matches!(
        load_template(root, "msock", Path::new(OVMF)),
        Err(VmError::InvalidSpec(_))
    ));
    assert!(matches!(
        verify_template(root, "msock"),
        Err(VmError::InvalidSpec(_))
    ));

    let win = root.join("win");
    let tpm = win.join("base-tpm/state");
    fs::create_dir_all(&tpm)?;
    for name in ["base.qcow2", "base-nvram.qcow2"] {
        fs::write(win.join(name), name)?;
    }
    fs::write(tpm.join("a\u{fffd}"), b"ok")?;
    fs::write(tpm.join(OsString::from_vec(vec![b'a', 0xff])), b"bad")?;
    let win_manifest = json!({
        "schema": "gantry.template/v1",
        "os": "windows",
        "boot": {"kind": "qemu-uefi", "base_disk_path": "base.qcow2",
                 "base_nvram_path": "base-nvram.qcow2", "base_tpm_dir": "base-tpm/state",
                 "secure_boot": true},
        "sha256": {
            "base.qcow2": WIN_DISK_SHA,
            "base-nvram.qcow2": WIN_NVRAM_SHA,
            "base-tpm/state/a\u{fffd}":
                "2689367b205c16ce32ed4200942b8b8b1e262dfc70d9bc9fbc77c49699a4f1df",
        },
    });
    fs::write(win.join("manifest.json"), win_manifest.to_string())?;
    for res in [
        load_template(root, "win", Path::new(OVMF)).map(|_| ()),
        verify_template(root, "win").map(|_| ()),
    ] {
        let Err(VmError::InvalidSpec(msg)) = res else {
            return Err(format!("expected InvalidSpec for non-UTF-8 file, got {res:?}").into());
        };
        assert!(msg.contains("non-UTF-8"), "{msg}");
    }
    Ok(())
}
