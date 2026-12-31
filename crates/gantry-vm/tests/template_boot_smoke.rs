#![cfg(target_os = "linux")]
//! Self-contained template boot smoke tests for Cloud Hypervisor and QEMU UEFI backends.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use gantry_vm::{
    AdmissionWrapper, BootSpec, ClonePolicy, CloudHypervisorBackend, DisplaySpec, GuestOs,
    GuestWorkload, NetworkSpec, QemuDesktopBackend, VmBackend, VmRuntimeState, VmSpec,
    WorkspaceOptions, compute_host_diff, extract_workspace_confined, pack_workspace_tar,
};
use serde_json::{Value, json};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// Synthetic 1x1 PNG bytes written by the fake QEMU QMP `screendump` handler.
const SYNTHETIC_PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde";

const FAKE_CLOUD_HYPERVISOR: &str = r#"#!/usr/bin/env python3
import json, os, signal, socket, sys

signal.alarm(30)
here = os.path.dirname(os.path.abspath(sys.argv[0]))
at = lambda name: os.path.join(here, name)

def on_term(*_):
    os._exit(0)

signal.signal(signal.SIGTERM, on_term)

with open(at("expected.json")) as f:
    expected = json.load(f)

sock_path = sys.argv[sys.argv.index("--api-socket") + 1]
server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(sock_path)
server.listen(4)
created = False

def validate_create(payload):
    disks = payload.get("disks") or []
    if len(disks) != 1:
        return f"expected 1 disk, got {len(disks)}"
    disk = disks[0]
    if disk.get("image_type") != "Raw":
        return f"expected Raw image_type, got {disk.get('image_type')!r}"
    if disk.get("path") != expected["cloned_rootfs"]:
        return f"unexpected disk path {disk.get('path')!r}"
    if disk.get("path") == expected["base_rootfs"]:
        return "disk path must not point directly at base template rootfs"
    boot_payload = payload.get("payload") or {}
    if boot_payload.get("kernel") != expected["kernel"]:
        return f"unexpected kernel {boot_payload.get('kernel')!r}"
    if boot_payload.get("initramfs") != expected["initramfs"]:
        return f"unexpected initramfs {boot_payload.get('initramfs')!r}"
    if "net" in payload:
        return f"expected net omitted for NetworkSpec::None, got {payload['net']!r}"
    vsock = payload.get("vsock") or {}
    if vsock.get("socket") != expected["vsock_socket"]:
        return f"unexpected vsock socket {vsock.get('socket')!r}"
    return None

while True:
    conn, _ = server.accept()
    stream = conn.makefile("rb")
    try:
        request_line = stream.readline().decode("utf-8", errors="replace").strip()
        if not request_line:
            continue
        size = 0
        while True:
            header = stream.readline()
            if not header or header in (b"\r\n", b"\n"):
                break
            lower = header.strip().lower()
            if lower.startswith(b"content-length:"):
                size = int(lower.split(b":", 1)[1].strip())
        body = stream.read(size) if size > 0 else b""
        parts = request_line.split()
        target = parts[1] if len(parts) >= 2 else ""
        with open(at("requests.log"), "a") as log:
            log.write(f"{request_line}\n")

        if target == "/api/v1/vm.create":
            payload = json.loads(body.decode("utf-8"))
            with open(at("vm-create.json"), "w") as out:
                json.dump(payload, out)
            problem = validate_create(payload)
            if problem is not None:
                msg = problem.encode("utf-8")
                conn.sendall(
                    f"HTTP/1.1 400 Bad Request\r\nContent-Length: {len(msg)}\r\n\r\n".encode()
                    + msg
                )
            else:
                created = True
                conn.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
        elif target == "/api/v1/vm.boot":
            if not created:
                msg = b"vm.boot before vm.create"
                conn.sendall(
                    f"HTTP/1.1 409 Conflict\r\nContent-Length: {len(msg)}\r\n\r\n".encode()
                    + msg
                )
            else:
                conn.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
        elif target == "/api/v1/vm.shutdown":
            conn.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            conn.shutdown(socket.SHUT_WR)
            conn.settimeout(2.0)
            try:
                stream.read(1)
            except OSError:
                pass
            stream.close()
            conn.close()
            os._exit(0)
        else:
            conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
    except OSError:
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass
        try:
            conn.close()
        except OSError:
            pass
"#;

const FAKE_QEMU_IMG: &str = r#"#!/usr/bin/env python3
import sys

if len(sys.argv) < 8 or sys.argv[1] != "create" or "-b" not in sys.argv:
    sys.stderr.write(f"unexpected qemu-img args: {sys.argv[1:]}\n")
    sys.exit(2)

overlay_path = sys.argv[-1]
with open(overlay_path, "wb") as f:
    f.write(b"synthetic-qcow2-overlay")
"#;

const FAKE_SWTPM: &str = r#"#!/usr/bin/env python3
import os, re, signal, socket, sys

signal.alarm(30)

def on_term(*_):
    os._exit(0)

signal.signal(signal.SIGTERM, on_term)

joined = " ".join(sys.argv[1:])
tpm_dir = re.search(r"dir=([^, ]+)", joined).group(1)
sock_path = re.search(r"path=([^, ]+)", joined).group(1)

if not os.path.isfile(os.path.join(tpm_dir, "tpm2-00.permall")):
    sys.stderr.write(f"missing tpm2-00.permall in {tpm_dir}\n")
    sys.exit(2)

server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(sock_path)
server.listen(4)
while True:
    conn, _ = server.accept()
    conn.close()
"#;

const FAKE_QEMU_QMP: &str = r#"#!/usr/bin/env python3
import json, os, re, signal, socket, sys

signal.alarm(30)
here = os.path.dirname(os.path.abspath(sys.argv[0]))
at = lambda name: os.path.join(here, name)

def on_term(*_):
    os._exit(0)

signal.signal(signal.SIGTERM, on_term)

with open(at("qemu-argv-seen.json"), "w") as out:
    json.dump(sys.argv[1:], out)

sock_path = re.search(r"unix:([^,]+)", " ".join(sys.argv[1:])).group(1)
png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"

server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(sock_path)
server.listen(4)

while True:
    conn, _ = server.accept()
    stream = conn.makefile("rb")
    try:
        conn.sendall(b'{"QMP": {"version": {"qemu": {"major": 9, "minor": 0, "micro": 0}}, "capabilities": []}}\r\n')
        for raw_line in stream:
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            msg = json.loads(line)
            cmd = msg.get("execute")
            if cmd == "qmp_capabilities":
                conn.sendall(b'{"return": {}}\r\n')
            elif cmd == "screendump":
                args = msg.get("arguments") or {}
                if args.get("format") != "png" or not args.get("filename"):
                    conn.sendall(b'{"error": {"class": "GenericError", "desc": "expected png screendump"}}\r\n')
                else:
                    with open(args["filename"], "wb") as shot:
                        shot.write(png_bytes)
                    conn.sendall(b'{"return": {}}\r\n')
            elif cmd in ("system_powerdown", "quit"):
                conn.sendall(b'{"return": {}}\r\n')
                conn.shutdown(socket.SHUT_WR)
                conn.settimeout(2.0)
                try:
                    stream.read(1)
                except OSError:
                    pass
                stream.close()
                conn.close()
                os._exit(0)
            else:
                conn.sendall(b'{"error": {"class": "CommandNotFound", "desc": "unknown command"}}\r\n')
    except OSError:
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass
        try:
            conn.close()
        except OSError:
            pass
"#;

#[derive(Debug)]
struct LinuxTemplateFixture {
    kernel_path: PathBuf,
    initramfs_path: PathBuf,
    base_rootfs_path: PathBuf,
    extra_cmdline: String,
    rootfs_bytes: Vec<u8>,
    source_snapshots: Vec<(PathBuf, Vec<u8>)>,
}

#[derive(Debug)]
struct QemuTemplateFixture {
    base_disk_path: PathBuf,
    base_nvram_path: PathBuf,
    base_tpm_dir: PathBuf,
    ovmf_code_path: PathBuf,
    source_snapshots: Vec<(PathBuf, Vec<u8>)>,
}

fn install_script(dir: &Path, name: &str, script: &str) -> TestResult<PathBuf> {
    let source = dir.join(format!(".{name}.src"));
    let path = dir.join(name);
    fs::write(&source, script)?;
    fs::set_permissions(&source, fs::Permissions::from_mode(0o755))?;
    // Copy into place via a child process so no open writable fd can trigger ETXTBSY.
    let status = Command::new("cp").arg(&source).arg(&path).status()?;
    assert!(status.success(), "cp failed installing {name}");
    fs::remove_file(&source)?;
    Ok(path)
}

fn write_linux_template(template_dir: &Path) -> TestResult<LinuxTemplateFixture> {
    fs::create_dir_all(template_dir)?;
    let kernel_bytes = b"synthetic-vmlinuz-payload".to_vec();
    let initrd_bytes = b"synthetic-initrd-payload".to_vec();
    let rootfs_bytes = b"synthetic-raw-rootfs-payload".to_vec();
    fs::write(template_dir.join("vmlinuz"), &kernel_bytes)?;
    fs::write(template_dir.join("initrd.img"), &initrd_bytes)?;
    fs::write(template_dir.join("rootfs.raw"), &rootfs_bytes)?;

    let manifest_value = json!({
        "schema": "gantry.template/v1",
        "os": "linux",
        "boot": {
            "kind": "linux-direct",
            "kernel_path": "vmlinuz",
            "initramfs_path": "initrd.img",
            "base_rootfs_path": "rootfs.raw",
            "extra_cmdline": "gantry.smoke=1",
        },
        "sha256": {
            "vmlinuz": "0000000000000000000000000000000000000000000000000000000000000001",
            "initrd.img": "0000000000000000000000000000000000000000000000000000000000000002",
            "rootfs.raw": "0000000000000000000000000000000000000000000000000000000000000003",
        },
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest_value)?;
    let manifest_path = template_dir.join("manifest.json");
    fs::write(&manifest_path, &manifest_bytes)?;

    let parsed: Value = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    assert_eq!(parsed["schema"], "gantry.template/v1");
    let kernel_path = template_dir.join(
        parsed["boot"]["kernel_path"]
            .as_str()
            .ok_or("missing kernel_path")?,
    );
    let initramfs_path = template_dir.join(
        parsed["boot"]["initramfs_path"]
            .as_str()
            .ok_or("missing initramfs_path")?,
    );
    let base_rootfs_path = template_dir.join(
        parsed["boot"]["base_rootfs_path"]
            .as_str()
            .ok_or("missing base_rootfs_path")?,
    );
    let extra_cmdline = parsed["boot"]["extra_cmdline"]
        .as_str()
        .ok_or("missing extra_cmdline")?
        .to_owned();

    let source_snapshots = vec![
        (kernel_path.clone(), kernel_bytes),
        (initramfs_path.clone(), initrd_bytes),
        (base_rootfs_path.clone(), rootfs_bytes.clone()),
        (manifest_path, manifest_bytes),
    ];
    Ok(LinuxTemplateFixture {
        kernel_path,
        initramfs_path,
        base_rootfs_path,
        extra_cmdline,
        rootfs_bytes,
        source_snapshots,
    })
}

fn write_qemu_template(template_dir: &Path) -> TestResult<QemuTemplateFixture> {
    let base_tpm_dir = template_dir.join("base-tpm");
    fs::create_dir_all(&base_tpm_dir)?;

    let disk_bytes = b"synthetic-windows-base-qcow2".to_vec();
    let nvram_bytes = b"synthetic-windows-nvram-qcow2".to_vec();
    let tpm_bytes = b"synthetic-tpm2-permall-state".to_vec();
    let ovmf_bytes = b"synthetic-ovmf-code-firmware".to_vec();

    let base_disk_path = template_dir.join("base.qcow2");
    let base_nvram_path = template_dir.join("base-nvram.qcow2");
    let tpm_file_path = base_tpm_dir.join("tpm2-00.permall");
    let ovmf_code_path = template_dir.join("ovmf_code.fd");

    fs::write(&base_disk_path, &disk_bytes)?;
    fs::write(&base_nvram_path, &nvram_bytes)?;
    fs::write(&tpm_file_path, &tpm_bytes)?;
    fs::write(&ovmf_code_path, &ovmf_bytes)?;

    let source_snapshots = vec![
        (base_disk_path.clone(), disk_bytes),
        (base_nvram_path.clone(), nvram_bytes),
        (tpm_file_path, tpm_bytes),
        (ovmf_code_path.clone(), ovmf_bytes),
    ];
    Ok(QemuTemplateFixture {
        base_disk_path,
        base_nvram_path,
        base_tpm_dir,
        ovmf_code_path,
        source_snapshots,
    })
}

fn exercise_workspace_round_trip(base_dir: &Path) -> TestResult {
    let source_workspace = base_dir.join("ws-in");
    let exported_workspace = base_dir.join("ws-out");
    fs::create_dir_all(source_workspace.join("src"))?;
    fs::create_dir_all(source_workspace.join("scripts"))?;
    fs::create_dir_all(source_workspace.join(".git"))?;
    fs::create_dir_all(&exported_workspace)?;
    fs::write(
        source_workspace.join("src/lib.rs"),
        "pub fn answer() -> u32 { 41 }\n",
    )?;
    fs::write(
        source_workspace.join("scripts/run.sh"),
        "#!/bin/sh\necho smoke\n",
    )?;
    fs::set_permissions(
        source_workspace.join("scripts/run.sh"),
        fs::Permissions::from_mode(0o644),
    )?;
    fs::write(source_workspace.join(".git/HEAD"), "ref: refs/heads/main\n")?;

    let opts = WorkspaceOptions::default();
    let archive = pack_workspace_tar(&source_workspace, opts)?;
    extract_workspace_confined(&archive, &exported_workspace, opts)?;
    assert!(!exported_workspace.join(".git").exists());
    assert_eq!(
        compute_host_diff(&source_workspace, &exported_workspace, opts)?,
        ""
    );

    fs::write(
        exported_workspace.join("src/lib.rs"),
        "pub fn answer() -> u32 { 42 }\n",
    )?;
    fs::write(exported_workspace.join("notes.txt"), "added in guest\n")?;
    fs::set_permissions(
        exported_workspace.join("scripts/run.sh"),
        fs::Permissions::from_mode(0o755),
    )?;
    let diff = compute_host_diff(&source_workspace, &exported_workspace, opts)?;
    assert!(diff.contains("-pub fn answer() -> u32 { 41 }"), "{diff}");
    assert!(diff.contains("+pub fn answer() -> u32 { 42 }"), "{diff}");
    assert!(diff.contains("new file mode 100644"), "{diff}");
    assert!(diff.contains("old mode 100644\nnew mode 100755"), "{diff}");
    assert!(!diff.contains(".git"), "{diff}");
    Ok(())
}

fn assert_unchanged(snapshots: &[(PathBuf, Vec<u8>)]) -> TestResult {
    for (path, expected_bytes) in snapshots {
        assert_eq!(
            fs::read(path)?,
            *expected_bytes,
            "template source file {} was modified",
            path.display()
        );
    }
    Ok(())
}

#[tokio::test]
async fn linux_template_boot_workspace_and_clean_destroy_smoke() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let template = write_linux_template(&tmp.path().join("templates/linux-smoke"))?;
    let bin_dir = tmp.path().join("bin");
    let runtime_dir = tmp.path().join("runtime/linux-smoke");
    fs::create_dir_all(&bin_dir)?;

    let expected = json!({
        "cloned_rootfs": runtime_dir.join("rootfs.raw"),
        "base_rootfs": template.base_rootfs_path,
        "kernel": template.kernel_path,
        "initramfs": template.initramfs_path,
        "vsock_socket": runtime_dir.join("vsock.sock"),
    });
    fs::write(
        bin_dir.join("expected.json"),
        serde_json::to_vec(&expected)?,
    )?;
    let ch_bin = install_script(&bin_dir, "cloud-hypervisor", FAKE_CLOUD_HYPERVISOR)?;

    let spec = VmSpec {
        vm_id: "smoke-linux-1".to_owned(),
        os: GuestOs::Linux,
        vcpus: NonZeroU32::new(2).ok_or("zero vcpus")?,
        memory_mib: NonZeroU32::new(512).ok_or("zero memory")?,
        runtime_dir: runtime_dir.clone(),
        boot: BootSpec::LinuxDirect {
            kernel_path: template.kernel_path.clone(),
            initramfs_path: Some(template.initramfs_path.clone()),
            base_rootfs_path: template.base_rootfs_path.clone(),
            extra_cmdline: template.extra_cmdline.clone(),
        },
        network: NetworkSpec::None,
        display: DisplaySpec::None,
        clone_policy: ClonePolicy::AllowFullCopy,
        admission: AdmissionWrapper::Direct,
        boot_timeout: Some(Duration::from_secs(10)),
        virtio_fs_socket: None,
        workload: GuestWorkload {
            entrypoint: vec!["/bin/true".to_owned()],
            env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
        },
    };

    let backend = CloudHypervisorBackend::new(&ch_bin);
    let mut handle = backend.prepare(&spec).await?;
    assert_ne!(handle.primary_disk_path, template.base_rootfs_path);
    assert_eq!(fs::read(&handle.primary_disk_path)?, template.rootfs_bytes);

    backend.boot(&mut handle, &spec).await?;
    assert_eq!(backend.inspect(&handle).await?, VmRuntimeState::Running);

    let vm_create: Value = serde_json::from_slice(&fs::read(bin_dir.join("vm-create.json"))?)?;
    assert_eq!(vm_create["disks"][0]["image_type"], "Raw");
    assert_eq!(
        vm_create["disks"][0]["path"],
        json!(handle.primary_disk_path)
    );
    assert_ne!(
        vm_create["disks"][0]["path"],
        json!(template.base_rootfs_path)
    );
    assert_eq!(vm_create["payload"]["kernel"], json!(template.kernel_path));
    assert_eq!(
        vm_create["payload"]["initramfs"],
        json!(template.initramfs_path)
    );
    assert!(vm_create.get("net").is_none(), "{vm_create}");
    assert_eq!(
        vm_create["vsock"]["socket"],
        json!(runtime_dir.join("vsock.sock"))
    );

    exercise_workspace_round_trip(tmp.path())?;

    backend.destroy(&handle).await?;
    assert_eq!(backend.inspect(&handle).await?, VmRuntimeState::Stopped);

    let requests = fs::read_to_string(bin_dir.join("requests.log"))?;
    assert!(requests.contains("PUT /api/v1/vm.create"), "{requests}");
    assert!(requests.contains("PUT /api/v1/vm.boot"), "{requests}");
    assert!(requests.contains("PUT /api/v1/vm.shutdown"), "{requests}");

    for artifact in [
        "rootfs.raw",
        "ch-api.sock",
        "vm-config.json",
        ".instance.json",
    ] {
        assert!(
            !runtime_dir.join(artifact).exists(),
            "per-lease artifact `{artifact}` was left behind"
        );
    }
    assert_unchanged(&template.source_snapshots)
}

#[tokio::test]
async fn qemu_uefi_template_boot_screenshot_and_clean_destroy_smoke() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let template = write_qemu_template(&tmp.path().join("templates/win11-smoke"))?;
    let bin_dir = tmp.path().join("bin");
    let runtime_dir = tmp.path().join("runtime/win11-smoke");
    fs::create_dir_all(&bin_dir)?;

    let qemu_bin = install_script(&bin_dir, "qemu-system-x86_64", FAKE_QEMU_QMP)?;
    let qemu_img_bin = install_script(&bin_dir, "qemu-img", FAKE_QEMU_IMG)?;
    let swtpm_bin = install_script(&bin_dir, "swtpm", FAKE_SWTPM)?;

    let spec = VmSpec {
        vm_id: "smoke-win-1".to_owned(),
        os: GuestOs::Windows,
        vcpus: NonZeroU32::new(4).ok_or("zero vcpus")?,
        memory_mib: NonZeroU32::new(4096).ok_or("zero memory")?,
        runtime_dir: runtime_dir.clone(),
        boot: BootSpec::QemuUefi {
            base_disk_path: template.base_disk_path.clone(),
            ovmf_code_path: template.ovmf_code_path.clone(),
            base_nvram_path: template.base_nvram_path.clone(),
            base_tpm_dir: Some(template.base_tpm_dir.clone()),
            secure_boot: true,
            hyperv_enlightenments: true,
        },
        network: NetworkSpec::None,
        display: DisplaySpec::VirtualConsole {
            width: 1280,
            height: 720,
        },
        clone_policy: ClonePolicy::AllowFullCopy,
        admission: AdmissionWrapper::Direct,
        boot_timeout: Some(Duration::from_secs(10)),
        virtio_fs_socket: None,
        workload: GuestWorkload {
            entrypoint: vec!["cmd.exe".to_owned()],
            env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
        },
    };

    let backend = QemuDesktopBackend::new(&qemu_bin, &qemu_img_bin, &swtpm_bin)
        .with_shutdown_grace(Duration::from_secs(2));

    let mut handle = backend.prepare(&spec).await?;
    assert!(runtime_dir.join("disk.qcow2").is_file());
    assert!(runtime_dir.join("nvram.qcow2").is_file());
    assert!(runtime_dir.join("tpm/tpm2-00.permall").is_file());
    assert!(runtime_dir.join("qemu-argv.json").is_file());

    backend.boot(&mut handle, &spec).await?;
    assert!(handle.pid.is_some());
    assert!(handle.aux_pid.is_some());
    assert_eq!(backend.inspect(&handle).await?, VmRuntimeState::Running);

    let screenshot_path = tmp.path().join("screen.png");
    backend.screenshot(&handle, &screenshot_path).await?;
    assert_eq!(fs::read(&screenshot_path)?, SYNTHETIC_PNG);

    backend.destroy(&handle).await?;
    assert_eq!(backend.inspect(&handle).await?, VmRuntimeState::Stopped);

    for artifact in [
        "disk.qcow2",
        "nvram.qcow2",
        "qmp.sock",
        "swtpm.sock",
        "agent.sock",
        "qemu-argv.json",
        "tpm",
        ".instance.json",
    ] {
        assert!(
            !runtime_dir.join(artifact).exists(),
            "per-lease artifact `{artifact}` was left behind"
        );
    }
    assert_unchanged(&template.source_snapshots)
}
