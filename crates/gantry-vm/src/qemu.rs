use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::Command;

use crate::backend::{
    BootSpec, DisplaySpec, GuestOs, NetworkSpec, VmBackend, VmError, VmExitStatus, VmHandle,
    VmRuntimeState, VmSpec,
};
use crate::cloud_hypervisor::{
    build_vmm_command, is_linux_pid_running, terminate_pid, wait_for_unix_socket,
};
use crate::probe::{HostReadiness, probe_host_readiness};

/// Prepared per-lease paths for a QEMU `q35` + OVMF + `swtpm` desktop VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QemuLeasePaths {
    pub disk_overlay: PathBuf,
    pub nvram_clone: PathBuf,
    pub tpm_dir: Option<PathBuf>,
    pub swtpm_socket: Option<PathBuf>,
    pub qmp_socket: PathBuf,
    pub guest_agent_socket: PathBuf,
}

/// Builds deterministic `qemu-system-x86_64` arguments for a Windows 11 Pro or Linux desktop GUI VM.
///
/// Runs QEMU directly as a foreground process (optionally inside a Cede scope) rather than
/// delegating to `libvirtd`, guaranteeing Cede accounts for the real VM memory footprint.
pub fn build_qemu_argv(spec: &VmSpec, paths: &QemuLeasePaths) -> Result<Vec<String>, VmError> {
    if !matches!(spec.os, GuestOs::Windows | GuestOs::Linux) {
        return Err(VmError::InvalidSpec(format!(
            "qemu-desktop driver supports Windows and Linux guests, got {:?}",
            spec.os
        )));
    }

    let BootSpec::QemuUefi {
        ovmf_code_path,
        hyperv_enlightenments,
        ..
    } = &spec.boot
    else {
        return Err(VmError::InvalidSpec(
            "qemu-desktop driver requires BootSpec::QemuUefi".to_owned(),
        ));
    };

    let cpu_arg = if *hyperv_enlightenments {
        "host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time"
    } else {
        "host"
    };
    let ovmf_fmt = pflash_format(ovmf_code_path);
    let nvram_fmt = pflash_format(&paths.nvram_clone);

    let mut args = vec![
        "-name".to_owned(),
        spec.vm_id.clone(),
        "-machine".to_owned(),
        "q35,accel=kvm".to_owned(),
        "-cpu".to_owned(),
        cpu_arg.to_owned(),
        "-smp".to_owned(),
        spec.vcpus.get().to_string(),
        "-m".to_owned(),
        spec.memory_mib.get().to_string(),
        "-nodefaults".to_owned(),
        "-drive".to_owned(),
        format!(
            "if=pflash,format={ovmf_fmt},readonly=on,file={}",
            ovmf_code_path.display()
        ),
        "-drive".to_owned(),
        format!(
            "if=pflash,format={nvram_fmt},file={}",
            paths.nvram_clone.display()
        ),
        "-drive".to_owned(),
        format!(
            "file={},format=qcow2,if=virtio,cache=writeback",
            paths.disk_overlay.display()
        ),
        "-device".to_owned(),
        "virtio-rng-pci".to_owned(),
        "-device".to_owned(),
        "virtio-serial-pci".to_owned(),
        "-chardev".to_owned(),
        format!(
            "socket,id=gantry_agent,path={},server=on,wait=off",
            paths.guest_agent_socket.display()
        ),
        "-device".to_owned(),
        "virtserialport,chardev=gantry_agent,name=org.gantry.agent.0".to_owned(),
        "-qmp".to_owned(),
        format!("unix:{},server=on,wait=off", paths.qmp_socket.display()),
    ];

    append_qemu_devices(&mut args, spec, paths);
    Ok(args)
}

fn append_qemu_devices(args: &mut Vec<String>, spec: &VmSpec, paths: &QemuLeasePaths) {
    if let Some(swtpm_sock) = &paths.swtpm_socket {
        args.extend([
            "-chardev".to_owned(),
            format!("socket,id=chrtpm,path={}", swtpm_sock.display()),
            "-tpmdev".to_owned(),
            "emulator,id=tpm0,chardev=chrtpm".to_owned(),
            "-device".to_owned(),
            "tpm-crb,tpmdev=tpm0".to_owned(),
        ]);
    }

    match spec.display {
        DisplaySpec::None => {
            args.extend(["-display".to_owned(), "none".to_owned()]);
        }
        DisplaySpec::VirtualConsole { width, height } => {
            args.extend([
                "-display".to_owned(),
                "none".to_owned(),
                "-device".to_owned(),
                format!("virtio-vga,xres={width},yres={height}"),
            ]);
        }
    }

    match &spec.network {
        NetworkSpec::None | NetworkSpec::Mediated { .. } => {
            args.extend(["-nic".to_owned(), "none".to_owned()]);
        }
        NetworkSpec::Filtered(filtered) => {
            args.extend([
                "-netdev".to_owned(),
                format!(
                    "tap,id=net0,ifname={},script=no,downscript=no",
                    filtered.tap_device
                ),
                "-device".to_owned(),
                "virtio-net-pci,netdev=net0".to_owned(),
            ]);
        }
    }
}

/// Sends a single QMP JSON command over a QEMU monitor Unix socket after capability negotiation.
pub async fn qmp_execute(qmp_socket: &Path, command_json: &str) -> Result<String, VmError> {
    let stream = UnixStream::connect(qmp_socket)
        .await
        .map_err(|source| VmError::Io {
            op: "connect QMP socket",
            source,
        })?;
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    let greeting = lines
        .next_line()
        .await
        .map_err(|source| VmError::Io {
            op: "read QMP greeting",
            source,
        })?
        .ok_or_else(|| VmError::ControlProtocol("QMP socket closed before greeting".to_owned()))?;
    if !greeting.contains("\"QMP\"") {
        return Err(VmError::ControlProtocol(format!(
            "unexpected QMP greeting: {greeting}"
        )));
    }

    writer
        .write_all(b"{\"execute\":\"qmp_capabilities\"}\r\n")
        .await
        .map_err(|source| VmError::Io {
            op: "write qmp_capabilities",
            source,
        })?;
    let cap_reply = read_qmp_response(&mut lines).await?;
    if cap_reply.contains("\"error\"") {
        return Err(VmError::ControlProtocol(format!(
            "qmp_capabilities failed: {cap_reply}"
        )));
    }

    writer
        .write_all(format!("{command_json}\r\n").as_bytes())
        .await
        .map_err(|source| VmError::Io {
            op: "write QMP command",
            source,
        })?;
    let reply = read_qmp_response(&mut lines).await?;
    if reply.contains("\"error\"") {
        return Err(VmError::ControlProtocol(format!(
            "QMP command failed: {reply}"
        )));
    }
    Ok(reply)
}

/// Captures a host-side diagnostic screenshot via QMP `screendump` (works even when the guest hangs).
pub async fn qmp_screendump(qmp_socket: &Path, output_path: &Path) -> Result<(), VmError> {
    let cmd = serde_json::json!({
        "execute": "screendump",
        "arguments": {
            "filename": output_path.display().to_string()
        }
    })
    .to_string();
    let _ = qmp_execute(qmp_socket, &cmd).await?;
    Ok(())
}

async fn read_qmp_response<R: AsyncBufReadExt + Unpin>(
    lines: &mut tokio::io::Lines<R>,
) -> Result<String, VmError> {
    for _ in 0..32 {
        let Some(line) = lines.next_line().await.map_err(|source| VmError::Io {
            op: "read QMP line",
            source,
        })?
        else {
            return Err(VmError::ControlProtocol(
                "QMP closed before returning response".to_owned(),
            ));
        };
        if line.contains("\"return\"") || line.contains("\"error\"") {
            return Ok(line);
        }
    }
    Err(VmError::ControlProtocol(
        "exceeded QMP event limit without receiving response".to_owned(),
    ))
}

/// Linux KVM desktop/GUI VM backend powered by foreground `qemu-system-x86_64` + OVMF + `swtpm`.
#[derive(Debug, Clone)]
pub struct QemuDesktopBackend {
    qemu: PathBuf,
    qemu_img: PathBuf,
    swtpm: PathBuf,
    cede: PathBuf,
}

impl Default for QemuDesktopBackend {
    fn default() -> Self {
        Self {
            qemu: PathBuf::from("qemu-system-x86_64"),
            qemu_img: PathBuf::from("qemu-img"),
            swtpm: PathBuf::from("swtpm"),
            cede: PathBuf::from("cede"),
        }
    }
}

impl QemuDesktopBackend {
    /// Creates a QEMU desktop backend with custom executable paths (useful for tests).
    pub fn new(
        qemu: impl Into<PathBuf>,
        qemu_img: impl Into<PathBuf>,
        swtpm: impl Into<PathBuf>,
    ) -> Self {
        Self {
            qemu: qemu.into(),
            qemu_img: qemu_img.into(),
            swtpm: swtpm.into(),
            cede: PathBuf::from("cede"),
        }
    }
}

#[async_trait]
impl VmBackend for QemuDesktopBackend {
    fn name(&self) -> &'static str {
        "qemu-desktop"
    }

    fn supported_os(&self) -> GuestOs {
        GuestOs::Windows
    }

    fn probe(&self, data_dir: &Path) -> HostReadiness {
        probe_host_readiness(data_dir)
    }

    async fn prepare(&self, spec: &VmSpec) -> Result<VmHandle, VmError> {
        let BootSpec::QemuUefi {
            base_disk_path,
            base_nvram_path,
            base_tpm_dir,
            ..
        } = &spec.boot
        else {
            return Err(VmError::InvalidSpec(
                "qemu-desktop driver requires BootSpec::QemuUefi".to_owned(),
            ));
        };

        tokio::fs::create_dir_all(&spec.runtime_dir)
            .await
            .map_err(|source| VmError::Io {
                op: "create_dir_all(qemu runtime_dir)",
                source,
            })?;

        let disk_overlay = spec.runtime_dir.join("disk.qcow2");
        let overlay_out = Command::new(&self.qemu_img)
            .arg("create")
            .arg("-q")
            .arg("-f")
            .arg("qcow2")
            .arg("-b")
            .arg(base_disk_path)
            .arg("-F")
            .arg("qcow2")
            .arg(&disk_overlay)
            .output()
            .await
            .map_err(|source| VmError::Io {
                op: "qemu-img create overlay",
                source,
            })?;
        if !overlay_out.status.success() {
            return Err(VmError::CommandFailed {
                cmd: self.qemu_img.display().to_string(),
                code: overlay_out.status.code().unwrap_or(1),
                stderr: String::from_utf8_lossy(&overlay_out.stderr).into_owned(),
            });
        }

        let nvram_clone = spec.runtime_dir.join("nvram.qcow2");
        tokio::fs::copy(base_nvram_path, &nvram_clone)
            .await
            .map_err(|source| VmError::Io {
                op: "copy base nvram",
                source,
            })?;

        let (tpm_dir, swtpm_socket) = if let Some(src_tpm) = base_tpm_dir {
            let dst_tpm = spec.runtime_dir.join("tpm");
            copy_dir_recursive(src_tpm, &dst_tpm).await?;
            (Some(dst_tpm), Some(spec.runtime_dir.join("swtpm.sock")))
        } else {
            (None, None)
        };

        let paths = QemuLeasePaths {
            disk_overlay: disk_overlay.clone(),
            nvram_clone,
            tpm_dir,
            swtpm_socket,
            qmp_socket: spec.runtime_dir.join("qmp.sock"),
            guest_agent_socket: spec.runtime_dir.join("agent.sock"),
        };
        let argv = build_qemu_argv(spec, &paths)?;
        let argv_bytes = serde_json::to_vec_pretty(&argv)
            .map_err(|err| VmError::InvalidSpec(err.to_string()))?;
        tokio::fs::write(spec.runtime_dir.join("qemu-argv.json"), argv_bytes)
            .await
            .map_err(|source| VmError::Io {
                op: "write qemu-argv.json",
                source,
            })?;

        Ok(VmHandle {
            vm_id: spec.vm_id.clone(),
            backend: self.name().to_owned(),
            os: spec.os,
            runtime_dir: spec.runtime_dir.clone(),
            primary_disk_path: disk_overlay,
            control_socket_path: paths.qmp_socket,
            pid: None,
            aux_pid: None,
        })
    }

    async fn boot(&self, handle: &mut VmHandle, spec: &VmSpec) -> Result<(), VmError> {
        let argv_raw = tokio::fs::read(handle.runtime_dir.join("qemu-argv.json"))
            .await
            .map_err(|source| VmError::Io {
                op: "read qemu-argv.json",
                source,
            })?;
        let argv: Vec<String> = serde_json::from_slice(&argv_raw)
            .map_err(|err| VmError::ControlProtocol(format!("parse qemu-argv.json: {err}")))?;

        let tpm_dir = handle.runtime_dir.join("tpm");
        if tpm_dir.is_dir() {
            let swtpm_sock = handle.runtime_dir.join("swtpm.sock");
            if swtpm_sock.exists() {
                let _ = tokio::fs::remove_file(&swtpm_sock).await;
            }
            let swtpm_child = Command::new(&self.swtpm)
                .arg("socket")
                .arg("--tpm2")
                .arg("--tpmstate")
                .arg(format!("dir={}", tpm_dir.display()))
                .arg("--ctrl")
                .arg(format!("type=unixio,path={}", swtpm_sock.display()))
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .map_err(|err| {
                    VmError::MissingCapability(format!(
                        "failed to spawn `{}`: {err}",
                        self.swtpm.display()
                    ))
                })?;
            handle.aux_pid = swtpm_child.id();
            wait_for_unix_socket(&swtpm_sock, Duration::from_secs(5)).await?;
        }

        let mut cmd = build_vmm_command(&self.cede, spec.admission, &self.qemu, &argv);
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());

        let child = cmd.spawn().map_err(|err| {
            VmError::MissingCapability(format!("failed to spawn `{}`: {err}", self.qemu.display()))
        })?;
        handle.pid = child.id();
        wait_for_unix_socket(&handle.control_socket_path, Duration::from_secs(10)).await?;
        Ok(())
    }

    async fn inspect(&self, handle: &VmHandle) -> Result<VmRuntimeState, VmError> {
        match handle.pid {
            None => Ok(VmRuntimeState::Prepared),
            Some(pid) if is_linux_pid_running(pid) => Ok(VmRuntimeState::Running),
            Some(_) => Ok(VmRuntimeState::Stopped),
        }
    }

    async fn wait(&self, handle: &VmHandle) -> Result<VmExitStatus, VmError> {
        let Some(pid) = handle.pid else {
            return Err(VmError::InvalidSpec(
                "cannot wait on a QEMU VM that was never booted".to_owned(),
            ));
        };
        while is_linux_pid_running(pid) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(VmExitStatus {
            code: 0,
            clean_shutdown: true,
        })
    }

    async fn screenshot(&self, handle: &VmHandle, output_path: &Path) -> Result<(), VmError> {
        qmp_screendump(&handle.control_socket_path, output_path).await
    }

    async fn destroy(&self, handle: &VmHandle) -> Result<(), VmError> {
        if handle.control_socket_path.exists() {
            let _ = qmp_execute(&handle.control_socket_path, "{\"execute\":\"quit\"}").await;
        }
        if let Some(pid) = handle.pid {
            terminate_pid(pid).await;
        }
        if let Some(aux_pid) = handle.aux_pid {
            terminate_pid(aux_pid).await;
        }
        for file in [
            &handle.primary_disk_path,
            &handle.control_socket_path,
            &handle.runtime_dir.join("nvram.qcow2"),
            &handle.runtime_dir.join("swtpm.sock"),
            &handle.runtime_dir.join("agent.sock"),
            &handle.runtime_dir.join("qemu-argv.json"),
        ] {
            if file.exists() {
                let _ = tokio::fs::remove_file(file).await;
            }
        }
        let tpm_dir = handle.runtime_dir.join("tpm");
        if tpm_dir.exists() {
            let _ = tokio::fs::remove_dir_all(tpm_dir).await;
        }
        Ok(())
    }
}

fn pflash_format(path: &Path) -> &'static str {
    if path.extension().and_then(|e| e.to_str()) == Some("qcow2") {
        "qcow2"
    } else {
        "raw"
    }
}

async fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), VmError> {
    tokio::fs::create_dir_all(dst)
        .await
        .map_err(|source| VmError::Io {
            op: "create_dir_all(tpm dst)",
            source,
        })?;
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
    while let Some((from, to)) = stack.pop() {
        let mut entries = tokio::fs::read_dir(&from)
            .await
            .map_err(|source| VmError::Io {
                op: "read_dir(tpm)",
                source,
            })?;
        while let Some(entry) = entries.next_entry().await.map_err(|source| VmError::Io {
            op: "next_entry(tpm)",
            source,
        })? {
            let src_path = entry.path();
            let dst_path = to.join(entry.file_name());
            let file_type = entry.file_type().await.map_err(|source| VmError::Io {
                op: "file_type(tpm)",
                source,
            })?;
            if file_type.is_dir() {
                tokio::fs::create_dir_all(&dst_path)
                    .await
                    .map_err(|source| VmError::Io {
                        op: "create_dir_all(tpm sub)",
                        source,
                    })?;
                stack.push((src_path, dst_path));
            } else if file_type.is_file() {
                tokio::fs::copy(&src_path, &dst_path)
                    .await
                    .map_err(|source| VmError::Io {
                        op: "copy tpm file",
                        source,
                    })?;
            }
        }
    }
    Ok(())
}
