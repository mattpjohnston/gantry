use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::Command;
use uuid::Uuid;

use crate::backend::{
    BootSpec, DisplaySpec, GuestOs, LaunchMode, NetworkSpec, VmBackend, VmError, VmExitStatus,
    VmHandle, VmRuntimeState, VmSpec,
};
use crate::cloud_hypervisor::{
    CedeCli, LaunchCommand, OwnedChildren, RuntimeDirLock, STOP_GRACE, VmmToStop, abort_boot,
    build_vmm_launch_argv, ensure_boot_deadline, launch_vmm, record_cede_job, remove_path,
    run_to_completion, socket_wait_timeout, stop_recorded_pid, stop_unowned_vmm,
    wait_for_unix_socket_or_exit,
};
use crate::probe::{HostReadiness, probe_host_readiness};

const QMP_TIMEOUT: Duration = Duration::from_secs(10);
/// How long `destroy` lets the guest power down by default.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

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
/// Enforces real SMM + `cfi.pflash01` Secure Boot when `secure_boot` is true, and runs QEMU
/// directly as a foreground process (optionally inside Cede with `--stop-on-disconnect`).
pub fn build_qemu_argv(spec: &VmSpec, paths: &QemuLeasePaths) -> Result<Vec<String>, VmError> {
    if !matches!(spec.os, GuestOs::Windows | GuestOs::Linux) {
        return Err(VmError::InvalidSpec(format!(
            "qemu-desktop driver supports Windows and Linux guests, got {:?}",
            spec.os
        )));
    }

    let BootSpec::QemuUefi {
        ovmf_code_path,
        secure_boot,
        hyperv_enlightenments,
        ..
    } = &spec.boot
    else {
        return Err(VmError::InvalidSpec(
            "qemu-desktop driver requires BootSpec::QemuUefi".to_owned(),
        ));
    };

    let machine_arg = match (*secure_boot, *hyperv_enlightenments) {
        (true, true) => "q35,accel=kvm,smm=on,hpet=off",
        (true, false) => "q35,accel=kvm,smm=on",
        (false, true) => "q35,accel=kvm,hpet=off",
        (false, false) => "q35,accel=kvm",
    };
    let cpu_arg = if *hyperv_enlightenments {
        "host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time,hv_vpindex,hv_runtime,hv_synic,hv_stimer,hv_frequencies,hv_tlbflush,hv_ipi,hv_avic"
    } else {
        "host"
    };
    let vcpus = spec.vcpus.get();
    let ovmf_fmt = pflash_format(ovmf_code_path);
    let nvram_fmt = pflash_format(&paths.nvram_clone);

    let mut args = vec![
        "-name".to_owned(),
        spec.vm_id.clone(),
        "-machine".to_owned(),
        machine_arg.to_owned(),
        "-cpu".to_owned(),
        cpu_arg.to_owned(),
        "-smp".to_owned(),
        format!("{vcpus},sockets=1,dies=1,clusters=1,cores={vcpus},threads=1"),
        "-m".to_owned(),
        spec.memory_mib.get().to_string(),
        "-nodefaults".to_owned(),
    ];

    if spec.os == GuestOs::Windows {
        args.extend([
            "-rtc".to_owned(),
            "base=localtime,driftfix=slew".to_owned(),
            "-global".to_owned(),
            "ICH9-LPC.disable_s3=1".to_owned(),
            "-global".to_owned(),
            "ICH9-LPC.disable_s4=1".to_owned(),
        ]);
    }

    if *secure_boot {
        args.extend([
            "-global".to_owned(),
            "driver=cfi.pflash01,property=secure,value=on".to_owned(),
        ]);
    }

    args.extend([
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
        "-qmp".to_owned(),
        format!("unix:{},server=on,wait=off", paths.qmp_socket.display()),
    ]);

    append_qemu_devices(&mut args, spec, paths);
    Ok(args)
}

fn append_qemu_devices(args: &mut Vec<String>, spec: &VmSpec, paths: &QemuLeasePaths) {
    // Attach VirtIO devices behind pcie-root-port bridges so Windows 11 boots cleanly on q35
    // (direct `if=virtio` on pcie.0 triggers INACCESSIBLE_BOOT_DEVICE 0x7B).
    args.extend([
        "-device".to_owned(),
        "pcie-root-port,id=pcie.1,chassis=1,bus=pcie.0,multifunction=on,addr=0x2".to_owned(),
        "-device".to_owned(),
        "pcie-root-port,id=pcie.2,chassis=2,bus=pcie.0,addr=0x2.0x1".to_owned(),
        "-device".to_owned(),
        "pcie-root-port,id=pcie.3,chassis=3,bus=pcie.0,addr=0x2.0x2".to_owned(),
        "-drive".to_owned(),
        format!(
            "id=bootdisk,if=none,file={},format=qcow2,cache=writeback",
            paths.disk_overlay.display()
        ),
        "-device".to_owned(),
        "virtio-blk-pci,bus=pcie.1,drive=bootdisk,bootindex=1".to_owned(),
        "-device".to_owned(),
        "virtio-serial-pci,id=virtio-serial0,bus=pcie.2".to_owned(),
        "-chardev".to_owned(),
        format!(
            "socket,id=gantry_agent,path={},server=on,wait=off",
            paths.guest_agent_socket.display()
        ),
        "-device".to_owned(),
        "virtserialport,bus=virtio-serial0.0,chardev=gantry_agent,name=org.gantry.agent.0"
            .to_owned(),
        "-device".to_owned(),
        "virtio-rng-pci,bus=pcie.3".to_owned(),
    ]);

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
                "-device".to_owned(),
                "pcie-root-port,id=pcie.4,chassis=4,bus=pcie.0,addr=0x2.0x3".to_owned(),
                "-netdev".to_owned(),
                format!(
                    "tap,id=net0,ifname={},script=no,downscript=no",
                    filtered.tap_device
                ),
                "-device".to_owned(),
                "virtio-net-pci,netdev=net0,bus=pcie.4".to_owned(),
            ]);
        }
    }
}

/// Sends a single QMP JSON command over a QEMU monitor Unix socket with a bounded timeout.
pub async fn qmp_execute(qmp_socket: &Path, command_json: &str) -> Result<String, VmError> {
    tokio::time::timeout(QMP_TIMEOUT, qmp_execute_inner(qmp_socket, command_json))
        .await
        .map_err(|_| {
            VmError::ControlProtocol(format!(
                "QMP command timed out after {}s",
                QMP_TIMEOUT.as_secs()
            ))
        })?
}

async fn qmp_execute_inner(qmp_socket: &Path, command_json: &str) -> Result<String, VmError> {
    let stream = UnixStream::connect(qmp_socket)
        .await
        .map_err(|source| VmError::io("connect QMP socket", source))?;
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    let greeting = lines
        .next_line()
        .await
        .map_err(|source| VmError::io("read QMP greeting", source))?
        .ok_or_else(|| VmError::ControlProtocol("QMP socket closed before greeting".to_owned()))?;
    validate_qmp_greeting(&greeting)?;

    writer
        .write_all(b"{\"execute\":\"qmp_capabilities\"}\r\n")
        .await
        .map_err(|source| VmError::io("write qmp_capabilities", source))?;
    let cap_reply = read_qmp_response(&mut lines).await?;
    validate_qmp_reply(&cap_reply, "qmp_capabilities failed")?;

    writer
        .write_all(format!("{command_json}\r\n").as_bytes())
        .await
        .map_err(|source| VmError::io("write QMP command", source))?;
    let reply = read_qmp_response(&mut lines).await?;
    validate_qmp_reply(&reply, "QMP command failed")?;
    Ok(reply)
}

/// Checks that the initial QMP banner line contains the `"QMP"` marker (substring check matching
/// the existing monitor client behavior, not full JSON schema validation).
pub fn validate_qmp_greeting(line: &str) -> Result<(), VmError> {
    if !line.contains("\"QMP\"") {
        return Err(VmError::ControlProtocol(format!(
            "unexpected QMP greeting: {line}"
        )));
    }
    Ok(())
}

/// Checks that a QMP reply line does not contain the `"error"` marker (substring check matching
/// the existing monitor client behavior), failing with `context` if present.
pub fn validate_qmp_reply(reply: &str, context: &str) -> Result<(), VmError> {
    if reply.contains("\"error\"") {
        return Err(VmError::ControlProtocol(format!("{context}: {reply}")));
    }
    Ok(())
}

/// Parses a persisted `qemu-argv.json` argument vector.
pub fn parse_qemu_argv_json(raw: &[u8]) -> Result<Vec<String>, VmError> {
    serde_json::from_slice(raw)
        .map_err(|err| VmError::ControlProtocol(format!("parse qemu-argv.json: {err}")))
}

/// Captures a host-side diagnostic screenshot via QMP `screendump` (works even when the guest hangs).
/// Writes PNG when `output_path` ends with `.png` (QEMU native PNG encoder), otherwise raw PPM.
pub async fn qmp_screendump(qmp_socket: &Path, output_path: &Path) -> Result<(), VmError> {
    let mut arguments = serde_json::Map::new();
    arguments.insert(
        "filename".to_owned(),
        serde_json::Value::String(output_path.display().to_string()),
    );
    if output_path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("png"))
    {
        arguments.insert(
            "format".to_owned(),
            serde_json::Value::String("png".to_owned()),
        );
    }
    let cmd = serde_json::json!({
        "execute": "screendump",
        "arguments": arguments,
    })
    .to_string();
    let _ = qmp_execute(qmp_socket, &cmd).await?;
    Ok(())
}

/// Reads up to 32 QMP monitor lines, skipping asynchronous event lines until a line containing
/// `"return"` or `"error"` arrives (substring match; individual line lengths are not capped here).
pub async fn read_qmp_response<R: AsyncBufReadExt + Unpin>(
    lines: &mut tokio::io::Lines<R>,
) -> Result<String, VmError> {
    for _ in 0..32 {
        let Some(line) = lines
            .next_line()
            .await
            .map_err(|source| VmError::io("read QMP line", source))?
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
    shutdown_grace: Duration,
    cede: CedeCli,
    children: OwnedChildren,
    aux_children: OwnedChildren,
}

impl Default for QemuDesktopBackend {
    fn default() -> Self {
        Self::new("qemu-system-x86_64", "qemu-img", "swtpm")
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
            shutdown_grace: SHUTDOWN_GRACE,
            cede: CedeCli::default(),
            children: OwnedChildren::default(),
            aux_children: OwnedChildren::default(),
        }
    }

    /// Overrides the `cede` binary used for [`crate::AdmissionWrapper::Cede`].
    #[must_use]
    pub fn with_cede_binary(mut self, cede_binary: impl Into<PathBuf>) -> Self {
        self.cede = CedeCli::new(cede_binary);
        self
    }

    /// Sets how long `destroy` waits for the guest to power down before it forces QEMU to quit.
    /// The default is 10 seconds.
    #[must_use]
    pub fn with_shutdown_grace(mut self, grace: Duration) -> Self {
        self.shutdown_grace = grace;
        self
    }

    /// Returns `true` if the installed `cede run` accepts `flag`, and `false` if Cede is absent.
    pub async fn cede_run_supports(&self, flag: &str) -> bool {
        self.cede.run_supports(flag).await
    }

    async fn prepare_locked(&self, spec: &VmSpec) -> Result<VmHandle, VmError> {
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
            .map_err(|source| VmError::io("create_dir_all(qemu runtime_dir)", source))?;

        let lock = RuntimeDirLock::acquire_vacant(&spec.runtime_dir, &self.cede).await?;

        let disk_overlay = spec.runtime_dir.join("disk.qcow2");
        let nvram_clone = spec.runtime_dir.join("nvram.qcow2");
        let argv_path = spec.runtime_dir.join("qemu-argv.json");
        // Never write into a file of an earlier VM, which may have other names. Its TPM must not
        // reach a VM without one either.
        let tpm_path = spec.runtime_dir.join("tpm");
        for stale in [&disk_overlay, &nvram_clone, &tpm_path, &argv_path] {
            remove_path(stale)?;
        }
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
            .map_err(|source| VmError::io("qemu-img create overlay", source))?;
        if !overlay_out.status.success() {
            return Err(VmError::CommandFailed {
                cmd: self.qemu_img.display().to_string(),
                code: overlay_out.status.code().unwrap_or(1),
                stderr: String::from_utf8_lossy(&overlay_out.stderr).into_owned(),
            });
        }

        tokio::fs::copy(base_nvram_path, &nvram_clone)
            .await
            .map_err(|source| VmError::io("copy base nvram", source))?;

        let (tpm_dir, swtpm_socket) = if let Some(src_tpm) = base_tpm_dir {
            copy_dir_recursive(src_tpm, &tpm_path).await?;
            (Some(tpm_path), Some(spec.runtime_dir.join("swtpm.sock")))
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
        tokio::fs::write(argv_path, argv_bytes)
            .await
            .map_err(|source| VmError::io("write qemu-argv.json", source))?;

        let handle = VmHandle {
            vm_id: spec.vm_id.clone(),
            instance_id: Some(Uuid::new_v4().to_string()),
            boot_id: None,
            backend: self.name().to_owned(),
            os: spec.os,
            runtime_dir: spec.runtime_dir.clone(),
            primary_disk_path: disk_overlay,
            control_socket_path: paths.qmp_socket,
            pid: None,
            aux_pid: None,
            pid_start_ticks: None,
            aux_pid_start_ticks: None,
            cede_job_id: None,
            launch_mode: LaunchMode::Unknown,
        };
        lock.write_marker(&handle)?;
        Ok(handle)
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
        let (backend, spec) = (self.clone(), spec.clone());
        run_to_completion(async move { backend.prepare_locked(&spec).await }).await
    }

    async fn boot(&self, handle: &mut VmHandle, spec: &VmSpec) -> Result<(), VmError> {
        let lease_deadline = spec
            .boot_timeout
            .and_then(|t| tokio::time::Instant::now().checked_add(t));
        let (mut started, mut held) = (Vec::new(), None);
        let booted = async {
            let lock = held.insert(RuntimeDirLock::acquire_for_boot(handle, &self.cede).await?);
            let argv_raw = tokio::fs::read(handle.runtime_dir.join("qemu-argv.json"))
                .await
                .map_err(|source| VmError::io("read qemu-argv.json", source))?;
            let argv = parse_qemu_argv_json(&argv_raw)?;
            // Check before starting swtpm, which has its own entry, and before the handle forgets one
            // that was not reaped, also if this boot has no TPM.
            self.children.ensure_vacant(&handle.vm_id).await?;
            self.aux_children.ensure_vacant(&handle.vm_id).await?;
            let boot_id = handle.next_boot_id();
            let tpm_dir = handle.runtime_dir.join("tpm");
            if tpm_dir.is_dir() {
                let socket = handle.runtime_dir.join("swtpm.sock");
                let swtpm_args = [
                    "socket".to_owned(),
                    "--tpm2".to_owned(),
                    "--tpmstate".to_owned(),
                    format!("dir={}", tpm_dir.display()),
                    "--ctrl".to_owned(),
                    format!("type=unixio,path={}", socket.display()),
                ];
                handle.clear_pids();
                ensure_boot_deadline(lease_deadline, "launching swtpm")?;
                lock.reserve_launch(handle, &boot_id, LaunchMode::Unknown)?;
                // Never through Cede, whose job covers only the VMM.
                let boot = Some(boot_id.clone());
                let cmd = LaunchCommand {
                    program: &self.swtpm,
                    args: &swtpm_args,
                    cede: None,
                    lease_deadline,
                };
                let spawned = self.aux_children.spawn(handle, &socket, boot, &cmd).await;
                let swtpm = spawned.map_err(|err| lock.give_up_reservation(handle, err.into()))?;
                started.push((&self.aux_children, Arc::clone(&swtpm)));
                handle.boot_id = Some(boot_id.clone());
                (handle.aux_pid, handle.aux_pid_start_ticks) = (swtpm.pid, swtpm.start_ticks);
                // This also ends the reservation: the VMM gets its own.
                lock.write_marker(handle)?;
                wait_for_unix_socket_or_exit(
                    &socket,
                    &swtpm,
                    Duration::from_secs(5),
                    lease_deadline,
                )
                .await?;
            }

            let (program, launch_args) =
                build_vmm_launch_argv(self.cede.binary(), spec.admission, &self.qemu, &argv);
            let cede = self.cede.for_admission(spec.admission);
            ensure_boot_deadline(lease_deadline, "launching qemu")?;
            let cmd = LaunchCommand {
                program: &program,
                args: &launch_args,
                cede,
                lease_deadline,
            };
            let vmm = launch_vmm(&self.children, lock, handle, boot_id, &cmd).await?;
            started.push((&self.children, Arc::clone(&vmm)));
            (handle.pid, handle.pid_start_ticks) = (vmm.pid, vmm.start_ticks);
            lock.write_launch_marker(handle, &vmm)?;
            // Cede can queue the VMM for minutes. Do not block other teardowns meanwhile.
            held = None;
            record_cede_job(handle, &vmm, lease_deadline).await?;

            ensure_boot_deadline(lease_deadline, "waiting for qemu qmp socket")?;
            wait_for_unix_socket_or_exit(
                &handle.control_socket_path,
                &vmm,
                socket_wait_timeout(spec.admission),
                lease_deadline,
            )
            .await
        }
        .await;
        match booted {
            Ok(()) => Ok(()),
            Err(err) => Err(abort_boot(handle, held, &started, err).await),
        }
    }

    async fn inspect(&self, handle: &VmHandle) -> Result<VmRuntimeState, VmError> {
        self.children.inspect(handle, &self.cede).await
    }

    async fn wait(&self, handle: &VmHandle) -> Result<VmExitStatus, VmError> {
        self.children.wait(handle).await
    }

    async fn screenshot(&self, handle: &VmHandle, output_path: &Path) -> Result<(), VmError> {
        qmp_screendump(&handle.control_socket_path, output_path).await
    }

    async fn destroy(&self, handle: &VmHandle) -> Result<(), VmError> {
        let lock = RuntimeDirLock::acquire_existing(&handle.runtime_dir).await?;
        // Before stopping anything, swtpm included: a refused VM must keep running with its TPM.
        let target = self.children.identify(lock.as_ref(), handle).await?;
        let stopped = match target {
            VmmToStop::Owned(vmm) => {
                if vmm.serves_control_socket(lock.as_ref(), handle).await {
                    let socket = &handle.control_socket_path;
                    // Let the guest flush its disks first. `quit` is like pulling the plug.
                    let _ = qmp_execute(socket, "{\"execute\":\"system_powerdown\"}").await;
                    if !vmm.vmm_ends_within(self.shutdown_grace).await {
                        let _ = qmp_execute(socket, "{\"execute\":\"quit\"}").await;
                    }
                }
                self.children.stop(&handle.vm_id, &vmm, STOP_GRACE).await?;
                vmm.stopped_launch(handle)
            }
            // Send nothing to the socket: another VMM may be listening on it.
            VmmToStop::Recorded(known) => stop_unowned_vmm(&self.cede, &known).await?,
        };
        // Keep swtpm running while the VMM may still be using it.
        let (aux_pid, aux_ticks) = stopped.aux_process();
        let owned_aux = self
            .aux_children
            .find(&handle.vm_id, aux_pid, aux_ticks)
            .await;
        if let Some(aux) = owned_aux {
            self.aux_children
                .stop(&handle.vm_id, &aux, STOP_GRACE)
                .await?;
        } else {
            stop_recorded_pid(aux_pid, aux_ticks).await?;
        }
        let Some(lock) = lock else {
            return Ok(());
        };
        let files = vec![
            handle.primary_disk_path.clone(),
            handle.control_socket_path.clone(),
            handle.runtime_dir.join("nvram.qcow2"),
            handle.runtime_dir.join("swtpm.sock"),
            handle.runtime_dir.join("agent.sock"),
            handle.runtime_dir.join("qemu-argv.json"),
            handle.runtime_dir.join("tpm"),
        ];
        let owners = [&self.children, &self.aux_children];
        lock.delete_files(handle, stopped, &self.cede, &owners, files)
            .await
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
        .map_err(|source| VmError::io("create_dir_all(tpm dst)", source))?;
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
    while let Some((from, to)) = stack.pop() {
        let mut entries = tokio::fs::read_dir(&from)
            .await
            .map_err(|source| VmError::io("read_dir(tpm)", source))?;
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|source| VmError::io("next_entry(tpm)", source))?
        {
            let src_path = entry.path();
            let dst_path = to.join(entry.file_name());
            let file_type = entry
                .file_type()
                .await
                .map_err(|source| VmError::io("file_type(tpm)", source))?;
            if file_type.is_dir() {
                tokio::fs::create_dir_all(&dst_path)
                    .await
                    .map_err(|source| VmError::io("create_dir_all(tpm sub)", source))?;
                stack.push((src_path, dst_path));
            } else if file_type.is_file() {
                tokio::fs::copy(&src_path, &dst_path)
                    .await
                    .map_err(|source| VmError::io("copy tpm file", source))?;
            }
        }
    }
    Ok(())
}
