use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

use crate::backend::{
    AdmissionWrapper, BootSpec, ClonePolicy, GuestOs, NetworkSpec, VmBackend, VmError,
    VmExitStatus, VmHandle, VmRuntimeState, VmSpec,
};
use crate::lease::{PidCheck, check_pid, read_linux_pid_start_ticks};
use crate::probe::{HostReadiness, probe_host_readiness};

const HTTP_CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;

/// Cloud Hypervisor REST `vm.create` JSON configuration payload (v54+ compatible).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CloudHypervisorVmConfig {
    pub cpus: CpusConfig,
    pub memory: MemoryConfig,
    pub payload: PayloadConfig,
    pub disks: Vec<DiskConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub net: Vec<NetConfig>,
    pub rng: RngConfig,
    pub serial: ConsoleConfig,
    pub console: ConsoleConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vsock: Option<VsockConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fs: Vec<VirtioFsConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CpusConfig {
    pub boot_vcpus: u32,
    pub max_vcpus: u32,
    pub kvm_hyperv: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemoryConfig {
    pub size: u64,
    pub shared: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PayloadConfig {
    pub kernel: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initramfs: Option<PathBuf>,
    pub cmdline: String,
}

/// Cloud Hypervisor v54+ disk config requiring explicit `image_type` (`"Raw"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiskConfig {
    pub path: PathBuf,
    pub readonly: bool,
    pub image_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetConfig {
    pub tap: String,
    pub ip: String,
    pub mask: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RngConfig {
    pub src: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConsoleConfig {
    pub mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VsockConfig {
    pub cid: u32,
    pub socket: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VirtioFsConfig {
    pub tag: String,
    pub socket: PathBuf,
    pub num_queues: u32,
    pub queue_size: u32,
}

/// Builds a Cloud Hypervisor v54+ `vm.create` payload for a single disposable Linux microVM.
///
/// Key invariants:
/// - `NetworkSpec::None` and `NetworkSpec::Mediated` emit **zero** network devices (`net: []`).
/// - `NetworkSpec::Filtered` binds `NetConfig.ip` to `host_ip` (Cloud Hypervisor's TAP host IP).
/// - All root disks explicitly specify `"image_type": "Raw"`.
pub fn build_vm_config(
    spec: &VmSpec,
    rootfs_clone_path: &Path,
) -> Result<CloudHypervisorVmConfig, VmError> {
    if spec.os != GuestOs::Linux {
        return Err(VmError::InvalidSpec(format!(
            "cloud-hypervisor driver supports Linux guests, got {:?}",
            spec.os
        )));
    }
    if !is_safe_identifier(&spec.vm_id, 32) {
        return Err(VmError::InvalidSpec(format!(
            "vm_id `{}` must contain 1..=32 ASCII alphanumerics, `-`, or `_`",
            spec.vm_id
        )));
    }

    let BootSpec::LinuxDirect {
        kernel_path,
        initramfs_path,
        extra_cmdline,
        ..
    } = &spec.boot
    else {
        return Err(VmError::InvalidSpec(
            "cloud-hypervisor driver requires BootSpec::LinuxDirect".to_owned(),
        ));
    };

    let memory_bytes = u64::from(spec.memory_mib.get())
        .checked_mul(1024 * 1024)
        .ok_or_else(|| VmError::InvalidSpec("memory_mib overflow".to_owned()))?;

    let mut cmdline = String::from("console=ttyS0 root=/dev/vda rw quiet");
    let (net, vsock) = build_network_and_vsock(spec, &mut cmdline)?;

    if !extra_cmdline.trim().is_empty() {
        cmdline.push(' ');
        cmdline.push_str(extra_cmdline.trim());
    }

    let has_virtio_fs = spec.virtio_fs_socket.is_some();
    let fs = spec
        .virtio_fs_socket
        .as_ref()
        .map(|socket| {
            vec![VirtioFsConfig {
                tag: "gantry-store".to_owned(),
                socket: socket.clone(),
                num_queues: 1,
                queue_size: 1024,
            }]
        })
        .unwrap_or_default();

    Ok(CloudHypervisorVmConfig {
        cpus: CpusConfig {
            boot_vcpus: spec.vcpus.get(),
            max_vcpus: spec.vcpus.get(),
            kvm_hyperv: false,
        },
        memory: MemoryConfig {
            size: memory_bytes,
            shared: has_virtio_fs,
        },
        payload: PayloadConfig {
            kernel: kernel_path.clone(),
            initramfs: initramfs_path.clone(),
            cmdline,
        },
        disks: vec![DiskConfig {
            path: rootfs_clone_path.to_path_buf(),
            readonly: false,
            image_type: "Raw".to_owned(),
        }],
        net,
        rng: RngConfig {
            src: "/dev/urandom".to_owned(),
        },
        serial: ConsoleConfig {
            mode: "Tty".to_owned(),
        },
        console: ConsoleConfig {
            mode: "Off".to_owned(),
        },
        vsock: Some(vsock),
        fs,
    })
}

fn build_network_and_vsock(
    spec: &VmSpec,
    cmdline: &mut String,
) -> Result<(Vec<NetConfig>, VsockConfig), VmError> {
    let vsock_socket = spec.runtime_dir.join("vsock.sock");
    match &spec.network {
        NetworkSpec::None => Ok((
            Vec::new(),
            VsockConfig {
                cid: 3,
                socket: vsock_socket,
            },
        )),
        NetworkSpec::Mediated { vsock_cid, .. } => {
            if *vsock_cid < 3 {
                return Err(VmError::InvalidSpec(
                    "vsock_cid must be >= 3 (0..=2 are reserved)".to_owned(),
                ));
            }
            Ok((
                Vec::new(),
                VsockConfig {
                    cid: *vsock_cid,
                    socket: vsock_socket,
                },
            ))
        }
        NetworkSpec::Filtered(filtered) => {
            if !is_safe_identifier(&filtered.tap_device, 15) {
                return Err(VmError::InvalidSpec(format!(
                    "tap_device `{}` must be 1..=15 ASCII alphanumerics, `-`, or `_`",
                    filtered.tap_device
                )));
            }
            let _ = write!(
                cmdline,
                " ip={}::{}:255.255.255.252::eth0:off",
                filtered.guest_ip, filtered.host_ip
            );
            if let Some(port) = filtered.cache_proxy_port {
                let _ = write!(cmdline, " gantry.cache_port={port}");
            }
            Ok((
                vec![NetConfig {
                    tap: filtered.tap_device.clone(),
                    ip: filtered.host_ip.to_string(),
                    mask: "255.255.255.252".to_owned(),
                }],
                VsockConfig {
                    cid: 3,
                    socket: vsock_socket,
                },
            ))
        }
    }
}

/// Clones a base rootfs image into an ephemeral per-lease disk using `cp --reflink=always`.
///
/// Under [`ClonePolicy::ReflinkOnly`] (default), fails closed if instant copy-on-write cloning is
/// unavailable rather than silently triggering a multi-gigabyte disk copy.
pub async fn clone_rootfs_cow(
    base_image: &Path,
    destination: &Path,
    policy: ClonePolicy,
) -> Result<bool, VmError> {
    if let Some(parent) = destination.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|source| VmError::Io {
                op: "create_dir_all(rootfs parent)",
                source,
            })?;
    }

    let reflink = Command::new("cp")
        .arg("--reflink=always")
        .arg(base_image)
        .arg(destination)
        .output()
        .await
        .map_err(|source| VmError::Io {
            op: "cp --reflink=always",
            source,
        })?;

    if reflink.status.success() {
        return Ok(true);
    }

    match policy {
        ClonePolicy::ReflinkOnly => Err(VmError::MissingCapability(format!(
            "copy-on-write reflink failed from {} to {}: {}",
            base_image.display(),
            destination.display(),
            String::from_utf8_lossy(&reflink.stderr).trim()
        ))),
        ClonePolicy::AllowFullCopy => {
            tokio::fs::copy(base_image, destination)
                .await
                .map_err(|source| VmError::Io {
                    op: "copy base rootfs fallback",
                    source,
                })?;
            Ok(false)
        }
    }
}

/// Sends an HTTP/1.1 `PUT` over a Unix socket without waiting for server EOF (safe against
/// persistent `Connection: keep-alive` servers such as Cloud Hypervisor's `micro_http`).
pub async fn unix_http_put(socket: &Path, path: &str, body: &[u8]) -> Result<(), VmError> {
    tokio::time::timeout(
        HTTP_CONTROL_TIMEOUT,
        unix_http_put_inner(socket, path, body),
    )
    .await
    .map_err(|_| {
        VmError::ControlProtocol(format!(
            "PUT {path} timed out after {}s",
            HTTP_CONTROL_TIMEOUT.as_secs()
        ))
    })?
}

async fn unix_http_put_inner(socket: &Path, path: &str, body: &[u8]) -> Result<(), VmError> {
    let stream = UnixStream::connect(socket)
        .await
        .map_err(|source| VmError::Io {
            op: "connect cloud-hypervisor api socket",
            source,
        })?;
    let (reader, mut writer) = stream.into_split();
    let header = format!(
        "PUT {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    writer
        .write_all(header.as_bytes())
        .await
        .map_err(|source| VmError::Io {
            op: "write cloud-hypervisor HTTP header",
            source,
        })?;
    if !body.is_empty() {
        writer.write_all(body).await.map_err(|source| VmError::Io {
            op: "write cloud-hypervisor HTTP body",
            source,
        })?;
    }
    writer.flush().await.map_err(|source| VmError::Io {
        op: "flush cloud-hypervisor HTTP request",
        source,
    })?;

    let mut buf_reader = BufReader::new(reader);
    let mut status_line = String::new();
    let n = buf_reader
        .read_line(&mut status_line)
        .await
        .map_err(|source| VmError::Io {
            op: "read cloud-hypervisor HTTP status",
            source,
        })?;
    if n == 0 {
        return Err(VmError::ControlProtocol(format!(
            "PUT {path} closed without HTTP status"
        )));
    }

    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        let read = buf_reader
            .read_line(&mut line)
            .await
            .map_err(|source| VmError::Io {
                op: "read cloud-hypervisor HTTP header",
                source,
            })?;
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
            && let Ok(parsed) = val.trim().parse::<usize>()
        {
            content_length = parsed;
        }
    }

    let trimmed_status = status_line.trim_end();
    let status_code = trimmed_status
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let mut resp_body = Vec::new();
    if status_code != 204 && content_length > 0 {
        let to_read = content_length.min(MAX_HTTP_BODY_BYTES);
        resp_body.resize(to_read, 0);
        buf_reader
            .read_exact(&mut resp_body)
            .await
            .map_err(|source| VmError::Io {
                op: "read cloud-hypervisor HTTP body",
                source,
            })?;
    }

    if (200..300).contains(&status_code) {
        return Ok(());
    }
    let detail = String::from_utf8_lossy(&resp_body);
    Err(VmError::ControlProtocol(format!(
        "PUT {path} failed: {trimmed_status} {}",
        detail.trim()
    )))
}

/// Builds the full executable and argument list for launching a VMM (optionally wrapped in Cede).
///
/// Always passes `--stop-on-disconnect` when wrapping with Cede so terminating the supervisor
/// client guarantees Cede stops the underlying VMM scope.
pub fn build_vmm_launch_argv(
    cede_binary: &Path,
    admission: AdmissionWrapper,
    vmm_binary: &Path,
    vmm_args: &[String],
) -> (PathBuf, Vec<String>) {
    match admission {
        AdmissionWrapper::Direct => (vmm_binary.to_path_buf(), vmm_args.to_vec()),
        AdmissionWrapper::Cede {
            need_mib,
            limit_mib,
            wait_secs,
        } => {
            let mut args = vec![
                "run".to_owned(),
                "--service".to_owned(),
                "--stop-on-disconnect".to_owned(),
                "--need-mib".to_owned(),
                need_mib.to_string(),
                "--limit-mib".to_owned(),
                limit_mib.to_string(),
                "--wait".to_owned(),
                format!("{wait_secs}s"),
                "--".to_owned(),
                vmm_binary.display().to_string(),
            ];
            args.extend_from_slice(vmm_args);
            (cede_binary.to_path_buf(), args)
        }
    }
}

/// Linux KVM microVM backend powered by Cloud Hypervisor.
#[derive(Debug, Clone)]
pub struct CloudHypervisorBackend {
    binary: PathBuf,
    cede_binary: PathBuf,
    children: Arc<Mutex<HashMap<String, Child>>>,
}

impl Default for CloudHypervisorBackend {
    fn default() -> Self {
        Self::new("cloud-hypervisor")
    }
}

impl CloudHypervisorBackend {
    /// Creates a backend invoking `binary` (path or binary name on `PATH`).
    pub fn new(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
            cede_binary: PathBuf::from("cede"),
            children: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Overrides the `cede` binary used when [`AdmissionWrapper::Cede`] is configured.
    #[must_use]
    pub fn with_cede_binary(mut self, cede_binary: impl Into<PathBuf>) -> Self {
        self.cede_binary = cede_binary.into();
        self
    }

    /// Returns the configured Cloud Hypervisor binary path.
    pub fn binary(&self) -> &Path {
        &self.binary
    }
}

#[async_trait]
impl VmBackend for CloudHypervisorBackend {
    fn name(&self) -> &'static str {
        "cloud-hypervisor"
    }

    fn supported_os(&self) -> GuestOs {
        GuestOs::Linux
    }

    fn probe(&self, data_dir: &Path) -> HostReadiness {
        probe_host_readiness(data_dir)
    }

    async fn prepare(&self, spec: &VmSpec) -> Result<VmHandle, VmError> {
        let BootSpec::LinuxDirect {
            base_rootfs_path, ..
        } = &spec.boot
        else {
            return Err(VmError::InvalidSpec(
                "cloud-hypervisor driver requires BootSpec::LinuxDirect".to_owned(),
            ));
        };

        let rootfs_clone_path = spec.runtime_dir.join("rootfs.raw");
        let vm_config = build_vm_config(spec, &rootfs_clone_path)?;
        let config_json = serde_json::to_vec_pretty(&vm_config)
            .map_err(|err| VmError::InvalidSpec(err.to_string()))?;

        tokio::fs::create_dir_all(&spec.runtime_dir)
            .await
            .map_err(|source| VmError::Io {
                op: "create_dir_all(runtime_dir)",
                source,
            })?;

        let _used_cow =
            clone_rootfs_cow(base_rootfs_path, &rootfs_clone_path, spec.clone_policy).await?;

        tokio::fs::write(spec.runtime_dir.join("vm-config.json"), config_json)
            .await
            .map_err(|source| VmError::Io {
                op: "write vm-config.json",
                source,
            })?;

        Ok(VmHandle {
            vm_id: spec.vm_id.clone(),
            backend: self.name().to_owned(),
            os: GuestOs::Linux,
            runtime_dir: spec.runtime_dir.clone(),
            primary_disk_path: rootfs_clone_path,
            control_socket_path: spec.runtime_dir.join("ch-api.sock"),
            pid: None,
            aux_pid: None,
            pid_start_ticks: None,
            aux_pid_start_ticks: None,
        })
    }

    async fn boot(&self, handle: &mut VmHandle, spec: &VmSpec) -> Result<(), VmError> {
        let config_bytes = tokio::fs::read(handle.runtime_dir.join("vm-config.json"))
            .await
            .map_err(|source| VmError::Io {
                op: "read vm-config.json",
                source,
            })?;

        if handle.control_socket_path.exists() {
            let _ = tokio::fs::remove_file(&handle.control_socket_path).await;
        }

        let (program, args) = build_vmm_launch_argv(
            &self.cede_binary,
            spec.admission,
            &self.binary,
            &[
                "--api-socket".to_owned(),
                handle.control_socket_path.display().to_string(),
            ],
        );
        let mut cmd = Command::new(&program);
        cmd.args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());

        let mut child = cmd.spawn().map_err(|err| {
            VmError::MissingCapability(format!("failed to spawn `{}`: {err}", program.display()))
        })?;
        handle.pid = child.id();
        handle.pid_start_ticks = handle.pid.and_then(read_linux_pid_start_ticks);

        let socket_timeout = socket_wait_timeout(spec.admission);
        if let Err(err) =
            wait_for_unix_socket_or_exit(&handle.control_socket_path, &mut child, socket_timeout)
                .await
        {
            let _ = child.kill().await;
            let _ = child.wait().await;
            handle.clear_pids();
            return Err(err);
        }

        if let Err(err) = async {
            unix_http_put(
                &handle.control_socket_path,
                "/api/v1/vm.create",
                &config_bytes,
            )
            .await?;
            unix_http_put(&handle.control_socket_path, "/api/v1/vm.boot", b"").await
        }
        .await
        {
            let _ = child.kill().await;
            let _ = child.wait().await;
            handle.clear_pids();
            return Err(err);
        }

        self.children
            .lock()
            .await
            .insert(handle.vm_id.clone(), child);
        Ok(())
    }

    async fn inspect(&self, handle: &VmHandle) -> Result<VmRuntimeState, VmError> {
        let mut guard = self.children.lock().await;
        if let Some(child) = guard.get_mut(&handle.vm_id) {
            match child.try_wait() {
                Ok(Some(_)) => return Ok(VmRuntimeState::Stopped),
                Ok(None) => return Ok(VmRuntimeState::Running),
                Err(source) => {
                    return Err(VmError::Io {
                        op: "try_wait cloud-hypervisor child",
                        source,
                    });
                }
            }
        }
        drop(guard);

        inspect_recorded_pid(handle)
    }

    async fn wait(&self, handle: &VmHandle) -> Result<VmExitStatus, VmError> {
        let owned = self.children.lock().await.remove(&handle.vm_id);
        let Some(mut child) = owned else {
            return Err(VmError::MissingCapability(format!(
                "cannot observe real exit status for unowned VM `{}` (handle not booted by this process)",
                handle.vm_id
            )));
        };
        let status = child.wait().await.map_err(|source| VmError::Io {
            op: "wait cloud-hypervisor child",
            source,
        })?;
        Ok(VmExitStatus {
            code: status.code().unwrap_or(-1),
            clean_shutdown: status.success(),
        })
    }

    async fn screenshot(&self, _handle: &VmHandle, _output_path: &Path) -> Result<(), VmError> {
        Err(VmError::MissingCapability(
            "cloud-hypervisor has no host framebuffer; use qemu-desktop for GUI screenshots"
                .to_owned(),
        ))
    }

    async fn destroy(&self, handle: &VmHandle) -> Result<(), VmError> {
        if handle.control_socket_path.exists() {
            let _ = unix_http_put(&handle.control_socket_path, "/api/v1/vm.shutdown", b"").await;
        }
        let owned = self.children.lock().await.remove(&handle.vm_id);
        if let Some(mut child) = owned {
            kill_and_reap_child(&mut child).await;
        } else {
            // Keep the disk if the VMM may still be using it.
            stop_recorded_pid(handle.pid, handle.pid_start_ticks).await?;
        }
        if handle.primary_disk_path.exists() {
            tokio::fs::remove_file(&handle.primary_disk_path)
                .await
                .map_err(|source| VmError::Io {
                    op: "remove rootfs clone",
                    source,
                })?;
        }
        for file in [
            &handle.control_socket_path,
            &handle.runtime_dir.join("vm-config.json"),
            &handle.runtime_dir.join("vsock.sock"),
        ] {
            if file.exists() {
                let _ = tokio::fs::remove_file(file).await;
            }
        }
        Ok(())
    }
}

pub(crate) fn socket_wait_timeout(admission: AdmissionWrapper) -> Duration {
    match admission {
        AdmissionWrapper::Direct => Duration::from_secs(10),
        AdmissionWrapper::Cede { wait_secs, .. } => {
            Duration::from_secs(u64::from(wait_secs).saturating_add(15))
        }
    }
}

pub(crate) async fn wait_for_unix_socket_or_exit(
    path: &Path,
    child: &mut Child,
    timeout: Duration,
) -> Result<(), VmError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if path.exists() && UnixStream::connect(path).await.is_ok() {
            return Ok(());
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(VmError::CommandFailed {
                cmd: "vmm/admission launcher".to_owned(),
                code: status.code().unwrap_or(-1),
                stderr: format!(
                    "process exited before control socket {} became ready",
                    path.display()
                ),
            });
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(VmError::ControlProtocol(format!(
                "timed out after {}s waiting for control socket {}",
                timeout.as_secs(),
                path.display()
            )));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

pub(crate) async fn kill_and_reap_child(child: &mut Child) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    if let Some(pid) = child.id() {
        let _ = Command::new("kill")
            .arg("-TERM")
            .arg(pid.to_string())
            .status()
            .await;
    }
    let grace = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
    if grace.is_err() {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
}

/// Reports the state of a VM this process did not boot, from the PID recorded in its handle.
///
/// Fails if the PID cannot be proven to belong to the VM, so that an unrelated process is never
/// reported as a running VM.
pub(crate) fn inspect_recorded_pid(handle: &VmHandle) -> Result<VmRuntimeState, VmError> {
    let Some(pid) = handle.pid else {
        return Ok(VmRuntimeState::Prepared);
    };
    let reason = match check_pid(Path::new("/proc"), pid, handle.pid_start_ticks) {
        PidCheck::Match => return Ok(VmRuntimeState::Running),
        PidCheck::Dead | PidCheck::Mismatch => return Ok(VmRuntimeState::Stopped),
        PidCheck::Unverifiable => NO_START_TIME.to_owned(),
        PidCheck::ProbeError(reason) => reason,
    };
    Err(VmError::MissingCapability(format!(
        "cannot check pid {pid} of VM `{}`: {reason}",
        handle.vm_id
    )))
}

const NO_START_TIME: &str = "no process start time was recorded";

/// Result of [`terminate_verified_pid`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum TerminateOutcome {
    /// The recorded process was signalled and has exited.
    Terminated,
    /// The recorded process had already exited, so nothing was signalled. Another process may
    /// have its PID now.
    AlreadyGone,
    /// The process could not be identified, so nothing was signalled. It may still be running.
    Refused(String),
    /// The recorded process was identified, but a signal failed or it outlived `SIGKILL`.
    StillRunning(String),
}

/// Stops the process that had `pid` when `expected_start_ticks` was recorded: `SIGTERM`, then
/// `SIGKILL` after 3 seconds.
///
/// Never signals a process whose start time is unknown or different. Never falls back to
/// signalling by PID number. Always refuses on hosts other than Linux.
pub async fn terminate_verified_pid(
    pid: u32,
    expected_start_ticks: Option<u64>,
) -> TerminateOutcome {
    #[cfg(target_os = "linux")]
    return terminate_by_pidfd(pid, expected_start_ticks).await;
    #[cfg(not(target_os = "linux"))]
    return std::future::ready(TerminateOutcome::Refused(format!(
        "cannot verify pid {pid} (start time {expected_start_ticks:?}) on this host"
    )))
    .await;
}

#[cfg(target_os = "linux")]
async fn terminate_by_pidfd(pid: u32, expected_start_ticks: Option<u64>) -> TerminateOutcome {
    use rustix::io::Errno;
    use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};

    let Some(raw_pid) = i32::try_from(pid).ok().and_then(Pid::from_raw) else {
        return TerminateOutcome::Refused(format!("{pid} is not a valid pid"));
    };
    // Open the pidfd before checking the start time. It stays bound to one process, so once the
    // check passes, no signal below can reach a later process that reuses the PID.
    let pidfd = match pidfd_open(raw_pid, PidfdFlags::empty()) {
        Ok(pidfd) => pidfd,
        Err(Errno::SRCH) => return TerminateOutcome::AlreadyGone,
        Err(err) => return TerminateOutcome::Refused(format!("pidfd_open: {err}")),
    };
    let check = || check_pid(Path::new("/proc"), pid, expected_start_ticks);
    match check() {
        PidCheck::Match => {}
        PidCheck::Dead | PidCheck::Mismatch => return TerminateOutcome::AlreadyGone,
        PidCheck::Unverifiable => return TerminateOutcome::Refused(NO_START_TIME.to_owned()),
        PidCheck::ProbeError(reason) => return TerminateOutcome::Refused(reason),
    }

    for signal in [Signal::TERM, Signal::KILL] {
        match pidfd_send_signal(&pidfd, signal) {
            Ok(()) => {}
            // It exited before this signal.
            Err(Errno::SRCH) => return TerminateOutcome::Terminated,
            Err(err) => {
                return TerminateOutcome::StillRunning(format!("pidfd_send_signal: {err}"));
            }
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if matches!(check(), PidCheck::Dead | PidCheck::Mismatch) {
                return TerminateOutcome::Terminated;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    TerminateOutcome::StillRunning("did not exit after SIGKILL".to_owned())
}

/// Stops a process recorded in a [`VmHandle`]. Fails if it may still be running.
pub(crate) async fn stop_recorded_pid(
    pid: Option<u32>,
    start_ticks: Option<u64>,
) -> Result<(), VmError> {
    let Some(pid) = pid else {
        return Ok(());
    };
    match terminate_verified_pid(pid, start_ticks).await {
        TerminateOutcome::Terminated | TerminateOutcome::AlreadyGone => Ok(()),
        TerminateOutcome::Refused(reason) | TerminateOutcome::StillRunning(reason) => Err(
            VmError::ControlProtocol(format!("pid {pid} may still be running: {reason}")),
        ),
    }
}

fn is_safe_identifier(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
