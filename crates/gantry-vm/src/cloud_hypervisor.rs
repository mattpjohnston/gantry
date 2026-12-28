use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::process::Command;

use crate::backend::{
    AdmissionWrapper, BootSpec, ClonePolicy, GuestOs, NetworkSpec, VmBackend, VmError,
    VmExitStatus, VmHandle, VmRuntimeState, VmSpec,
};
use crate::probe::{HostReadiness, probe_host_readiness};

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

/// Linux KVM microVM backend powered by Cloud Hypervisor.
#[derive(Debug, Clone)]
pub struct CloudHypervisorBackend {
    binary: PathBuf,
    cede_binary: PathBuf,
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

        let mut cmd = build_vmm_command(
            &self.cede_binary,
            spec.admission,
            &self.binary,
            &[
                "--api-socket".to_owned(),
                handle.control_socket_path.display().to_string(),
            ],
        );
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());

        let child = cmd.spawn().map_err(|err| {
            VmError::MissingCapability(format!(
                "failed to spawn `{}`: {err}",
                self.binary.display()
            ))
        })?;
        handle.pid = child.id();

        wait_for_unix_socket(&handle.control_socket_path, Duration::from_secs(5)).await?;
        unix_http_put(
            &handle.control_socket_path,
            "/api/v1/vm.create",
            &config_bytes,
        )
        .await?;
        unix_http_put(&handle.control_socket_path, "/api/v1/vm.boot", b"").await?;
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
                "cannot wait on a VM that was never booted".to_owned(),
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
        if let Some(pid) = handle.pid {
            terminate_pid(pid).await;
        }
        if handle.primary_disk_path.exists() {
            tokio::fs::remove_file(&handle.primary_disk_path)
                .await
                .map_err(|source| VmError::Io {
                    op: "remove rootfs clone",
                    source,
                })?;
        }
        if handle.control_socket_path.exists() {
            let _ = tokio::fs::remove_file(&handle.control_socket_path).await;
        }
        let cfg = handle.runtime_dir.join("vm-config.json");
        if cfg.exists() {
            let _ = tokio::fs::remove_file(cfg).await;
        }
        let vsock = handle.runtime_dir.join("vsock.sock");
        if vsock.exists() {
            let _ = tokio::fs::remove_file(vsock).await;
        }
        Ok(())
    }
}

pub(crate) fn build_vmm_command(
    cede_binary: &Path,
    admission: AdmissionWrapper,
    vmm_binary: &Path,
    vmm_args: &[String],
) -> Command {
    match admission {
        AdmissionWrapper::Direct => {
            let mut cmd = Command::new(vmm_binary);
            cmd.args(vmm_args);
            cmd
        }
        AdmissionWrapper::Cede {
            need_mib,
            limit_mib,
            wait_secs,
        } => {
            let mut cmd = Command::new(cede_binary);
            cmd.arg("run")
                .arg("--service")
                .arg("--need-mib")
                .arg(need_mib.to_string())
                .arg("--limit-mib")
                .arg(limit_mib.to_string())
                .arg("--wait")
                .arg(format!("{wait_secs}s"))
                .arg("--")
                .arg(vmm_binary)
                .args(vmm_args);
            cmd
        }
    }
}

pub(crate) async fn wait_for_unix_socket(path: &Path, timeout: Duration) -> Result<(), VmError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if path.exists() && UnixStream::connect(path).await.is_ok() {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(VmError::ControlProtocol(format!(
                "timed out waiting for control socket {}",
                path.display()
            )));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn unix_http_put(socket: &Path, path: &str, body: &[u8]) -> Result<(), VmError> {
    let mut stream = UnixStream::connect(socket)
        .await
        .map_err(|source| VmError::Io {
            op: "connect cloud-hypervisor api socket",
            source,
        })?;
    let header = format!(
        "PUT {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(header.as_bytes())
        .await
        .map_err(|source| VmError::Io {
            op: "write cloud-hypervisor HTTP header",
            source,
        })?;
    if !body.is_empty() {
        stream.write_all(body).await.map_err(|source| VmError::Io {
            op: "write cloud-hypervisor HTTP body",
            source,
        })?;
    }
    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .await
        .map_err(|source| VmError::Io {
            op: "read cloud-hypervisor HTTP response",
            source,
        })?;
    let status_line = String::from_utf8_lossy(&resp)
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned();
    if status_line.contains(" 200 ") || status_line.contains(" 204 ") {
        return Ok(());
    }
    Err(VmError::ControlProtocol(format!(
        "PUT {path} failed: {status_line}"
    )))
}

pub(crate) fn is_linux_pid_running(pid: u32) -> bool {
    let stat_path = format!("/proc/{pid}/stat");
    let Ok(raw) = std::fs::read_to_string(stat_path) else {
        return false;
    };
    let Some((_, tail)) = raw.rsplit_once(')') else {
        return false;
    };
    let state = tail.trim_start().chars().next().unwrap_or('Z');
    state != 'Z' && state != 'X'
}

pub(crate) async fn terminate_pid(pid: u32) {
    if !is_linux_pid_running(pid) {
        return;
    }
    let _ = Command::new("kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status()
        .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while is_linux_pid_running(pid) && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if is_linux_pid_running(pid) {
        let _ = Command::new("kill")
            .arg("-KILL")
            .arg(pid.to_string())
            .status()
            .await;
    }
}

fn is_safe_identifier(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
