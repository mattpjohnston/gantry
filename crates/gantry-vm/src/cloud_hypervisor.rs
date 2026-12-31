use std::collections::{HashMap, VecDeque};
use std::ffi::OsStr;
use std::fmt::Write as _;
#[cfg(target_os = "linux")]
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus, Stdio};
use std::sync::{Arc, Mutex as SyncMutex, OnceLock, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::{ChildStderr, Command};
use tokio::sync::{Mutex, OnceCell, watch};
use uuid::Uuid;

use crate::backend::{
    AdmissionWrapper, BootSpec, ClonePolicy, GuestOs, LaunchMode, NetworkSpec, VmBackend, VmError,
    VmExitStatus, VmHandle, VmRuntimeState, VmSpec,
};
use crate::lease::{FileLock, PidCheck, check_pid, read_linux_pid_start_ticks};
#[cfg(target_os = "linux")]
use crate::lease::{has_exited, open_recorded_process};
use crate::probe::{HostReadiness, probe_host_readiness};

const HTTP_CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
/// `vm.create` and `vm.boot` synchronously read kernel/initrd, open cloned disks, and map guest
/// memory; allow headroom for shared-host disk IO contention or brief Cede throttling.
const VM_BOOT_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_HTTP_HEADERS: usize = 128;
const MAX_HTTP_LINE_BYTES: usize = 8 * 1024;
const MAX_HTTP_LINE_READ_LIMIT: u64 = MAX_HTTP_LINE_BYTES as u64 + 1;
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
            .map_err(|source| VmError::io("create_dir_all(rootfs parent)", source))?;
    }

    let reflink = Command::new("cp")
        .arg("--reflink=always")
        .arg(base_image)
        .arg(destination)
        .output()
        .await
        .map_err(|source| VmError::io("cp --reflink=always", source))?;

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
                .map_err(|source| VmError::io("copy base rootfs fallback", source))?;
            Ok(false)
        }
    }
}

/// Sends an HTTP/1.1 `PUT` over a Unix socket without waiting for server EOF (safe against
/// persistent `Connection: keep-alive` servers such as Cloud Hypervisor's `micro_http`).
pub async fn unix_http_put(socket: &Path, path: &str, body: &[u8]) -> Result<(), VmError> {
    unix_http_put_with_timeout(socket, path, body, HTTP_CONTROL_TIMEOUT, false).await
}

async fn unix_http_put_with_timeout(
    socket: &Path,
    path: &str,
    body: &[u8],
    timeout: Duration,
    lease_capped: bool,
) -> Result<(), VmError> {
    let make_err = |msg: String| {
        if lease_capped {
            VmError::BootTimedOut(msg)
        } else {
            VmError::ControlProtocol(msg)
        }
    };
    if timeout.is_zero() {
        return Err(make_err(format!(
            "PUT {path} skipped: boot timeout exceeded"
        )));
    }
    tokio::time::timeout(timeout, unix_http_put_inner(socket, path, body))
        .await
        .map_err(|_| make_err(format!("PUT {path} timed out after {}s", timeout.as_secs())))?
}

async fn unix_http_put_inner(socket: &Path, path: &str, body: &[u8]) -> Result<(), VmError> {
    let stream = UnixStream::connect(socket)
        .await
        .map_err(|source| VmError::io("connect cloud-hypervisor api socket", source))?;
    let (reader, mut writer) = stream.into_split();
    let header = format!(
        "PUT {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    writer
        .write_all(header.as_bytes())
        .await
        .map_err(|source| VmError::io("write cloud-hypervisor HTTP header", source))?;
    if !body.is_empty() {
        writer
            .write_all(body)
            .await
            .map_err(|source| VmError::io("write cloud-hypervisor HTTP body", source))?;
    }
    writer
        .flush()
        .await
        .map_err(|source| VmError::io("flush cloud-hypervisor HTTP request", source))?;

    let mut buf_reader = BufReader::new(reader);
    read_unix_http_response(&mut buf_reader, path).await
}

async fn read_bounded_http_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    op: &'static str,
    path: &str,
) -> Result<Option<String>, VmError> {
    let mut raw = Vec::new();
    let n = reader
        .take(MAX_HTTP_LINE_READ_LIMIT)
        .read_until(b'\n', &mut raw)
        .await
        .map_err(|source| VmError::io(op, source))?;
    if n == 0 {
        return Ok(None);
    }
    if raw.len() > MAX_HTTP_LINE_BYTES {
        return Err(VmError::ControlProtocol(format!(
            "PUT {path} HTTP line exceeded {MAX_HTTP_LINE_BYTES} bytes"
        )));
    }
    String::from_utf8(raw).map(Some).map_err(|err| {
        VmError::ControlProtocol(format!("PUT {path} invalid UTF-8 in HTTP line: {err}"))
    })
}

/// Parses an HTTP/1.1 response from a Cloud Hypervisor Unix API socket reader.
///
/// Bounds status/header line length, header count, and error body size so malformed or hostile
/// responses cannot force unbounded work or allocation.
pub async fn read_unix_http_response<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    path: &str,
) -> Result<(), VmError> {
    let Some(status_line) =
        read_bounded_http_line(reader, "read cloud-hypervisor HTTP status", path).await?
    else {
        return Err(VmError::ControlProtocol(format!(
            "PUT {path} closed without HTTP status"
        )));
    };

    let mut content_length: usize = 0;
    let mut header_count: usize = 0;
    loop {
        let Some(line) =
            read_bounded_http_line(reader, "read cloud-hypervisor HTTP header", path).await?
        else {
            break;
        };
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return Err(VmError::ControlProtocol(format!(
                "PUT {path} exceeded {MAX_HTTP_HEADERS} HTTP response headers"
            )));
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
        reader
            .read_exact(&mut resp_body)
            .await
            .map_err(|source| VmError::io("read cloud-hypervisor HTTP body", source))?;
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
/// Always passes `--stop-on-disconnect` when wrapping with Cede, so that Cede stops the VMM once the
/// `cede run` client disconnects from the Cede service. The death of this daemon does not by itself
/// stop the VMM: the client is a separate process and must exit or disconnect first. The VMM can
/// outlive the client by a few seconds, so the client's exit after a signal does not prove that the
/// VMM has stopped.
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
    cede: CedeCli,
    children: OwnedChildren,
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
            cede: CedeCli::default(),
            children: OwnedChildren::default(),
        }
    }

    /// Overrides the `cede` binary used when [`AdmissionWrapper::Cede`] is configured.
    #[must_use]
    pub fn with_cede_binary(mut self, cede_binary: impl Into<PathBuf>) -> Self {
        self.cede = CedeCli::new(cede_binary);
        self
    }

    /// Returns `true` if the installed `cede run` accepts `flag`, and `false` if Cede is absent.
    pub async fn cede_run_supports(&self, flag: &str) -> bool {
        self.cede.run_supports(flag).await
    }

    /// Returns the configured Cloud Hypervisor binary path.
    pub fn binary(&self) -> &Path {
        &self.binary
    }

    async fn prepare_locked(&self, spec: &VmSpec) -> Result<VmHandle, VmError> {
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
            .map_err(|source| VmError::io("create_dir_all(runtime_dir)", source))?;

        let lock = RuntimeDirLock::acquire_vacant(&spec.runtime_dir, &self.cede).await?;

        // Never write into a file of an earlier VM, which may have other names.
        let config_path = spec.runtime_dir.join("vm-config.json");
        remove_path(&rootfs_clone_path)?;
        remove_path(&config_path)?;
        let _used_cow =
            clone_rootfs_cow(base_rootfs_path, &rootfs_clone_path, spec.clone_policy).await?;

        tokio::fs::write(config_path, config_json)
            .await
            .map_err(|source| VmError::io("write vm-config.json", source))?;

        let handle = VmHandle {
            vm_id: spec.vm_id.clone(),
            instance_id: Some(Uuid::new_v4().to_string()),
            boot_id: None,
            backend: self.name().to_owned(),
            os: GuestOs::Linux,
            runtime_dir: spec.runtime_dir.clone(),
            primary_disk_path: rootfs_clone_path,
            control_socket_path: spec.runtime_dir.join("ch-api.sock"),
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
        let (backend, spec) = (self.clone(), spec.clone());
        run_to_completion(async move { backend.prepare_locked(&spec).await }).await
    }

    async fn boot(&self, handle: &mut VmHandle, spec: &VmSpec) -> Result<(), VmError> {
        let lease_deadline = spec
            .boot_timeout
            .and_then(|t| tokio::time::Instant::now().checked_add(t));
        let (program, args) = build_vmm_launch_argv(
            self.cede.binary(),
            spec.admission,
            &self.binary,
            &[
                "--api-socket".to_owned(),
                handle.control_socket_path.display().to_string(),
            ],
        );
        let (mut started, mut held) = (Vec::new(), None);
        let booted = async {
            let lock = held.insert(RuntimeDirLock::acquire_for_boot(handle, &self.cede).await?);
            let config_bytes = tokio::fs::read(handle.runtime_dir.join("vm-config.json"))
                .await
                .map_err(|source| VmError::io("read vm-config.json", source))?;
            let cede = self.cede.for_admission(spec.admission);
            ensure_boot_deadline(lease_deadline, "launching cloud-hypervisor")?;
            let (children, boot_id) = (&self.children, handle.next_boot_id());
            let cmd = LaunchCommand {
                program: &program,
                args: &args,
                cede,
                lease_deadline,
            };
            let vmm = launch_vmm(children, lock, handle, boot_id, &cmd).await?;
            started.push((children, Arc::clone(&vmm)));
            (handle.pid, handle.pid_start_ticks) = (vmm.pid, vmm.start_ticks);
            lock.write_launch_marker(handle, &vmm)?;
            // Cede can queue the VMM for minutes. Do not block other teardowns meanwhile.
            held = None;
            record_cede_job(handle, &vmm, lease_deadline).await?;

            ensure_boot_deadline(lease_deadline, "waiting for cloud-hypervisor socket")?;
            wait_for_unix_socket_or_exit(
                &handle.control_socket_path,
                &vmm,
                socket_wait_timeout(spec.admission),
                lease_deadline,
            )
            .await?;
            let (http_deadline, http_lease_capped) =
                earlier_deadline(VM_BOOT_TIMEOUT, lease_deadline);
            unix_http_put_with_timeout(
                &handle.control_socket_path,
                "/api/v1/vm.create",
                &config_bytes,
                capped_timeout(VM_BOOT_TIMEOUT, http_deadline),
                http_lease_capped,
            )
            .await?;
            unix_http_put_with_timeout(
                &handle.control_socket_path,
                "/api/v1/vm.boot",
                b"",
                capped_timeout(VM_BOOT_TIMEOUT, http_deadline),
                http_lease_capped,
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

    async fn screenshot(&self, _handle: &VmHandle, _output_path: &Path) -> Result<(), VmError> {
        Err(VmError::MissingCapability(
            "cloud-hypervisor has no host framebuffer; use qemu-desktop for GUI screenshots"
                .to_owned(),
        ))
    }

    async fn destroy(&self, handle: &VmHandle) -> Result<(), VmError> {
        let lock = RuntimeDirLock::acquire_existing(&handle.runtime_dir).await?;
        let target = self.children.identify(lock.as_ref(), handle).await?;
        // Keep the disk if the VMM may still be using it.
        let stopped = match target {
            VmmToStop::Owned(vmm) => {
                if vmm.serves_control_socket(lock.as_ref(), handle).await {
                    let socket = &handle.control_socket_path;
                    let shutdown = async {
                        let _ = unix_http_put(socket, "/api/v1/vm.shutdown", b"").await;
                        // `vm.shutdown` leaves the VMM running. Without Cede, a signal ends it.
                        if vmm.cede.is_some() {
                            let _ = unix_http_put(socket, "/api/v1/vmm.shutdown", b"").await;
                        }
                    };
                    let _ = tokio::time::timeout(HTTP_CONTROL_TIMEOUT, shutdown).await;
                }
                self.children.stop(&handle.vm_id, &vmm, STOP_GRACE).await?;
                vmm.stopped_launch(handle)
            }
            // Send nothing to the socket: another VMM may be listening on it.
            VmmToStop::Recorded(known) => stop_unowned_vmm(&self.cede, &known).await?,
        };
        let Some(lock) = lock else {
            return Ok(());
        };
        let files = vec![
            handle.primary_disk_path.clone(),
            handle.control_socket_path.clone(),
            handle.runtime_dir.join("vm-config.json"),
            handle.runtime_dir.join("vsock.sock"),
        ];
        lock.delete_files(handle, stopped, &self.cede, &[&self.children], files)
            .await
    }
}

/// Runs `work` as its own task, so that it finishes even if the caller is cancelled. Otherwise a
/// cancelled `prepare` would release its lock while a copy was still being written.
pub(crate) async fn run_to_completion<T: Send + 'static>(
    work: impl Future<Output = Result<T, VmError>> + Send + 'static,
) -> Result<T, VmError> {
    tokio::spawn(work)
        .await
        .map_err(|err| VmError::ControlProtocol(format!("background task: {err}")))?
}

/// Returns the earlier of `now + default` and `lease_deadline`, along with whether
/// `lease_deadline` is the binding limit.
fn earlier_deadline(
    default: Duration,
    lease_deadline: Option<tokio::time::Instant>,
) -> (Option<tokio::time::Instant>, bool) {
    match (
        tokio::time::Instant::now().checked_add(default),
        lease_deadline,
    ) {
        (Some(op), Some(lease)) if lease <= op => (Some(lease), true),
        (Some(op), _) => (Some(op), false),
        (None, Some(lease)) => (Some(lease), true),
        (None, None) => (None, false),
    }
}

fn capped_timeout(default: Duration, deadline: Option<tokio::time::Instant>) -> Duration {
    match deadline {
        Some(end) => default.min(end.saturating_duration_since(tokio::time::Instant::now())),
        None => default,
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

pub(crate) fn ensure_boot_deadline(
    deadline: Option<tokio::time::Instant>,
    step: &str,
) -> Result<(), VmError> {
    if deadline.is_some_and(|end| tokio::time::Instant::now() >= end) {
        return Err(VmError::BootTimedOut(format!(
            "boot deadline exceeded before {step}"
        )));
    }
    Ok(())
}

pub(crate) async fn wait_for_unix_socket_or_exit(
    path: &Path,
    owned: &OwnedChild,
    default_timeout: Duration,
    lease_deadline: Option<tokio::time::Instant>,
) -> Result<(), VmError> {
    let now = tokio::time::Instant::now();
    let (deadline, lease_capped) = earlier_deadline(default_timeout, lease_deadline);
    let wait_secs = deadline
        .map_or(default_timeout, |end| end.saturating_duration_since(now))
        .as_secs();
    let timed_out = || {
        let message = format!(
            "timed out after {wait_secs}s waiting for control socket {}",
            path.display()
        );
        if lease_capped {
            VmError::BootTimedOut(message)
        } else {
            VmError::ControlProtocol(message)
        }
    };
    loop {
        if deadline.is_some_and(|end| tokio::time::Instant::now() >= end) {
            return Err(timed_out());
        }
        if path.exists() && UnixStream::connect(path).await.is_ok() {
            if deadline.is_some_and(|end| tokio::time::Instant::now() >= end) {
                return Err(timed_out());
            }
            return Ok(());
        }
        let exited = owned.try_wait_child().await;
        if let Some(status) =
            exited.map_err(|source| VmError::io("try_wait vmm/admission launcher", source))?
        {
            return Err(VmError::CommandFailed {
                cmd: "vmm/admission launcher".to_owned(),
                code: status.code().unwrap_or(-1),
                stderr: format!(
                    "process exited before control socket {} became ready{}",
                    path.display(),
                    owned.stderr_detail().await
                ),
            });
        }
        let sleep_dur = match deadline {
            Some(end) => Duration::from_millis(25)
                .min(end.saturating_duration_since(tokio::time::Instant::now())),
            None => Duration::from_millis(25),
        };
        if sleep_dur.is_zero() {
            return Err(timed_out());
        }
        tokio::time::sleep(sleep_dur).await;
    }
}

/// How long a process has to exit after each signal.
pub(crate) const STOP_GRACE: Duration = Duration::from_secs(3);

/// Live children whose owning backend was dropped without `wait` or `destroy`, retained only so
/// later backend calls can reap them once they exit (never killed on drop).
static ORPHAN_CHILDREN: OnceLock<SyncMutex<Vec<Child>>> = OnceLock::new();

fn reap_orphans() {
    let Some(orphans) = ORPHAN_CHILDREN.get() else {
        return;
    };
    let mut guard = orphans.lock().unwrap_or_else(PoisonError::into_inner);
    guard.retain_mut(|child| matches!(child.try_wait(), Ok(None)));
}

fn reap_or_track_orphan(mut child: Child) {
    reap_orphans();
    if matches!(child.try_wait(), Ok(None)) {
        let orphans = ORPHAN_CHILDREN.get_or_init(SyncMutex::default);
        let mut guard = orphans.lock().unwrap_or_else(PoisonError::into_inner);
        guard.push(child);
    }
}

/// A child process and the identity that a [`VmHandle`] must have to control it.
#[derive(Debug)]
pub(crate) struct OwnedChild {
    pub(crate) pid: Option<u32>,
    pub(crate) start_ticks: Option<u64>,
    /// The [`VmHandle::instance_id`] that it was started for.
    instance_id: Option<String>,
    /// See [`InstanceMarker::boot_id`].
    boot_id: Option<String>,
    runtime_dir: PathBuf,
    child: Mutex<Option<Child>>,
    /// Set if the child is a `cede run` client and not the VMM itself.
    cede: Option<CedeClient>,
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if let Some(child) = self.child.get_mut().take() {
            reap_or_track_orphan(child);
        }
    }
}

impl OwnedChild {
    async fn try_wait_child(&self) -> std::io::Result<Option<ExitStatus>> {
        let mut guard = self.child.lock().await;
        let Some(child) = guard.as_mut() else {
            return Err(std::io::Error::other("child process handle already taken"));
        };
        child.try_wait()
    }

    async fn kill_child(&self) -> std::io::Result<()> {
        let mut guard = self.child.lock().await;
        let Some(child) = guard.as_mut() else {
            return Err(std::io::Error::other("child process handle already taken"));
        };
        child.kill()
    }

    /// Returns `true` if this child is what listens on the control socket of `handle`. It is not
    /// if it has exited, or if the locked directory records another VM.
    ///
    /// A failed check returns `false`. `OwnedChildren::stop` and `delete_files` repeat the checks
    /// and report the error.
    pub(crate) async fn serves_control_socket(
        &self,
        lock: Option<&RuntimeDirLock>,
        handle: &VmHandle,
    ) -> bool {
        let recorded = lock.and_then(|lock| lock.read_marker().ok().flatten());
        let own = InstanceMarker {
            boot_id: self.boot_id.clone(),
            ..InstanceMarker::of(handle)
        };
        recorded == Some(own)
            && matches!(self.try_wait_child().await, Ok(None))
            && handle.control_socket_path.exists()
    }

    /// What [`OwnedChildren::stop`] proved to have stopped, when it succeeded for this VMM of
    /// `handle`. That covers a job whose ID never reached the marker: the client had only one job.
    pub(crate) fn stopped_launch(&self, handle: &VmHandle) -> InstanceMarker {
        let own = InstanceMarker::of(handle);
        let client = self.cede.as_ref();
        InstanceMarker {
            cede_job_id: client
                .and_then(CedeClient::known_job_id)
                .or(own.cede_job_id),
            cede_job_pending: client.is_some(),
            spawn_pending: true,
            boot_id: self.boot_id.clone(),
            ..own
        }
    }

    /// Fails unless `handle` and `marker` are consistent with this VMM being the one that `handle`
    /// booted. Ignores the marker of another VM.
    ///
    /// Call this before anything is stopped.
    fn check_records(
        &self,
        handle: &VmHandle,
        marker: Option<&InstanceMarker>,
    ) -> Result<(), VmError> {
        let own = InstanceMarker::of(handle);
        let marker = marker.filter(|marker| !marker.has_other_id(&own));
        if self.instance_id != handle.instance_id {
            return Err(VmError::InvalidSpec(format!(
                "pid {:?} was not started for this handle of VM `{}`",
                self.pid, handle.vm_id
            )));
        }
        if marker.is_some_and(|m| m.boot_id.is_some() && m.boot_id != self.boot_id) {
            return Err(VmError::InvalidSpec(format!(
                "VM `{}` was booted again in {}; use the handle from that boot",
                handle.vm_id,
                handle.runtime_dir.display()
            )));
        }
        let launched = InstanceMarker {
            cede_job_id: self.cede.as_ref().and_then(CedeClient::known_job_id),
            launch_mode: match self.cede {
                Some(_) => LaunchMode::Cede,
                None => LaunchMode::Direct,
            },
            ..InstanceMarker::default()
        };
        own.check_known_launch(handle)?;
        launched.check_consistent(&own, handle)?;
        let Some(marker) = marker else {
            return Ok(());
        };
        marker.check_known_launch(handle)?;
        launched.check_consistent(marker, handle)?;
        own.check_consistent(marker, handle)?;
        // The marker of this very boot can lack the job ID: this process still owns its client.
        if marker.boot_id.is_none() && marker.lacks_job_id() && !marker.has_same_vmm(&own) {
            return Err(unproven_stop(handle, JOB_ID_NEVER_RECEIVED));
        }
        Ok(())
    }

    /// Waits up to `timeout` for the VMM to exit, and returns `false` if that was not proven.
    ///
    /// The VMM can outlive its `cede run` client. If the client exits without reporting the end of
    /// the job, this asks Cede for the rest of `timeout`, so that the guest keeps its time to shut
    /// down.
    pub(crate) async fn vmm_ends_within(&self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        let exited = self.exited_within(timeout).await;
        let Some(client) = &self.cede else {
            return matches!(exited, Ok(Some(_)));
        };
        if matches!(exited, Ok(Some(status)) if reports_job_end(status)) {
            return true;
        }
        while tokio::time::Instant::now() < deadline {
            let delay = if let Some(job_id) = client.known_job_id() {
                let state = tokio::time::timeout_at(deadline, client.cli.job_state(&job_id)).await;
                if matches!(state, Ok(Ok(CedeJobState::Stopped))) {
                    return true;
                }
                Duration::from_millis(100)
            } else {
                Duration::from_millis(50)
            };
            tokio::time::sleep_until(deadline.min(tokio::time::Instant::now() + delay)).await;
        }
        false
    }

    /// Waits up to `timeout` for the child to exit, and returns `None` if it did not. Polls, so
    /// that `inspect` and `wait` can use the child meanwhile.
    async fn exited_within(&self, timeout: Duration) -> Result<Option<ExitStatus>, VmError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let exited = self.try_wait_child().await;
            let exited = exited.map_err(|source| VmError::io("try_wait child process", source))?;
            if exited.is_some() || tokio::time::Instant::now() >= deadline {
                return Ok(exited);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// The captured end of the child's stderr, to append to an error. Empty if there is none.
    async fn stderr_detail(&self) -> String {
        match &self.cede {
            Some(client) => client.stderr_detail().await,
            None => String::new(),
        }
    }
}

/// How long one `cede` command other than `run` may take.
const CEDE_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
/// How long `cede run` has to print a receipt ID during boot. It prints one before it queues or
/// starts the job.
const CEDE_RECEIPT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long teardown waits for a receipt ID that boot did not get.
const CEDE_RECEIPT_GRACE: Duration = Duration::from_secs(2);
/// How long a cancelled job has to stop. Cede itself sends `SIGKILL` after 2 seconds.
const CEDE_STOP_TIMEOUT: Duration = Duration::from_secs(10);
/// Exit code of `cede run` if it failed itself, which a job can also return. Any other code comes
/// from the service, after the job ended or was refused.
const CEDE_CLIENT_FAILED: i32 = 1;
const MAX_CEDE_LINE_BYTES: usize = 1024;
const MAX_CEDE_TAIL_BYTES: usize = 2048;

/// Runs the optional `cede` program. Backends call it only for VMs launched through Cede.
#[derive(Debug, Clone)]
pub(crate) struct CedeCli {
    binary: PathBuf,
    run_help: Arc<OnceCell<String>>,
}

impl Default for CedeCli {
    fn default() -> Self {
        Self::new("cede")
    }
}

/// What `cede inspect` proves about a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CedeJobState {
    /// It ran, and every process in it has exited.
    Stopped,
    /// Cede refused it, or dropped it before it started.
    NeverStarted(String),
    Live(String),
    Unknown(String),
}

impl CedeCli {
    pub(crate) fn new(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
            run_help: Arc::default(),
        }
    }

    pub(crate) fn binary(&self) -> &Path {
        &self.binary
    }

    /// Returns `self` if `admission` launches the VMM through Cede.
    pub(crate) fn for_admission(&self, admission: AdmissionWrapper) -> Option<&Self> {
        matches!(admission, AdmissionWrapper::Cede { .. }).then_some(self)
    }

    /// Returns `true` if `cede run --help` lists `flag`. Remembers the help text once it was read,
    /// but not a failure to read it.
    pub(crate) async fn run_supports(&self, flag: &str) -> bool {
        let help = self
            .run_help
            .get_or_try_init(|| self.output(&["run", "--help"]))
            .await;
        help.is_ok_and(|text| {
            text.split_whitespace()
                .any(|word| word.trim_end_matches(',') == flag)
        })
    }

    async fn output(&self, args: &[&str]) -> Result<String, VmError> {
        let running = Command::new(&self.binary)
            .args(args)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output();
        let output = tokio::time::timeout(CEDE_COMMAND_TIMEOUT, running)
            .await
            .unwrap_or_else(|elapsed| Err(elapsed.into()))
            .map_err(|source| VmError::io("run cede", source))?;
        if !output.status.success() {
            return Err(VmError::CommandFailed {
                cmd: format!("cede {}", args.join(" ")),
                code: output.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// Asks Cede to stop a job. Success means only that Cede accepted the request.
    async fn cancel(&self, job_id: &str) -> Result<(), VmError> {
        self.output(&["cancel", job_id]).await.map(drop)
    }

    async fn job_report(
        &self,
        job_id: &str,
    ) -> Result<(CedeJobState, Option<VmExitStatus>), VmError> {
        parse_cede_job_report(&self.output(&["inspect", job_id, "--json"]).await?)
    }

    async fn job_state(&self, job_id: &str) -> Result<CedeJobState, VmError> {
        self.job_report(job_id).await.map(|(state, _)| state)
    }

    /// Polls until `cede inspect` proves that the job has stopped, returning the VMM exit status
    /// when reported. Fails if it does not stop in time.
    ///
    /// Accepts a job that never started only if `client_exited`: its `cede run` client returned by
    /// itself.
    async fn wait_until_stopped_outcome(
        &self,
        job_id: &str,
        client_exited: bool,
    ) -> Result<Option<VmExitStatus>, VmError> {
        let deadline = tokio::time::Instant::now() + CEDE_STOP_TIMEOUT;
        let mut delay = Duration::from_millis(50);
        loop {
            let unproven = match self.job_report(job_id).await {
                Ok((CedeJobState::Stopped, exit_status)) => return Ok(exit_status),
                Ok((CedeJobState::NeverStarted(_), _)) if client_exited => return Ok(None),
                Ok((state, _)) => format!("{state:?}"),
                Err(err) => err.to_string(),
            };
            if tokio::time::Instant::now() + delay >= deadline {
                return Err(VmError::ControlProtocol(format!(
                    "Cede job {job_id} may still be running: {unproven}"
                )));
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(1));
        }
    }

    /// Polls until `cede inspect` proves that the job has stopped. Fails if it does not in time.
    ///
    /// Accepts a job that never started only if `client_exited`: its `cede run` client returned by
    /// itself.
    async fn wait_until_stopped(&self, job_id: &str, client_exited: bool) -> Result<(), VmError> {
        self.wait_until_stopped_outcome(job_id, client_exited)
            .await
            .map(drop)
    }

    /// Stops a job whose `cede run` client is not a child of this process.
    async fn cancel_and_confirm(&self, job_id: &str) -> Result<(), VmError> {
        // Cancelling a finished job fails, so only `inspect` decides.
        let cancelled = self.cancel(job_id).await;
        let stopped = self.wait_until_stopped(job_id, false).await;
        stopped.map_err(|err| with_cancel_error(err, cancelled))
    }
}

fn with_cancel_error(err: VmError, cancelled: Result<(), VmError>) -> VmError {
    match cancelled {
        Ok(()) => err,
        Err(cancel_err) => VmError::ControlProtocol(format!("{err}; {cancel_err}")),
    }
}

/// Reads the output of `cede inspect --json`. Anything unexpected is [`CedeJobState::Unknown`].
pub fn parse_cede_job_state(raw: &str) -> Result<CedeJobState, VmError> {
    parse_cede_job_report(raw).map(|(state, _)| state)
}

fn parse_cede_job_report(raw: &str) -> Result<(CedeJobState, Option<VmExitStatus>), VmError> {
    let report: serde_json::Value = serde_json::from_str(raw)
        .map_err(|err| VmError::ControlProtocol(format!("parse cede inspect output: {err}")))?;
    let view = &report["view"];
    let (is_stale, state) = (view["stale"].as_bool(), view["state"].as_str());
    let outcome = &report["outcome"];
    let outcome_kind = outcome["kind"].as_str().unwrap_or_default();
    let summary = format!("state {state:?}, stale {is_stale:?}, outcome `{outcome_kind}`");
    let job_state = match (is_stale, state) {
        (Some(false), Some("completed")) if matches!(outcome_kind, "exited" | "signaled") => {
            CedeJobState::Stopped
        }
        (Some(false), Some(state @ ("deferred" | "cancelled" | "launch_failed")))
            if outcome_kind == state =>
        {
            CedeJobState::NeverStarted(summary)
        }
        (Some(false), Some("queued" | "starting" | "running" | "cancel_pending")) => {
            CedeJobState::Live(summary)
        }
        _ => CedeJobState::Unknown(summary),
    };
    let exit_status = if job_state == CedeJobState::Stopped {
        match outcome_kind {
            "exited" => outcome["code"]
                .as_u64()
                .and_then(|code| u8::try_from(code).ok())
                .map(i32::from)
                .map(|code| VmExitStatus {
                    code,
                    clean_shutdown: code == 0,
                }),
            "signaled" => outcome["signal"]
                .as_i64()
                .and_then(|sig| i32::try_from(sig).ok())
                .filter(|sig| *sig > 0)
                .map(|_| VmExitStatus {
                    code: -1,
                    clean_shutdown: false,
                }),
            _ => None,
        }
    } else {
        None
    };
    Ok((job_state, exit_status))
}

/// The `cede run` client of a VMM. The VMM runs in a scope of the Cede service, not below the
/// client, and can outlive it.
#[derive(Debug)]
struct CedeClient {
    cli: CedeCli,
    /// The ID from the first `cede: receipt <ID>` line. Its sender closes at the end of stderr.
    job_id: watch::Receiver<Option<String>>,
    stderr_tail: Arc<SyncMutex<VecDeque<u8>>>,
}

impl CedeClient {
    /// Starts a task that reads `stderr` to its end, so that neither Cede nor the VMM, which
    /// shares the pipe, can block on it.
    fn attach(cli: CedeCli, stderr: ChildStderr) -> Self {
        let (found, job_id) = watch::channel(None);
        let stderr_tail = Arc::default();
        tokio::spawn(drain_cede_stderr(stderr, found, Arc::clone(&stderr_tail)));
        Self {
            cli,
            job_id,
            stderr_tail,
        }
    }

    /// The job ID, if it was printed by now.
    fn known_job_id(&self) -> Option<String> {
        self.job_id.borrow().clone()
    }

    /// Waits up to `timeout` for the job ID. Returns `None` early if stderr ends without one.
    async fn job_id_within(&self, timeout: Duration) -> Option<String> {
        let mut job_id = self.job_id.clone();
        let _ = tokio::time::timeout(timeout, job_id.wait_for(Option::is_some)).await;
        self.known_job_id()
    }

    async fn stderr_detail(&self) -> String {
        // The last lines can still be in the pipe just after the client exits.
        let mut job_id = self.job_id.clone();
        let drained = async { while job_id.changed().await.is_ok() {} };
        let _ = tokio::time::timeout(Duration::from_millis(500), drained).await;
        let tail = self
            .stderr_tail
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let bytes: Vec<u8> = tail.iter().copied().collect();
        match String::from_utf8_lossy(&bytes).trim() {
            "" => String::new(),
            text => format!("; stderr: {text}"),
        }
    }

    /// Stops the job and waits for `client` to exit, giving it `grace` to do so by itself first.
    /// Fails if the VMM may still be running.
    ///
    /// Never signals a client that may still report the end of its job. A signalled client exits at
    /// once and leaves the VMM running.
    async fn stop(&self, client: &OwnedChild, grace: Duration) -> Result<(), VmError> {
        if let Some(status) = client.exited_within(grace).await?
            && reports_job_end(status)
        {
            return Ok(());
        }
        let job_id = self.job_id_within(CEDE_RECEIPT_GRACE).await;
        let (cancelled, patience) = match &job_id {
            Some(job_id) => (self.cli.cancel(job_id).await, CEDE_STOP_TIMEOUT),
            // stderr can end just before the client exits.
            None => (Ok(()), Duration::from_millis(250)),
        };
        if client.exited_within(patience).await?.is_none() {
            reap(client, Duration::ZERO).await?;
        }
        let Some(status) = client.exited_within(Duration::ZERO).await? else {
            return Err(VmError::ControlProtocol(
                "the cede client is still running".to_owned(),
            ));
        };
        let stopped = self.confirm_stopped(status).await;
        stopped.map_err(|err| with_cancel_error(err, cancelled))
    }

    /// Checks that the VMM is not running after the client exited with `status`.
    async fn confirm_stopped(&self, status: ExitStatus) -> Result<(), VmError> {
        if reports_job_end(status) {
            return Ok(());
        }
        if let Some(job_id) = self.job_id_within(CEDE_RECEIPT_GRACE).await {
            let exited = status.code().is_some();
            return self.cli.wait_until_stopped(&job_id, exited).await;
        }
        // The client may have sent its request before it failed, so the job may be running.
        Err(self.missing_job_id_error(status).await)
    }

    /// Resolves the VMM's exit status after its `cede run` client exited with `status`.
    ///
    /// If the client disconnected before reporting the job's end, waits for Cede to prove the job
    /// stopped and returns the VMM outcome from `cede inspect`. Refuses to fabricate a VMM exit
    /// status from the client's disconnect code when no VMM outcome is available.
    async fn wait_exit_status(&self, status: ExitStatus) -> Result<VmExitStatus, VmError> {
        if reports_job_end(status) {
            return Ok(VmExitStatus {
                code: status.code().unwrap_or(-1),
                clean_shutdown: status.success(),
            });
        }
        let Some(job_id) = self.job_id_within(CEDE_RECEIPT_GRACE).await else {
            return Err(self.missing_job_id_error(status).await);
        };
        let exited = status.code().is_some();
        self.cli
            .wait_until_stopped_outcome(&job_id, exited)
            .await?
            .ok_or_else(|| {
                VmError::ControlProtocol(format!(
                    "Cede job {job_id} ended without a VMM exit status after cede run exited with {status}"
                ))
            })
    }

    async fn missing_job_id_error(&self, status: ExitStatus) -> VmError {
        let detail = self.stderr_detail().await;
        VmError::ControlProtocol(format!(
            "the VMM may still be running: cede run ended with {status} and gave no job ID{detail}"
        ))
    }
}

/// Returns `true` if `status` of a `cede run` client came from the service, which sends it only
/// once the job has ended or was refused.
///
/// Excludes `1` (client error) and codes `>= 128` (signal exits such as `143` when `cede run`
/// receives `SIGTERM`), because the client can exit with `143` while the scoped VMM is still
/// running; those exits must be verified with `cede inspect`.
fn reports_job_end(status: ExitStatus) -> bool {
    status
        .code()
        .is_some_and(|code| code != CEDE_CLIENT_FAILED && code < 128)
}

async fn drain_cede_stderr(
    stderr: ChildStderr,
    found: watch::Sender<Option<String>>,
    tail: Arc<SyncMutex<VecDeque<u8>>>,
) {
    let mut reader = BufReader::new(stderr);
    let mut line = Vec::new();
    loop {
        let chunk = match reader.fill_buf().await {
            Ok(chunk) if !chunk.is_empty() => chunk,
            _ => break,
        };
        for &byte in chunk {
            if byte == b'\n' {
                announce_cede_job(&line, &found);
                line.clear();
            } else if line.len() < MAX_CEDE_LINE_BYTES {
                line.push(byte);
            }
        }
        {
            let mut tail = tail.lock().unwrap_or_else(PoisonError::into_inner);
            tail.extend(chunk);
            let excess = tail.len().saturating_sub(MAX_CEDE_TAIL_BYTES);
            tail.drain(..excess);
        }
        let used = chunk.len();
        reader.consume(used);
    }
    announce_cede_job(&line, &found);
}

/// Publishes the ID from a `cede: receipt <ID>` line. Ignores every line after the first one.
fn announce_cede_job(line: &[u8], found: &watch::Sender<Option<String>>) {
    let id = std::str::from_utf8(line)
        .ok()
        .and_then(|line| line.strip_prefix("cede: receipt "))
        .map(str::trim_end)
        // It becomes a command argument, so it must not look like an option.
        .filter(|id| is_safe_identifier(id, 64) && !id.starts_with('-'));
    if let Some(id) = id {
        found.send_if_modified(|known| {
            let is_first = known.is_none();
            if is_first {
                *known = Some(id.to_owned());
            }
            is_first
        });
    }
}

/// Records the job of a VMM that was just launched through Cede, in `handle` and the marker. Does
/// nothing for a VMM launched directly.
///
/// Call this without the runtime directory lock.
pub(crate) async fn record_cede_job(
    handle: &mut VmHandle,
    vmm: &OwnedChild,
    lease_deadline: Option<tokio::time::Instant>,
) -> Result<(), VmError> {
    let Some(client) = &vmm.cede else {
        return Ok(());
    };
    let (receipt_deadline, lease_capped) = earlier_deadline(CEDE_RECEIPT_TIMEOUT, lease_deadline);
    let receipt_timeout = capped_timeout(CEDE_RECEIPT_TIMEOUT, receipt_deadline);
    handle.cede_job_id = client.job_id_within(receipt_timeout).await;
    if handle.cede_job_id.is_none() {
        // Capture lease expiry before exit polling and stderr draining so diagnostic waits cannot
        // turn an infrastructure failure into a timeout.
        let lease_expired =
            lease_capped && receipt_deadline.is_some_and(|end| tokio::time::Instant::now() >= end);
        let exit_wait = capped_timeout(Duration::from_millis(250), lease_deadline);
        let exited = vmm.exited_within(exit_wait).await?;
        let detail = client.stderr_detail().await;
        return Err(match exited {
            Some(status) => VmError::CommandFailed {
                cmd: "cede run".to_owned(),
                code: status.code().unwrap_or(-1),
                stderr: format!("exited without a receipt ID{detail}"),
            },
            None if lease_expired => VmError::BootTimedOut(format!(
                "cede run printed no receipt ID before boot deadline{detail}"
            )),
            None => VmError::ControlProtocol(format!("cede run printed no receipt ID{detail}")),
        });
    }
    let lock = RuntimeDirLock::acquire(&handle.runtime_dir).await?;
    if lock.update_launch_marker(handle, vmm)? {
        return Ok(());
    }
    Err(VmError::InvalidSpec(format!(
        "{} was changed while `{}` was booting",
        handle.runtime_dir.display(),
        handle.vm_id
    )))
}

const JOB_ID_NEVER_RECEIVED: &str =
    "it was launched through Cede, but its job ID was never received";
const SPAWN_NEVER_RECORDED: &str =
    "one of its processes was about to be started, and nothing records whether it was";

/// The error for a VM whose records do not show what would prove that it has stopped.
fn unproven_stop(handle: &VmHandle, reason: &str) -> VmError {
    VmError::ControlProtocol(format!(
        "VM `{}` may still be running: {reason}; check `cede status` and `ps`, then delete {} by hand",
        handle.vm_id,
        handle.runtime_dir.display()
    ))
}

/// Completes a `handle` that a daemon recorded before a boot during which it died, with what the
/// marker of that same boot says about it. Any other handle is only checked: see [`recorded_job`].
///
/// Fails if a process may have been started that neither of them names.
fn recover_launch(handle: &VmHandle, marker: Option<&InstanceMarker>) -> Result<VmHandle, VmError> {
    let own = InstanceMarker::of(handle);
    let mut known = handle.clone();
    if let Some(marker) = marker.filter(|marker| marker.is_of_same_boot(&own)) {
        if own.aux_pid.is_none() {
            (known.aux_pid, known.aux_pid_start_ticks) = marker.aux_process();
        }
        if own.pid.is_none() && own.cede_job_id.is_none() {
            // The handle has the launch mode that was planned.
            known.launch_mode = marker.launch_mode;
            (known.pid, known.pid_start_ticks) = (marker.pid, marker.pid_start_ticks);
            known.cede_job_id.clone_from(&marker.cede_job_id);
        }
    }
    known.cede_job_id = recorded_job(&known, marker)?;
    Ok(known)
}

/// Completes a handle that a daemon recorded before a boot during which it died, from the driver's own
/// record of that boot. `destroy` does the same, but deletes that record. So save the result first,
/// or nothing can prove any more that the VMM has stopped.
///
/// Stops nothing. Fails if a process may have been started that no record names.
pub async fn resolve_recorded_launch(handle: &VmHandle) -> Result<VmHandle, VmError> {
    let lock = RuntimeDirLock::acquire_existing(&handle.runtime_dir).await?;
    let marker = lock
        .as_ref()
        .map_or(Ok(None), RuntimeDirLock::read_marker)?;
    recover_launch(handle, marker.as_ref())
}

/// Finds the Cede job that runs the VMM of `handle`, from the handle and the marker of its runtime
/// directory. Returns `None` if the VMM was launched directly or never booted.
///
/// Fails if they contradict each other, or if a VMM may have been launched through Cede but its job
/// is not known. Ignores the marker of another VM. Never returns the job of a marker that is not
/// proven to be for this VM.
fn recorded_job(
    handle: &VmHandle,
    marker: Option<&InstanceMarker>,
) -> Result<Option<String>, VmError> {
    let own = InstanceMarker::of(handle);
    let marker = marker.filter(|marker| !marker.has_other_id(&own));
    own.check_known_launch(handle)?;
    if let Some(marker) = marker {
        marker.check_known_launch(handle)?;
        own.check_consistent(marker, handle)?;
        if marker.spawn_pending {
            return Err(unproven_stop(handle, SPAWN_NEVER_RECORDED));
        }
        // It may be the reservation of a later boot, which the job in the handle says nothing about.
        if marker.lacks_job_id() && !marker.has_same_vmm(&own) {
            return Err(unproven_stop(handle, JOB_ID_NEVER_RECEIVED));
        }
    }
    let same_vmm = marker.filter(|marker| marker.has_same_vmm(&own));
    let job_id = own.cede_job_id.as_ref();
    if let Some(job_id) = job_id.or_else(|| same_vmm?.cede_job_id.as_ref()) {
        return Ok(Some(job_id.clone()));
    }
    if marker.is_some_and(|marker| marker.cede_job_id.is_some()) {
        let reason = "the Cede job in .instance.json is not proven to be its own";
        return Err(unproven_stop(handle, reason));
    }
    if own.lacks_job_id() || marker.is_some_and(InstanceMarker::lacks_job_id) {
        return Err(unproven_stop(handle, JOB_ID_NEVER_RECEIVED));
    }
    Ok(None)
}

/// The VMM of a handle whose records passed every check in [`OwnedChildren::identify`].
pub(crate) enum VmmToStop {
    /// Started by this process.
    Owned(Arc<OwnedChild>),
    /// Known only from the handle and the marker, which completed this copy of the handle.
    Recorded(Box<VmHandle>),
}

/// Stops the VMM of a VM that this process did not boot, and returns what it proved to have stopped.
/// Fails if the VMM may still be running. `known` is from [`VmmToStop::Recorded`].
pub(crate) async fn stop_unowned_vmm(
    cede: &CedeCli,
    known: &VmHandle,
) -> Result<InstanceMarker, VmError> {
    if let Some(job_id) = &known.cede_job_id {
        cede.cancel_and_confirm(job_id).await?;
    }
    // Under Cede this is only the client, whose job has ended.
    stop_recorded_pid(known.pid, known.pid_start_ticks).await?;
    Ok(InstanceMarker::of(known))
}

/// Why [`OwnedChildren::spawn`] returned no child.
#[derive(Debug)]
pub(crate) enum SpawnError {
    /// No process was created.
    NotStarted(VmError),
    /// A `cede run` client was created and then killed. The job it asked for may be running.
    LostClient(VmError),
}

impl From<SpawnError> for VmError {
    fn from(err: SpawnError) -> Self {
        match err {
            SpawnError::NotStarted(err) | SpawnError::LostClient(err) => err,
        }
    }
}

/// Process invocation parameters shared by `launch_vmm` and `OwnedChildren::spawn`.
pub(crate) struct LaunchCommand<'a> {
    pub(crate) program: &'a Path,
    pub(crate) args: &'a [String],
    pub(crate) cede: Option<&'a CedeCli>,
    pub(crate) lease_deadline: Option<tokio::time::Instant>,
}

/// Starts the VMM of `handle` and sets its launch mode and boot ID. Set `cmd.cede` if `cmd.program`
/// is `cede run`.
///
/// The VMM can run before anything about it is recorded. So the marker first reserves the launch,
/// which protects the disk if this daemon dies or cannot write the marker again. The reservation
/// stays if a `cede run` client was started but lost, and the handle then matches it. If nothing was
/// started, the handle names no VMM, and no boot unless its helper process is from this one.
pub(crate) async fn launch_vmm(
    children: &OwnedChildren,
    lock: &RuntimeDirLock,
    handle: &mut VmHandle,
    boot_id: String,
    cmd: &LaunchCommand<'_>,
) -> Result<Arc<OwnedChild>, VmError> {
    children.ensure_vacant(&handle.vm_id).await?;
    // Forget an earlier boot, or a retry after a failure below would use its ID again. A copy of the
    // handle from that boot would then name the VMM of the retry.
    let has_current_aux =
        handle.aux_pid.is_some() && handle.boot_id.as_deref() == Some(boot_id.as_str());
    if !has_current_aux {
        handle.boot_id = None;
        (handle.aux_pid, handle.aux_pid_start_ticks) = (None, None);
    }
    (handle.pid, handle.pid_start_ticks, handle.cede_job_id) = (None, None, None);
    handle.launch_mode = LaunchMode::Unknown;
    let launch_mode = match cmd.cede {
        Some(_) => LaunchMode::Cede,
        None => LaunchMode::Direct,
    };
    lock.reserve_launch(handle, &boot_id, launch_mode)?;
    let socket = &handle.control_socket_path;
    let boot = Some(boot_id.clone());
    let spawned = children.spawn(handle, socket, boot, cmd).await;
    match spawned {
        Ok(vmm) => {
            (handle.boot_id, handle.launch_mode) = (Some(boot_id), launch_mode);
            Ok(vmm)
        }
        Err(SpawnError::NotStarted(err)) => Err(lock.give_up_reservation(handle, err)),
        Err(SpawnError::LostClient(err)) => {
            (handle.boot_id, handle.launch_mode) = (Some(boot_id), launch_mode);
            Err(err)
        }
    }
}

/// Children started by one backend, by VM ID. A child stays here until it is reaped, so a
/// cancelled or failed teardown can be retried.
#[derive(Debug, Clone, Default)]
pub(crate) struct OwnedChildren(Arc<Mutex<HashMap<String, Arc<OwnedChild>>>>);

impl OwnedChildren {
    /// Fails if `vm_id` still has a child that was not waited for or destroyed.
    pub(crate) async fn ensure_vacant(&self, vm_id: &str) -> Result<(), VmError> {
        check_vacant(&*self.0.lock().await, vm_id)
    }

    /// Starts `cmd.program` for `handle`, after removing a stale file at `socket`. Set `cmd.cede`
    /// if `cmd.program` is `cede run`.
    ///
    /// Does not use Tokio's `Command::spawn`, which can also fail after it created the process and
    /// does not say so. Here only the stderr pipe of a `cede run` client can fail after that.
    pub(crate) async fn spawn(
        &self,
        handle: &VmHandle,
        socket: &Path,
        boot_id: Option<String>,
        cmd: &LaunchCommand<'_>,
    ) -> Result<Arc<OwnedChild>, SpawnError> {
        reap_orphans();
        let mut children = self.0.lock().await;
        check_vacant(&children, &handle.vm_id).map_err(SpawnError::NotStarted)?;
        // Not `tokio::fs`, which could still remove a later VM's socket after cancellation.
        if let Err(source) = std::fs::remove_file(socket)
            && source.kind() != std::io::ErrorKind::NotFound
        {
            return Err(SpawnError::NotStarted(VmError::io(
                "remove stale control socket",
                source,
            )));
        }
        // Recheck after locking and socket cleanup so contention cannot launch past the deadline.
        ensure_boot_deadline(cmd.lease_deadline, "spawning process")
            .map_err(SpawnError::NotStarted)?;
        let stderr = cmd.cede.map_or_else(Stdio::null, |_| Stdio::piped());
        let mut child = std::process::Command::new(cmd.program)
            .args(cmd.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .map_err(|err| {
                SpawnError::NotStarted(VmError::MissingCapability(format!(
                    "failed to spawn `{}`: {err}",
                    cmd.program.display()
                )))
            })?;
        // Only a `cede run` child has a stderr pipe.
        let stderr = child.stderr.take().map(adopt_child_stderr).transpose();
        let stderr = match stderr {
            Ok(stderr) => stderr,
            Err(err) => {
                drop(children);
                // Without its receipt the job cannot be followed. Cede stops the job once the client
                // is gone, but not at once, so this does not prove that no VMM is running.
                let cleanup_note = cleanup_lost_client(child).await;
                let detail = cleanup_note.map_or_else(String::new, |note| format!("; {note}"));
                return Err(SpawnError::LostClient(VmError::ControlProtocol(format!(
                    "lost the output of `{}`, so the VMM may still be running: {err}{detail}",
                    cmd.program.display()
                ))));
            }
        };
        let pid = child.id();
        let owned = Arc::new(OwnedChild {
            pid: Some(pid),
            start_ticks: read_linux_pid_start_ticks(pid),
            instance_id: handle.instance_id.clone(),
            boot_id,
            runtime_dir: handle.runtime_dir.clone(),
            child: Mutex::new(Some(child)),
            cede: cmd
                .cede
                .zip(stderr)
                .map(|(cli, stderr)| CedeClient::attach(cli.clone(), stderr)),
        });
        children.insert(handle.vm_id.clone(), Arc::clone(&owned));
        Ok(owned)
    }

    /// Returns the child of `vm_id` only if it is the process recorded in the handle. An older
    /// handle can have the same VM ID.
    pub(crate) async fn find(
        &self,
        vm_id: &str,
        pid: Option<u32>,
        start_ticks: Option<u64>,
    ) -> Option<Arc<OwnedChild>> {
        let children = self.0.lock().await;
        let owned = children.get(vm_id)?;
        (pid.is_some() && owned.pid == pid && owned.start_ticks == start_ticks)
            .then(|| Arc::clone(owned))
    }

    /// Finds the VMM that `destroy` must stop. Fails if the handle and the marker do not prove which
    /// one that is.
    ///
    /// Call this before anything of the VM is stopped, including its helper process.
    pub(crate) async fn identify(
        &self,
        lock: Option<&RuntimeDirLock>,
        handle: &VmHandle,
    ) -> Result<VmmToStop, VmError> {
        let marker = lock.map_or(Ok(None), RuntimeDirLock::read_marker)?;
        self.identify_with(marker.as_ref(), handle).await
    }

    async fn identify_with(
        &self,
        marker: Option<&InstanceMarker>,
        handle: &VmHandle,
    ) -> Result<VmmToStop, VmError> {
        let owned = self
            .find(&handle.vm_id, handle.pid, handle.pid_start_ticks)
            .await;
        if let Some(vmm) = owned {
            vmm.check_records(handle, marker)?;
            return Ok(VmmToStop::Owned(vmm));
        }
        let known = recover_launch(handle, marker)?;
        Ok(VmmToStop::Recorded(Box::new(known)))
    }

    /// Stops and reaps `owned`: `SIGTERM`, then `SIGKILL` after `grace`. Skips `SIGTERM` if
    /// `grace` is zero. Fails if the child may still be running. A `cede run` child is stopped by
    /// [`CedeClient::stop`] instead.
    pub(crate) async fn stop(
        &self,
        vm_id: &str,
        owned: &Arc<OwnedChild>,
        grace: Duration,
    ) -> Result<(), VmError> {
        reap_orphans();
        match &owned.cede {
            Some(client) => client.stop(owned, grace).await?,
            None => reap(owned, grace).await?,
        }
        self.forget(vm_id, owned).await;
        Ok(())
    }

    async fn forget(&self, vm_id: &str, owned: &Arc<OwnedChild>) {
        {
            let mut children = self.0.lock().await;
            if children.get(vm_id).is_some_and(|c| Arc::ptr_eq(c, owned)) {
                children.remove(vm_id);
            }
        }
        reap_orphans();
    }

    pub(crate) async fn inspect(
        &self,
        handle: &VmHandle,
        cede: &CedeCli,
    ) -> Result<VmRuntimeState, VmError> {
        reap_orphans();
        // Without the lock, which a teardown can hold for a minute. The marker is replaced by
        // rename, so it is never read half-written.
        let marker = read_marker_file(&handle.runtime_dir.join(MARKER_FILE))?;
        let (state, job_id) = match self.identify_with(marker.as_ref(), handle).await? {
            VmmToStop::Recorded(known) => (inspect_recorded_pid(&known)?, known.cede_job_id),
            VmmToStop::Owned(vmm) => match (vmm.exited_within(Duration::ZERO).await?, &vmm.cede) {
                (None, _) => return Ok(VmRuntimeState::Running),
                (Some(status), Some(client)) if !reports_job_end(status) => {
                    let job_id = client.known_job_id().or_else(|| handle.cede_job_id.clone());
                    let job_id =
                        job_id.ok_or_else(|| unproven_stop(handle, JOB_ID_NEVER_RECEIVED))?;
                    (VmRuntimeState::Stopped, Some(job_id))
                }
                (Some(_), _) => return Ok(VmRuntimeState::Stopped),
            },
        };
        // The job can outlive its client.
        let Some(job_id) = job_id.filter(|_| state != VmRuntimeState::Running) else {
            return Ok(state);
        };
        match cede.job_state(&job_id).await? {
            CedeJobState::Stopped => Ok(VmRuntimeState::Stopped),
            CedeJobState::NeverStarted(_) if state == VmRuntimeState::Stopped => {
                Ok(VmRuntimeState::Stopped)
            }
            CedeJobState::Live(_) => Ok(VmRuntimeState::Running),
            CedeJobState::NeverStarted(summary) | CedeJobState::Unknown(summary) => {
                Err(VmError::ControlProtocol(format!(
                    "cannot tell if Cede job {job_id} is running: {summary}"
                )))
            }
        }
    }

    pub(crate) async fn wait(&self, handle: &VmHandle) -> Result<VmExitStatus, VmError> {
        reap_orphans();
        let owned = self
            .find(&handle.vm_id, handle.pid, handle.pid_start_ticks)
            .await;
        let Some(owned) = owned else {
            return Err(VmError::MissingCapability(format!(
                "cannot observe real exit status for unowned VM `{}` (handle not booted by this process)",
                handle.vm_id
            )));
        };
        // Poll, so that inspect and destroy can use the child while this waits.
        loop {
            let exited = owned.try_wait_child().await;
            if let Some(status) = exited.map_err(|source| VmError::io("wait vmm child", source))? {
                let exit_status = match &owned.cede {
                    Some(client) => client.wait_exit_status(status).await?,
                    None => VmExitStatus {
                        code: status.code().unwrap_or(-1),
                        clean_shutdown: status.success(),
                    },
                };
                self.forget(&handle.vm_id, &owned).await;
                return Ok(exit_status);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn uses_dir(&self, runtime_dir: &Path) -> bool {
        let children = self.0.lock().await;
        children.values().any(|c| c.runtime_dir == runtime_dir)
    }
}

/// The VM using a runtime directory, stored in it as `.instance.json`. It has no PIDs or Cede job
/// before `boot` or after a failed one.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct InstanceMarker {
    #[serde(default)]
    instance_id: Option<String>,
    /// Unique to each boot, unlike `instance_id`: copies of a handle can be booted one after another.
    /// `None` before that, and in markers of older versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot_id: Option<String>,
    pid: Option<u32>,
    pid_start_ticks: Option<u64>,
    aux_pid: Option<u32>,
    aux_pid_start_ticks: Option<u64>,
    #[serde(default)]
    cede_job_id: Option<String>,
    /// A `cede run` client was started, or was about to be, and its job ID is not known yet. So
    /// nothing in the marker can prove that its job has stopped. `pid` is the client, if known.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    cede_job_pending: bool,
    /// A process other than a `cede run` client was about to be started, and may be running. Nothing
    /// names it: this is cleared once its PID is recorded, or if it was not started.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    spawn_pending: bool,
    #[serde(default)]
    launch_mode: LaunchMode,
}

impl InstanceMarker {
    fn from_json(raw: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(raw)
    }

    /// What `handle` records.
    fn of(handle: &VmHandle) -> Self {
        Self {
            instance_id: handle.instance_id.clone(),
            boot_id: handle.boot_id.clone(),
            pid: handle.pid,
            pid_start_ticks: handle.pid_start_ticks,
            aux_pid: handle.aux_pid,
            aux_pid_start_ticks: handle.aux_pid_start_ticks,
            cede_job_id: handle.cede_job_id.clone(),
            cede_job_pending: false,
            spawn_pending: false,
            launch_mode: handle.launch_mode,
        }
    }

    /// The helper process and its start time.
    pub(crate) fn aux_process(&self) -> (Option<u32>, Option<u64>) {
        (self.aux_pid, self.aux_pid_start_ticks)
    }

    /// Returns `true` if this marker shows that nothing was started: it is as `prepare` wrote it, or
    /// as a boot that failed and stopped everything restored it.
    fn is_clean_prepared(&self) -> bool {
        self.boot_id.is_none()
            && self.pid.is_none()
            && self.aux_pid.is_none()
            && self.cede_job_id.is_none()
            && self.launch_mode == LaunchMode::Unknown
            && !self.cede_job_pending
            && !self.spawn_pending
    }

    /// Returns `true` if this marker is proven to be from the boot that `own` was recorded for, so
    /// that what it names can be stopped for `own`.
    ///
    /// Until the VMM is reserved, the marker has no launch mode to compare: that boot has only come
    /// to its helper process. A clean marker names no boot at all. It still answers for one that was
    /// only planned, because a boot reserves the marker before it starts anything.
    fn is_of_same_boot(&self, own: &Self) -> bool {
        let same_instance = self.instance_id.is_some() && self.instance_id == own.instance_id;
        let same_boot = self.boot_id.is_some() && self.boot_id == own.boot_id;
        let precedes_vmm = self.launch_mode == LaunchMode::Unknown
            && self.pid.is_none()
            && self.cede_job_id.is_none()
            && !self.cede_job_pending;
        let clean_prepared_for_planned_boot = own.boot_id.is_some()
            && own.pid.is_none()
            && own.aux_pid.is_none()
            && own.cede_job_id.is_none()
            && self.is_clean_prepared();
        same_instance
            && ((same_boot && (self.launch_mode == own.launch_mode || precedes_vmm))
                || clean_prepared_for_planned_boot)
    }

    /// Returns `true` if both are proven to name the same VMM process. A PID without a start time
    /// proves nothing, because it can have been reused.
    fn has_same_vmm(&self, other: &Self) -> bool {
        let other_vm = self.instance_id.is_some()
            && other.instance_id.is_some()
            && self.instance_id != other.instance_id;
        !other_vm
            && self.pid.is_some()
            && self.pid_start_ticks.is_some()
            && self.names_same_pid(other)
    }

    fn names_same_pid(&self, other: &Self) -> bool {
        (self.pid, self.pid_start_ticks) == (other.pid, other.pid_start_ticks)
    }

    /// Returns `true` if the VMM was launched through Cede, but there is no ID to ask about its job.
    fn lacks_job_id(&self) -> bool {
        self.cede_job_pending
            || (self.launch_mode == LaunchMode::Cede && self.cede_job_id.is_none())
    }

    /// Returns `true` for legacy pre-P3c records (`pid` set, `launch_mode == LaunchMode::Unknown`,
    /// `cede_job_id == None`).
    ///
    /// Intentionally fails closed even after `pid` has exited: without `launch_mode` or
    /// `cede_job_id`, a dead PID could have been a `cede run` client whose Cede-managed VMM job is
    /// still running against the disk. Operators must check `cede status` and `ps` and delete the
    /// runtime directory by hand.
    fn has_unknown_launch(&self) -> bool {
        self.pid.is_some() && self.launch_mode == LaunchMode::Unknown && self.cede_job_id.is_none()
    }

    /// Validates that the record's launch declaration is self-consistent and complete enough to
    /// prove shutdown.
    ///
    /// Rejects contradictory records (`LaunchMode::Direct` with a Cede job or pending Cede job) as
    /// well as pre-P3c records where `pid` is set with `LaunchMode::Unknown` and no `cede_job_id`.
    /// Pre-P3c records intentionally fail closed even after `pid` exits, because the dead PID could
    /// have been a `cede run` client whose Cede job still runs; operators must inspect `cede status`
    /// and `ps` and delete the runtime directory by hand.
    fn check_known_launch(&self, handle: &VmHandle) -> Result<(), VmError> {
        if self.launch_mode == LaunchMode::Direct
            && (self.cede_job_id.is_some() || self.cede_job_pending)
        {
            let reason = "its record claims direct launch yet names a Cede job";
            return Err(unproven_stop(handle, reason));
        }
        if self.has_unknown_launch() {
            let reason = "an older version recorded its pid, which may be a `cede run` client";
            return Err(unproven_stop(handle, reason));
        }
        Ok(())
    }

    /// Fails if both records of the VM of `handle` cannot be about the same launch.
    fn check_consistent(&self, other: &Self, handle: &VmHandle) -> Result<(), VmError> {
        if let (Some(one), Some(another)) = (&self.cede_job_id, &other.cede_job_id)
            && one != another
        {
            let reason = format!("its records name two Cede jobs, {one} and {another}");
            return Err(unproven_stop(handle, &reason));
        }
        let launch_mode = |record: &Self| match record.cede_job_id {
            Some(_) => LaunchMode::Cede,
            None => record.launch_mode,
        };
        if matches!(
            (launch_mode(self), launch_mode(other)),
            (LaunchMode::Direct, LaunchMode::Cede) | (LaunchMode::Cede, LaunchMode::Direct)
        ) {
            let reason = "its records disagree on whether Cede launched it";
            return Err(unproven_stop(handle, reason));
        }
        Ok(())
    }

    /// Returns the Cede job if `cede inspect` proves that it has stopped.
    async fn stopped_job(&self, cede: &CedeCli) -> Option<String> {
        let job_id = self.cede_job_id.as_ref()?;
        matches!(cede.job_state(job_id).await, Ok(CedeJobState::Stopped)).then(|| job_id.clone())
    }

    /// Like [`Self::may_be_running`], with nothing stopped except what `cede inspect` proves.
    async fn is_in_use(&self, cede: &CedeCli) -> bool {
        self.may_be_running(&Self {
            cede_job_id: self.stopped_job(cede).await,
            ..Self::default()
        })
    }

    /// Returns `true` if this marker has an instance ID and `own` does not have the same one.
    fn has_other_id(&self, own: &Self) -> bool {
        self.instance_id.is_some() && self.instance_id != own.instance_id
    }

    /// Returns `true` if this marker is proven to be for the VM and the boot of `own`. Either record
    /// can lack the boot ID if an older version wrote it. They must then name the same VMM.
    fn is_proven_for(&self, own: &Self) -> bool {
        self.instance_id.is_some()
            && self.instance_id == own.instance_id
            && match (&self.boot_id, &own.boot_id) {
                (Some(boot), Some(own_boot)) => boot == own_boot,
                (None, None) => true,
                _ => self.has_same_vmm(own),
            }
    }

    /// Returns `true` if this marker is for the VM of `own`. Without instance IDs, they must have a
    /// process in common.
    fn is_same_vm(&self, own: &Self) -> bool {
        if self.instance_id.is_some() || own.instance_id.is_some() {
            return self.instance_id == own.instance_id;
        }
        (self.boot_id.is_some() && self.boot_id == own.boot_id)
            || self == own
            || self.has_same_vmm(own)
            || (self.aux_pid.is_some() && self.aux_process() == own.aux_process())
    }

    /// Returns `true` if a process or Cede job named here may be running, ignoring those also in
    /// `stopped`. Counts any other job as running: see [`Self::stopped_job`].
    ///
    /// `stopped` has a pending job only if the `cede run` client that this process owned proved that
    /// its launch is over, and a pending spawn only if this process reaped whatever it started. That
    /// says nothing about any other boot.
    fn may_be_running(&self, stopped: &Self) -> bool {
        // The same client PID never vouches for a job.
        let same_launch = self.instance_id == stopped.instance_id
            && self.boot_id.is_some()
            && self.boot_id == stopped.boot_id
            && (self.pid.is_none() || self.names_same_pid(stopped));
        let job_ended = stopped.cede_job_pending && same_launch && self.instance_id.is_some();
        let spawn_ended = stopped.spawn_pending && same_launch;
        let other_job = self.cede_job_id.is_some() && self.cede_job_id != stopped.cede_job_id;
        if other_job
            || self.has_unknown_launch()
            || (self.lacks_job_id() && !job_ended)
            || (self.spawn_pending && !spawn_ended)
        {
            return true;
        }
        let vmm = |m: &Self| (m.pid, m.pid_start_ticks);
        [
            (vmm(self), vmm(stopped)),
            (self.aux_process(), stopped.aux_process()),
        ]
        .into_iter()
        .filter(|(recorded, stopped)| recorded != stopped)
        .filter_map(|((pid, start_ticks), _)| Some((pid?, start_ticks)))
        .any(|(pid, start_ticks)| {
            !matches!(
                check_pid(Path::new("/proc"), pid, start_ticks),
                PidCheck::Dead | PidCheck::Mismatch
            )
        })
    }
}

/// Exclusive lock on a runtime directory, which separate backends and daemons can share. Held
/// while a VM is prepared, while a boot claims the directory, and for a whole teardown.
///
/// Never wait for this lock while holding an `OwnedChildren` or `OwnedChild` mutex.
///
/// The lock file is never deleted. Otherwise two holders could each lock a different file.
#[derive(Debug)]
pub(crate) struct RuntimeDirLock {
    marker_path: PathBuf,
    _lock: FileLock,
}

impl RuntimeDirLock {
    async fn acquire(runtime_dir: &Path) -> Result<Self, VmError> {
        // Longer than a teardown holds the lock: up to 30 seconds for the control socket, including
        // the default time for a guest to power down, up to 40 for a VMM under Cede, or 6 for one
        // that is not, and 6 for swtpm.
        const TIMEOUT: Duration = Duration::from_secs(90);
        let path = runtime_dir.join(".runtime.lock");
        let lock = tokio::task::spawn_blocking(move || FileLock::acquire(&path, TIMEOUT))
            .await
            .map_err(|err| VmError::ControlProtocol(format!("runtime lock task: {err}")))??;
        Ok(Self {
            marker_path: runtime_dir.join(MARKER_FILE),
            _lock: lock,
        })
    }

    /// Locks the directory, or returns `None` if it does not exist. Fails if that cannot be told.
    pub(crate) async fn acquire_existing(runtime_dir: &Path) -> Result<Option<Self>, VmError> {
        let exists = runtime_dir
            .try_exists()
            .map_err(|source| VmError::io("find runtime directory", source))?;
        if !exists {
            return Ok(None);
        }
        Self::acquire(runtime_dir).await.map(Some)
    }

    /// Runs `work` on a blocking thread that keeps the lock until `work` ends, even if the caller is
    /// cancelled. All blocking work under the lock goes through here.
    async fn run_blocking<T: Send + 'static>(
        self,
        work: impl FnOnce(&Self) -> Result<T, VmError> + Send + 'static,
    ) -> Result<T, VmError> {
        tokio::task::spawn_blocking(move || {
            // Moves in the whole guard. A closure that names only one of its fields captures only
            // that one, and the lock would stay with the caller.
            let lock = self;
            let result = work(&lock);
            drop(lock);
            result
        })
        .await
        .map_err(|err| VmError::ControlProtocol(format!("runtime directory task: {err}")))?
    }

    /// Locks the directory for a new VM. Fails if another VM may be running in it.
    pub(crate) async fn acquire_vacant(
        runtime_dir: &Path,
        cede: &CedeCli,
    ) -> Result<Self, VmError> {
        let lock = Self::acquire(runtime_dir).await?;
        let marker = lock.read_marker()?.unwrap_or_default();
        if marker.is_in_use(cede).await {
            return Err(VmError::InvalidSpec(format!(
                "a VM may still be running in {}; destroy it first",
                runtime_dir.display()
            )));
        }
        Ok(lock)
    }

    /// Locks the directory to boot `handle`. Also fails if another VM was prepared in it since, or
    /// if the VMM of an earlier boot may be running.
    pub(crate) async fn acquire_for_boot(
        handle: &VmHandle,
        cede: &CedeCli,
    ) -> Result<Self, VmError> {
        let lock = Self::acquire_vacant(&handle.runtime_dir, cede).await?;
        let own = InstanceMarker::of(handle);
        if own.is_in_use(cede).await {
            return Err(VmError::InvalidSpec(format!(
                "VM `{}` may still be running from an earlier boot; destroy it first",
                handle.vm_id
            )));
        }
        if lock
            .read_marker()?
            .is_some_and(|marker| marker.has_other_id(&own))
        {
            return Err(VmError::InvalidSpec(format!(
                "{} now belongs to another VM; prepare `{}` again",
                handle.runtime_dir.display(),
                handle.vm_id
            )));
        }
        Ok(lock)
    }

    /// Deletes `paths` and the marker, after everything in `stopped` was proven to have stopped for
    /// `handle`. Deletes nothing if another VM uses the directory.
    ///
    /// Fails if the VM using it may be the one that `handle` names, or was copied from before boot.
    pub(crate) async fn delete_files(
        self,
        handle: &VmHandle,
        mut stopped: InstanceMarker,
        cede: &CedeCli,
        owners: &[&OwnedChildren],
        paths: Vec<PathBuf>,
    ) -> Result<(), VmError> {
        let mut in_use = false;
        for children in owners {
            in_use |= children.uses_dir(&handle.runtime_dir).await;
        }
        let (own, vm_id) = (InstanceMarker::of(handle), handle.vm_id.clone());
        let marker = self.read_marker()?.unwrap_or_default();
        let other_id = marker.has_other_id(&own);
        if !other_id
            && marker.cede_job_id != stopped.cede_job_id
            && let Some(job_id) = marker.stopped_job(cede).await
        {
            stopped.cede_job_id = Some(job_id);
        }
        self.run_blocking(move |lock| {
            if in_use || other_id || marker.may_be_running(&stopped) {
                let same_id = marker.instance_id.is_some() && !other_id;
                if !same_id && (own.pid.is_some() || (other_id && own.instance_id.is_some())) {
                    return Ok(());
                }
                return Err(VmError::InvalidSpec(if own.pid.is_some() {
                    format!("VM `{vm_id}` may still be running under another pid or Cede job")
                } else {
                    format!(
                        "VM `{vm_id}` may be running but this handle has no pid; use the booted \
                         handle"
                    )
                }));
            }
            // Try every path. If one fails, keep the marker so that `destroy` can be repeated.
            let results: Vec<_> = paths.iter().map(|path| remove_path(path)).collect();
            results.into_iter().collect::<Result<(), _>>()?;
            remove_path(&lock.marker_path)
        })
        .await
    }

    fn read_marker(&self) -> Result<Option<InstanceMarker>, VmError> {
        read_marker_file(&self.marker_path)
    }

    /// Records `handle` as the user of the directory.
    pub(crate) fn write_marker(&self, handle: &VmHandle) -> Result<(), VmError> {
        self.write(&InstanceMarker::of(handle))
    }

    /// Records that a process is about to be started for `handle`: its VMM with `launch_mode`, or
    /// with [`LaunchMode::Unknown`] its helper process.
    pub(crate) fn reserve_launch(
        &self,
        handle: &VmHandle,
        boot_id: &str,
        launch_mode: LaunchMode,
    ) -> Result<(), VmError> {
        let through_cede = launch_mode == LaunchMode::Cede;
        self.write(&InstanceMarker {
            boot_id: Some(boot_id.to_owned()),
            cede_job_pending: through_cede,
            spawn_pending: !through_cede,
            launch_mode,
            ..InstanceMarker::of(handle)
        })
    }

    /// Withdraws [`Self::reserve_launch`] after `err` kept the process from being started. Returns
    /// the error to report.
    pub(crate) fn give_up_reservation(&self, handle: &VmHandle, err: VmError) -> VmError {
        match self.write_marker(handle) {
            Ok(()) => err,
            Err(marker_err) => VmError::ControlProtocol(format!(
                "{err}; restoring .instance.json failed: {marker_err}"
            )),
        }
    }

    /// Records `handle` after `vmm` was started for it. If that is a `cede run` client, its job is
    /// pending until the handle has its ID: see [`record_cede_job`].
    pub(crate) fn write_launch_marker(
        &self,
        handle: &VmHandle,
        vmm: &OwnedChild,
    ) -> Result<(), VmError> {
        self.write(&InstanceMarker {
            boot_id: vmm.boot_id.clone(),
            cede_job_pending: vmm.cede.is_some() && handle.cede_job_id.is_none(),
            ..InstanceMarker::of(handle)
        })
    }

    /// Writes the launch marker again, but only over one from the same boot, which can still be the
    /// reservation without a PID. Returns `false` if there is none.
    fn update_launch_marker(&self, handle: &VmHandle, vmm: &OwnedChild) -> Result<bool, VmError> {
        let own = InstanceMarker::of(handle);
        let is_current = self.read_marker()?.is_some_and(|marker| {
            marker.boot_id.is_some()
                && marker.boot_id == vmm.boot_id
                && marker.instance_id == own.instance_id
                && (marker.pid.is_none() || marker.names_same_pid(&own))
        });
        if is_current {
            self.write_launch_marker(handle, vmm)?;
        }
        Ok(is_current)
    }

    fn write(&self, marker: &InstanceMarker) -> Result<(), VmError> {
        // Rename into place, so a crash cannot leave a partial marker.
        let partial = self.marker_path.with_extension("json.tmp");
        serde_json::to_vec(marker)
            .map_err(std::io::Error::from)
            .and_then(|raw| std::fs::write(&partial, raw))
            .and_then(|()| std::fs::rename(&partial, &self.marker_path))
            .map_err(|source| VmError::io("write .instance.json", source))
    }

    /// See [`preserve_runtime_files_for_forensics`].
    fn preserve_files(&self, handle: &VmHandle, subdir: &str) -> Result<(), VmError> {
        let refuse = |reason: String| {
            let vm_id = &handle.vm_id;
            VmError::InvalidSpec(format!("cannot keep the files of VM `{vm_id}`: {reason}"))
        };
        let own = InstanceMarker::of(handle);
        let marker = self.read_marker()?;
        if marker.as_ref().is_some_and(|m| !m.is_proven_for(&own)) {
            let reason = "its runtime directory is recorded for another VM or another boot";
            return Err(refuse(reason.to_owned()));
        }
        let dir = &handle.runtime_dir;
        let disk_name = handle.primary_disk_path.file_name().and_then(OsStr::to_str);
        let (Some(instance_id), Some(disk_name)) = (&handle.instance_id, disk_name) else {
            return Err(refuse("its handle does not identify it".to_owned()));
        };
        // Missing if an earlier teardown got as far as deleting it.
        let disk = regular_file(&dir.join(disk_name))?.map(|meta| file_id(&meta));
        let kept = dir.join(subdir);
        if let Some(meta) = metadata_if_exists(&kept)? {
            let (copy, anchor, record) = if meta.is_dir() {
                (
                    regular_file(&kept.join(disk_name))?,
                    regular_file(&kept.join(KEPT_ANCHOR_FILE))?,
                    KeptProvenance::read(&kept)?,
                )
            } else {
                (None, None, None)
            };
            let is_own = |(copy, record): (std::fs::Metadata, KeptProvenance)| {
                let source = (record.source_disk_dev, record.source_disk_ino);
                record.instance_id == *instance_id
                    && record.boot_id == handle.boot_id
                    && record.disk_name == disk_name
                    && file_id(&copy) == (record.kept_disk_dev, record.kept_disk_ino)
                    && copy.len() == record.kept_disk_len
                    // Without it, a file that replaced the copy could have got the same inode.
                    && anchor.is_some_and(|anchor| file_id(&anchor) == file_id(&copy))
                    // Whoever writes to a shared file changes the evidence.
                    && file_id(&copy) != source
                    && disk.is_none_or(|disk| disk == source)
            };
            return copy
                .zip(record)
                .is_some_and(is_own)
                .then_some(())
                .ok_or_else(|| refuse(format!("{} is not a copy of its disk", kept.display())));
        }
        if marker.is_none() {
            return Err(refuse(
                "no .instance.json shows that they are its own".to_owned(),
            ));
        }
        let Some(source_disk) = disk else {
            return Err(refuse(format!("{disk_name} is missing")));
        };
        let partial = dir.join(partial_name(subdir));
        remove_path(&partial)?;
        let copy = || {
            let failed = |source| VmError::io("keep runtime files", source);
            copy_tree(dir, &partial, &[&kept, &partial]).map_err(failed)?;
            let copy = partial.join(disk_name);
            let kept_disk = regular_file(&copy)?
                .filter(|meta| file_id(meta) != source_disk)
                .ok_or_else(|| refuse(format!("{disk_name} was not copied")))?;
            std::fs::hard_link(&copy, partial.join(KEPT_ANCHOR_FILE)).map_err(failed)?;
            // Against writing to it by accident. Only its owner may read it, because the disk it was
            // copied from can be private. It can still be deleted with its directory.
            #[cfg(unix)]
            std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o400))
                .map_err(failed)?;
            let record = KeptProvenance {
                instance_id: instance_id.clone(),
                boot_id: handle.boot_id.clone(),
                disk_name: disk_name.to_owned(),
                source_disk_dev: source_disk.0,
                source_disk_ino: source_disk.1,
                kept_disk_dev: kept_disk.dev(),
                kept_disk_ino: kept_disk.ino(),
                kept_disk_len: kept_disk.len(),
            };
            record.write(&partial).map_err(failed)?;
            std::fs::rename(&partial, &kept).map_err(failed)
        };
        copy().inspect_err(|_| {
            // An incomplete copy only takes up space.
            let _ = remove_path(&partial);
        })
    }
}

/// A second name for the kept disk, beside it. While it exists, no other file can get the inode in
/// [`KeptProvenance`], even if the kept disk is deleted.
const KEPT_ANCHOR_FILE: &str = ".gantry-kept.anchor";

/// Recorded in a directory of kept files, so that no other directory is taken for one. The device
/// number of some filesystems changes when they are mounted again. The files are then still there,
/// but not accepted any more.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct KeptProvenance {
    instance_id: String,
    boot_id: Option<String>,
    disk_name: String,
    /// The disk of the VM, which teardown deletes.
    source_disk_dev: u64,
    source_disk_ino: u64,
    /// The private copy of it beside this record.
    kept_disk_dev: u64,
    kept_disk_ino: u64,
    kept_disk_len: u64,
}

impl KeptProvenance {
    const FILE: &str = ".gantry-kept.json";

    fn from_json(raw: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(raw)
    }

    /// Returns `None` if `dir` has no valid record.
    fn read(dir: &Path) -> Result<Option<Self>, VmError> {
        let path = dir.join(Self::FILE);
        if regular_file(&path)?.is_none() {
            return Ok(None);
        }
        let raw =
            std::fs::read(path).map_err(|source| VmError::io("read .gantry-kept.json", source))?;
        Ok(Self::from_json(&raw).ok())
    }

    fn write(&self, dir: &Path) -> std::io::Result<()> {
        std::fs::write(dir.join(Self::FILE), serde_json::to_vec(self)?)
    }
}

fn metadata_if_exists(path: &Path) -> Result<Option<std::fs::Metadata>, VmError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(VmError::io("read metadata of runtime file", source)),
    }
}

/// The metadata of a regular file. `None` if there is no file, or if it is something else, such as a
/// symlink.
fn regular_file(path: &Path) -> Result<Option<std::fs::Metadata>, VmError> {
    Ok(metadata_if_exists(path)?.filter(std::fs::Metadata::is_file))
}

/// The device and inode, which no two files have at the same time.
fn file_id(meta: &std::fs::Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

/// Where the files for `subdir` are collected until they are complete.
fn partial_name(subdir: &str) -> String {
    format!("{subdir}.tmp")
}

/// Copies the regular files below `from`, except hidden ones and those below `skip`.
fn copy_tree(from: &Path, to: &Path, skip: &[&Path]) -> std::io::Result<()> {
    let entries: Vec<_> = std::fs::read_dir(from)?.collect::<Result<_, _>>()?;
    std::fs::create_dir(to)?;
    for entry in entries {
        let (path, name, kind) = (entry.path(), entry.file_name(), entry.file_type()?);
        if skip.contains(&path.as_path()) {
            continue;
        }
        if kind.is_dir() {
            copy_tree(&path, &to.join(name), skip)?;
        } else if kind.is_file() && !name.as_encoded_bytes().starts_with(b".") {
            copy_regular_file(&path, &to.join(name))?;
        }
    }
    Ok(())
}

/// Copies `src` to the new file `dst`, with its permissions. Never a hard link: a later VM in the same
/// runtime directory could write through it. Shares the blocks if the filesystem can.
fn copy_regular_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    let not_a_file = || {
        let problem = format!("{} is not a regular file", src.display());
        std::io::Error::new(std::io::ErrorKind::InvalidInput, problem)
    };
    // Opening anything else, such as a FIFO, could block.
    if !std::fs::symlink_metadata(src)?.is_file() {
        return Err(not_a_file());
    }
    let mut source = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(src)?;
    let meta = source.metadata()?;
    if !meta.is_file() {
        return Err(not_a_file());
    }
    let mut copy = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(meta.mode() & 0o777)
        .open(dst)?;
    std::io::copy(&mut source, &mut copy).map(drop)
}

const MARKER_FILE: &str = ".instance.json";

/// Copies the files of a VM into `subdir` of its runtime directory, under the lock of that directory.
/// The copies outlive `destroy`, which is the only way to stop a VMM and deletes its disk, and a later
/// VM in the same directory. A guest that still runs can write to its disk meanwhile, so power it off
/// first if it answers.
///
/// Can be repeated. `subdir` appears only once it is complete, with a record of the VM and its disk.
/// An existing one is accepted only if that record matches, also after `destroy` has deleted the disk.
///
/// Fails, and changes nothing, if the directory is not recorded for the VM and boot of `handle`.
pub async fn preserve_runtime_files_for_forensics(
    handle: &VmHandle,
    subdir: &str,
) -> Result<(), VmError> {
    check_subdir(subdir)?;
    let Some(lock) = RuntimeDirLock::acquire_existing(&handle.runtime_dir).await? else {
        return Err(VmError::InvalidSpec(format!(
            "cannot keep the files of VM `{}`: {} is missing",
            handle.vm_id,
            handle.runtime_dir.display()
        )));
    };
    let (handle, subdir) = (handle.clone(), subdir.to_owned());
    lock.run_blocking(move |lock| lock.preserve_files(&handle, &subdir))
        .await
}

/// Deletes `subdir` of a runtime directory whose VM was destroyed, under the lock of that directory,
/// and what an interrupted [`preserve_runtime_files_for_forensics`] left of it. Succeeds if there is
/// none.
///
/// Deletes nothing if a VM is recorded in the directory: it then belongs to that VM. Never touches
/// anything else.
pub async fn remove_kept_subdir_if_vacant(runtime_dir: &Path, subdir: &str) -> Result<(), VmError> {
    check_subdir(subdir)?;
    let Some(lock) = RuntimeDirLock::acquire_existing(runtime_dir).await? else {
        return Ok(());
    };
    let paths = [subdir, &partial_name(subdir)].map(|name| runtime_dir.join(name));
    lock.run_blocking(move |lock| {
        if metadata_if_exists(&lock.marker_path)?.is_some() {
            return Ok(());
        }
        paths.iter().try_for_each(|path| remove_path(path))
    })
    .await
}

/// Fails unless `subdir` is a single, visible path component.
fn check_subdir(subdir: &str) -> Result<(), VmError> {
    if subdir.is_empty()
        || subdir.starts_with('.')
        || subdir.contains("..")
        || subdir.contains(['/', '\\'])
    {
        return Err(VmError::InvalidSpec(format!(
            "invalid runtime subdirectory {subdir:?}"
        )));
    }
    Ok(())
}

/// Validates a serialized `.instance.json` marker payload without exposing internal fields.
pub fn validate_instance_marker_json(raw: &[u8]) -> Result<(), VmError> {
    InstanceMarker::from_json(raw)
        .map(drop)
        .map_err(|err| VmError::ControlProtocol(format!("parse {MARKER_FILE}: {err}")))
}

/// Validates a serialized `.gantry-kept.json` forensics provenance payload without exposing
/// internal fields.
pub fn validate_kept_provenance_json(raw: &[u8]) -> Result<(), VmError> {
    KeptProvenance::from_json(raw)
        .map(drop)
        .map_err(|err| VmError::ControlProtocol(format!("parse {}: {err}", KeptProvenance::FILE)))
}

fn read_marker_file(path: &Path) -> Result<Option<InstanceMarker>, VmError> {
    match std::fs::read(path) {
        Ok(raw) => InstanceMarker::from_json(&raw)
            .map(Some)
            .map_err(|err| VmError::ControlProtocol(format!("parse {}: {err}", path.display()))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(VmError::io("read .instance.json", source)),
    }
}

/// Removes a file or a directory tree. Succeeds if there is none.
pub(crate) fn remove_path(path: &Path) -> Result<(), VmError> {
    let removed = match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(err) => Err(err),
    };
    match removed {
        Err(source) if source.kind() != std::io::ErrorKind::NotFound => {
            Err(VmError::io("remove runtime file", source))
        }
        _ => Ok(()),
    }
}

fn check_vacant(children: &HashMap<String, Arc<OwnedChild>>, vm_id: &str) -> Result<(), VmError> {
    if children.contains_key(vm_id) {
        return Err(VmError::InvalidSpec(format!(
            "VM `{vm_id}` is already booted; destroy it first"
        )));
    }
    Ok(())
}

/// Kills the children started by a failed boot, newest first, and returns the error to report.
///
/// Takes the runtime directory lock if the caller no longer holds it. If that fails, nothing is
/// stopped. If it fails or a child may still be running, the handle and the marker keep the PIDs and
/// the Cede job so that `destroy` can clean up.
pub(crate) async fn abort_boot(
    handle: &mut VmHandle,
    held: Option<RuntimeDirLock>,
    started: &[(&OwnedChildren, Arc<OwnedChild>)],
    err: VmError,
) -> VmError {
    let timed_out = matches!(err, VmError::BootTimedOut(_));
    let err = abort_boot_cleanup(handle, held, started, err).await;
    if timed_out {
        match err {
            VmError::BootTimedOut(_) => err,
            other => VmError::BootTimedOut(other.to_string()),
        }
    } else {
        err
    }
}

async fn abort_boot_cleanup(
    handle: &mut VmHandle,
    held: Option<RuntimeDirLock>,
    started: &[(&OwnedChildren, Arc<OwnedChild>)],
    mut err: VmError,
) -> VmError {
    if started.is_empty() {
        return err;
    }
    // The ID can arrive after `record_cede_job` gave up on it.
    let late_job_id = || {
        let mut clients = started.iter().filter_map(|(_, owned)| owned.cede.as_ref());
        clients.find_map(CedeClient::known_job_id)
    };
    handle.cede_job_id = handle.cede_job_id.take().or_else(late_job_id);
    let lock = match held {
        Some(lock) => lock,
        None => match RuntimeDirLock::acquire(&handle.runtime_dir).await {
            Ok(lock) => lock,
            Err(lock_err) => {
                return VmError::ControlProtocol(format!(
                    "{err}; the VM was not cleaned up and must be destroyed: {lock_err}"
                ));
            }
        },
    };
    let mut reaped = true;
    for (children, owned) in started.iter().rev() {
        if let Err(stop_err) = children.stop(&handle.vm_id, owned, Duration::ZERO).await {
            err = VmError::ControlProtocol(format!("{err}; cleanup failed: {stop_err}"));
            reaped = false;
        }
    }
    if reaped {
        let booted = InstanceMarker {
            boot_id: started.iter().find_map(|(_, owned)| owned.boot_id.clone()),
            cede_job_id: handle.cede_job_id.take().or_else(late_job_id),
            cede_job_pending: started.iter().any(|(_, owned)| owned.cede.is_some()),
            // A process that is not a `cede run` client either is in `started` or never ran.
            spawn_pending: true,
            ..InstanceMarker::of(handle)
        };
        handle.clear_pids();
        let prepared = InstanceMarker::of(handle);
        // Claim the files again for a retry. The marker can lack a child whose write failed. Leave
        // it alone if another VM has replaced it, or a copy of this handle was booted meanwhile.
        let restored = match lock.read_marker() {
            Ok(Some(marker))
                if marker != prepared
                    && (marker.boot_id.is_none() || marker.boot_id == booted.boot_id)
                    && marker.is_same_vm(&booted)
                    && !marker.may_be_running(&booted) =>
            {
                lock.write_marker(handle)
            }
            other => other.map(drop),
        };
        if let Err(marker_err) = restored {
            err = VmError::ControlProtocol(format!(
                "{err}; restoring .instance.json failed: {marker_err}"
            ));
        }
        return err;
    }
    handle.cede_job_id = handle.cede_job_id.take().or_else(late_job_id);
    let vmm = started.iter().find(|(_, owned)| owned.cede.is_some());
    if handle.cede_job_id.is_some()
        && let Some((_, vmm)) = vmm
        && let Err(marker_err) = lock.update_launch_marker(handle, vmm)
    {
        err = VmError::ControlProtocol(format!(
            "{err}; recording the Cede job failed: {marker_err}"
        ));
    }
    err
}

/// Converts a `std::process::ChildStderr` into a Tokio `ChildStderr`, catching runtime
/// misconfiguration panics (such as a Tokio runtime without `.enable_io()`) so `spawn` still kills
/// and reaps the child instead of leaking it on unwind.
fn adopt_child_stderr(stderr: std::process::ChildStderr) -> std::io::Result<ChildStderr> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ChildStderr::from_std(stderr)
    })) {
        Ok(result) => result,
        Err(payload) => {
            let message = if let Some(msg) = payload.downcast_ref::<&str>() {
                *msg
            } else if let Some(msg) = payload.downcast_ref::<String>() {
                msg.as_str()
            } else {
                "ChildStderr::from_std panicked"
            };
            Err(std::io::Error::other(message))
        }
    }
}

/// Keeps a `Child` tracked by `ORPHAN_CHILDREN` if its cleanup closure unwinds early.
struct ChildDropGuard(Option<Child>);

impl Drop for ChildDropGuard {
    fn drop(&mut self) {
        if let Some(child) = self.0.take() {
            reap_or_track_orphan(child);
        }
    }
}

/// Kills and reaps a `cede run` child whose stderr could not be adopted, within [`STOP_GRACE`].
///
/// Wraps `child` in [`ChildDropGuard`] and sends `SIGKILL` synchronously before scheduling the
/// blocking reap loop, so dropping `boot()` or discarding a queued blocking task on runtime
/// shutdown still kills and tracks the child without depending on Tokio's I/O or timer drivers.
///
/// Returns diagnostic detail when killing or reaping fails, or when the child outlives the grace
/// period (in which case it is moved to `ORPHAN_CHILDREN` so later calls can still reap it).
async fn cleanup_lost_client(child: Child) -> Option<String> {
    let mut guard = ChildDropGuard(Some(child));
    let child = guard.0.as_mut()?;
    if matches!(child.try_wait(), Ok(Some(_))) {
        guard.0.take();
        return None;
    }
    let kill_err = match child.kill() {
        Ok(()) => None,
        Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => None,
        Err(err) => Some(format!("kill failed: {err}")),
    };
    let task = tokio::task::spawn_blocking(move || cleanup_lost_client_blocking(guard, kill_err));
    match task.await {
        Ok(note) => note,
        Err(join_err) => Some(format!("cleanup task failed: {join_err}")),
    }
}

fn cleanup_lost_client_blocking(
    mut guard: ChildDropGuard,
    kill_err: Option<String>,
) -> Option<String> {
    let child = guard.0.as_mut()?;
    let combine = |kill_note: Option<String>, msg: String| match kill_note {
        Some(note) => format!("{note}; {msg}"),
        None => msg,
    };
    let deadline = std::time::Instant::now() + STOP_GRACE;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                guard.0.take();
                return kill_err;
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    if let Some(child) = guard.0.take() {
                        reap_or_track_orphan(child);
                    }
                    let msg = format!(
                        "child did not exit within {}s after SIGKILL",
                        STOP_GRACE.as_secs()
                    );
                    return Some(combine(kill_err, msg));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(wait_err) => {
                let msg = format!("wait failed: {wait_err}");
                return Some(combine(kill_err, msg));
            }
        }
    }
}

/// Sends `SIGTERM` first if `grace` is not zero and the child can be verified with a pidfd, which
/// only Linux has. Otherwise sends `SIGKILL` at once.
async fn reap(owned: &OwnedChild, grace: Duration) -> Result<(), VmError> {
    if owned.exited_within(Duration::ZERO).await?.is_some() {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    if !grace.is_zero()
        && let Some(pid) = owned.pid
        && let Ok(pidfd) = open_recorded_process(pid, owned.start_ticks)
        && rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::TERM).is_ok()
        && owned.exited_within(grace).await?.is_some()
    {
        return Ok(());
    }
    #[cfg(not(target_os = "linux"))]
    let _ = grace;
    let killed = owned.kill_child().await;
    killed.map_err(|source| VmError::io("kill child process", source))?;
    match owned.exited_within(STOP_GRACE).await? {
        Some(_) => Ok(()),
        None => Err(VmError::ControlProtocol(format!(
            "pid {:?} did not exit after SIGKILL",
            owned.pid
        ))),
    }
}

/// Reports the state of a VM this process did not boot, from the PID recorded in its handle.
///
/// Fails if the PID cannot be proven to belong to the VM, so that an unrelated process is never
/// reported as a running VM.
fn inspect_recorded_pid(handle: &VmHandle) -> Result<VmRuntimeState, VmError> {
    let Some(pid) = handle.pid else {
        return Ok(VmRuntimeState::Prepared);
    };
    match check_pid(Path::new("/proc"), pid, handle.pid_start_ticks) {
        PidCheck::Match => Ok(VmRuntimeState::Running),
        PidCheck::Dead | PidCheck::Mismatch => Ok(VmRuntimeState::Stopped),
        unproven => Err(VmError::MissingCapability(format!(
            "cannot check pid {pid} of VM `{}`: {unproven:?}",
            handle.vm_id
        ))),
    }
}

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
    return match open_recorded_process(pid, expected_start_ticks) {
        Ok(pidfd) => stop_by_pidfd(&pidfd).await,
        Err(PidCheck::Dead | PidCheck::Mismatch) => TerminateOutcome::AlreadyGone,
        Err(unproven) => TerminateOutcome::Refused(format!("{unproven:?}")),
    };
    #[cfg(not(target_os = "linux"))]
    return std::future::ready(TerminateOutcome::Refused(format!(
        "cannot verify pid {pid} (start time {expected_start_ticks:?}) on this host"
    )))
    .await;
}

#[cfg(target_os = "linux")]
async fn stop_by_pidfd(pidfd: &OwnedFd) -> TerminateOutcome {
    use rustix::io::Errno;
    use rustix::process::{Signal, pidfd_send_signal};

    for signal in [Signal::TERM, Signal::KILL] {
        match pidfd_send_signal(pidfd, signal) {
            Ok(()) => {}
            Err(Errno::SRCH) if signal == Signal::TERM => return TerminateOutcome::AlreadyGone,
            Err(Errno::SRCH) => return TerminateOutcome::Terminated,
            Err(err) => {
                return TerminateOutcome::StillRunning(format!("pidfd_send_signal: {err}"));
            }
        }
        let deadline = tokio::time::Instant::now() + STOP_GRACE;
        while tokio::time::Instant::now() < deadline {
            // If polling fails, assume that it is still running.
            if has_exited(pidfd) == Ok(true) {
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
        reap_orphans();
        return Ok(());
    };
    let outcome = terminate_verified_pid(pid, start_ticks).await;
    reap_orphans();
    match outcome {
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
