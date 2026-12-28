use std::collections::HashMap;
use std::fmt::Write as _;
#[cfg(target_os = "linux")]
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::backend::{
    AdmissionWrapper, BootSpec, ClonePolicy, GuestOs, NetworkSpec, VmBackend, VmError,
    VmExitStatus, VmHandle, VmRuntimeState, VmSpec,
};
use crate::lease::{FileLock, PidCheck, check_pid, read_linux_pid_start_ticks};
#[cfg(target_os = "linux")]
use crate::lease::{has_exited, open_recorded_process};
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
            cede_binary: PathBuf::from("cede"),
            children: OwnedChildren::default(),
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
            .map_err(|source| VmError::Io {
                op: "create_dir_all(runtime_dir)",
                source,
            })?;

        let lock = RuntimeDirLock::acquire_vacant(&spec.runtime_dir).await?;

        let _used_cow =
            clone_rootfs_cow(base_rootfs_path, &rootfs_clone_path, spec.clone_policy).await?;

        tokio::fs::write(spec.runtime_dir.join("vm-config.json"), config_json)
            .await
            .map_err(|source| VmError::Io {
                op: "write vm-config.json",
                source,
            })?;

        let handle = VmHandle {
            vm_id: spec.vm_id.clone(),
            instance_id: Some(Uuid::new_v4().to_string()),
            backend: self.name().to_owned(),
            os: GuestOs::Linux,
            runtime_dir: spec.runtime_dir.clone(),
            primary_disk_path: rootfs_clone_path,
            control_socket_path: spec.runtime_dir.join("ch-api.sock"),
            pid: None,
            aux_pid: None,
            pid_start_ticks: None,
            aux_pid_start_ticks: None,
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
        let (program, args) = build_vmm_launch_argv(
            &self.cede_binary,
            spec.admission,
            &self.binary,
            &[
                "--api-socket".to_owned(),
                handle.control_socket_path.display().to_string(),
            ],
        );
        let (mut started, mut held) = (Vec::new(), None);
        let booted = async {
            let lock = held.insert(RuntimeDirLock::acquire_for_boot(handle).await?);
            let config_bytes = tokio::fs::read(handle.runtime_dir.join("vm-config.json"))
                .await
                .map_err(|source| VmError::Io {
                    op: "read vm-config.json",
                    source,
                })?;
            let vmm = self
                .children
                .spawn(handle, &handle.control_socket_path, &program, &args)
                .await?;
            started.push((&self.children, Arc::clone(&vmm)));
            (handle.pid, handle.pid_start_ticks) = (vmm.pid, vmm.start_ticks);
            lock.write_marker(handle)?;
            // Cede can queue the VMM for minutes. Do not block other teardowns meanwhile.
            held = None;

            let timeout = socket_wait_timeout(spec.admission);
            wait_for_unix_socket_or_exit(&handle.control_socket_path, &vmm, timeout).await?;
            unix_http_put(
                &handle.control_socket_path,
                "/api/v1/vm.create",
                &config_bytes,
            )
            .await?;
            unix_http_put(&handle.control_socket_path, "/api/v1/vm.boot", b"").await
        }
        .await;
        match booted {
            Ok(()) => Ok(()),
            Err(err) => Err(abort_boot(handle, held, &started, err).await),
        }
    }

    async fn inspect(&self, handle: &VmHandle) -> Result<VmRuntimeState, VmError> {
        self.children.inspect(handle).await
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
        let owned = self
            .children
            .find(&handle.vm_id, handle.pid, handle.pid_start_ticks)
            .await;
        // Keep the disk if the VMM may still be using it.
        if let Some(vmm) = owned {
            if vmm.serves_control_socket(lock.as_ref(), handle).await {
                let _ =
                    unix_http_put(&handle.control_socket_path, "/api/v1/vm.shutdown", b"").await;
            }
            self.children.stop(&handle.vm_id, &vmm, STOP_GRACE).await?;
        } else {
            // Send nothing to the socket: another VMM may be listening on it.
            stop_recorded_pid(handle.pid, handle.pid_start_ticks).await?;
        }
        let Some(lock) = lock else {
            return Ok(());
        };
        let files = vec![
            handle.primary_disk_path.clone(),
            handle.control_socket_path.clone(),
            handle.runtime_dir.join("vm-config.json"),
            handle.runtime_dir.join("vsock.sock"),
        ];
        lock.delete_files(handle, &[&self.children], files).await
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
    owned: &OwnedChild,
    timeout: Duration,
) -> Result<(), VmError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if path.exists() && UnixStream::connect(path).await.is_ok() {
            return Ok(());
        }
        let exited = owned.child.lock().await.try_wait();
        if let Some(status) = exited.map_err(|source| VmError::Io {
            op: "try_wait vmm/admission launcher",
            source,
        })? {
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

/// How long a process has to exit after each signal.
pub(crate) const STOP_GRACE: Duration = Duration::from_secs(3);

/// A child process and the identity that a [`VmHandle`] must have to control it.
#[derive(Debug)]
pub(crate) struct OwnedChild {
    pub(crate) pid: Option<u32>,
    pub(crate) start_ticks: Option<u64>,
    runtime_dir: PathBuf,
    child: Mutex<Child>,
}

impl OwnedChild {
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
        recorded == Some(InstanceMarker::of(handle))
            && matches!(self.child.lock().await.try_wait(), Ok(None))
            && handle.control_socket_path.exists()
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

    /// Starts `program` for `handle`, after removing a stale file at `socket`.
    pub(crate) async fn spawn(
        &self,
        handle: &VmHandle,
        socket: &Path,
        program: &Path,
        args: &[String],
    ) -> Result<Arc<OwnedChild>, VmError> {
        let mut children = self.0.lock().await;
        check_vacant(&children, &handle.vm_id)?;
        // Not `tokio::fs`, which could still remove a later VM's socket after cancellation.
        if let Err(source) = std::fs::remove_file(socket)
            && source.kind() != std::io::ErrorKind::NotFound
        {
            return Err(VmError::Io {
                op: "remove stale control socket",
                source,
            });
        }
        let child = Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|err| {
                VmError::MissingCapability(format!(
                    "failed to spawn `{}`: {err}",
                    program.display()
                ))
            })?;
        let pid = child.id();
        let owned = Arc::new(OwnedChild {
            pid,
            start_ticks: pid.and_then(read_linux_pid_start_ticks),
            runtime_dir: handle.runtime_dir.clone(),
            child: Mutex::new(child),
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

    /// Stops and reaps `owned`: `SIGTERM`, then `SIGKILL` after `grace`. Skips `SIGTERM` if
    /// `grace` is zero. Fails if the child may still be running.
    pub(crate) async fn stop(
        &self,
        vm_id: &str,
        owned: &Arc<OwnedChild>,
        grace: Duration,
    ) -> Result<(), VmError> {
        kill_and_reap_child(&mut *owned.child.lock().await, grace)
            .await
            .map_err(|source| VmError::Io {
                op: "stop and reap child process",
                source,
            })?;
        self.forget(vm_id, owned).await;
        Ok(())
    }

    async fn forget(&self, vm_id: &str, owned: &Arc<OwnedChild>) {
        let mut children = self.0.lock().await;
        if children.get(vm_id).is_some_and(|c| Arc::ptr_eq(c, owned)) {
            children.remove(vm_id);
        }
    }

    pub(crate) async fn inspect(&self, handle: &VmHandle) -> Result<VmRuntimeState, VmError> {
        let owned = self
            .find(&handle.vm_id, handle.pid, handle.pid_start_ticks)
            .await;
        let Some(owned) = owned else {
            return inspect_recorded_pid(handle);
        };
        match owned.child.lock().await.try_wait() {
            Ok(Some(_)) => Ok(VmRuntimeState::Stopped),
            Ok(None) => Ok(VmRuntimeState::Running),
            Err(source) => Err(VmError::Io {
                op: "try_wait vmm child",
                source,
            }),
        }
    }

    pub(crate) async fn wait(&self, handle: &VmHandle) -> Result<VmExitStatus, VmError> {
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
            let exited = owned.child.lock().await.try_wait();
            if let Some(status) = exited.map_err(|source| VmError::Io {
                op: "wait vmm child",
                source,
            })? {
                self.forget(&handle.vm_id, &owned).await;
                return Ok(VmExitStatus {
                    code: status.code().unwrap_or(-1),
                    clean_shutdown: status.success(),
                });
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn uses_dir(&self, runtime_dir: &Path) -> bool {
        let children = self.0.lock().await;
        children.values().any(|c| c.runtime_dir == runtime_dir)
    }
}

/// The VM using a runtime directory, stored in it as `.instance.json`. It has no PIDs
/// before `boot` or after a failed one.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct InstanceMarker {
    #[serde(default)]
    instance_id: Option<String>,
    pid: Option<u32>,
    pid_start_ticks: Option<u64>,
    aux_pid: Option<u32>,
    aux_pid_start_ticks: Option<u64>,
}

impl InstanceMarker {
    fn of(handle: &VmHandle) -> Self {
        Self {
            instance_id: handle.instance_id.clone(),
            pid: handle.pid,
            pid_start_ticks: handle.pid_start_ticks,
            aux_pid: handle.aux_pid,
            aux_pid_start_ticks: handle.aux_pid_start_ticks,
        }
    }

    /// Returns `true` if this marker has an instance ID and `own` does not have the same one.
    fn has_other_id(&self, own: &Self) -> bool {
        self.instance_id.is_some() && self.instance_id != own.instance_id
    }

    /// Returns `true` if this marker is for the VM of `own`. Without instance IDs, they must have a
    /// process in common.
    fn is_same_vm(&self, own: &Self) -> bool {
        if self.instance_id.is_some() || own.instance_id.is_some() {
            return self.instance_id == own.instance_id;
        }
        self == own
            || (self.pid.is_some()
                && (self.pid, self.pid_start_ticks) == (own.pid, own.pid_start_ticks))
            || (self.aux_pid.is_some()
                && (self.aux_pid, self.aux_pid_start_ticks)
                    == (own.aux_pid, own.aux_pid_start_ticks))
    }

    /// Returns `true` if a process named here may be running, ignoring those also in `stopped`.
    fn may_be_running(&self, stopped: &Self) -> bool {
        let vmm = |m: &Self| (m.pid, m.pid_start_ticks);
        let aux = |m: &Self| (m.aux_pid, m.aux_pid_start_ticks);
        [(vmm(self), vmm(stopped)), (aux(self), aux(stopped))]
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
        // Longer than a teardown holds the lock: 10 seconds for the control socket, then up to 6
        // for each of two processes.
        const TIMEOUT: Duration = Duration::from_secs(30);
        let path = runtime_dir.join(".runtime.lock");
        let lock = tokio::task::spawn_blocking(move || FileLock::acquire(&path, TIMEOUT))
            .await
            .map_err(|err| VmError::ControlProtocol(format!("runtime lock task: {err}")))??;
        Ok(Self {
            marker_path: runtime_dir.join(".instance.json"),
            _lock: lock,
        })
    }

    /// Locks the directory, or returns `None` if it does not exist.
    pub(crate) async fn acquire_existing(runtime_dir: &Path) -> Result<Option<Self>, VmError> {
        if !runtime_dir.exists() {
            return Ok(None);
        }
        Self::acquire(runtime_dir).await.map(Some)
    }

    /// Locks the directory for a new VM. Fails if another VM may be running in it.
    pub(crate) async fn acquire_vacant(runtime_dir: &Path) -> Result<Self, VmError> {
        let lock = Self::acquire(runtime_dir).await?;
        if lock
            .read_marker()?
            .is_some_and(|marker| marker.may_be_running(&InstanceMarker::default()))
        {
            return Err(VmError::InvalidSpec(format!(
                "a VM may still be running in {}; destroy it first",
                runtime_dir.display()
            )));
        }
        Ok(lock)
    }

    /// Locks the directory to boot `handle`. Also fails if another VM was prepared in it since.
    pub(crate) async fn acquire_for_boot(handle: &VmHandle) -> Result<Self, VmError> {
        let lock = Self::acquire_vacant(&handle.runtime_dir).await?;
        if lock
            .read_marker()?
            .is_some_and(|marker| marker.has_other_id(&InstanceMarker::of(handle)))
        {
            return Err(VmError::InvalidSpec(format!(
                "{} now belongs to another VM; prepare `{}` again",
                handle.runtime_dir.display(),
                handle.vm_id
            )));
        }
        Ok(lock)
    }

    /// Deletes `paths` and the marker, after the processes of `handle` have stopped. Deletes
    /// nothing if another VM uses the directory.
    ///
    /// Fails if the VM using it may be the one `handle` was copied from before boot.
    pub(crate) async fn delete_files(
        self,
        handle: &VmHandle,
        owners: &[&OwnedChildren],
        paths: Vec<PathBuf>,
    ) -> Result<(), VmError> {
        let mut in_use = false;
        for children in owners {
            in_use |= children.uses_dir(&handle.runtime_dir).await;
        }
        let (own, vm_id) = (InstanceMarker::of(handle), handle.vm_id.clone());
        // The blocking task owns the lock, so cancelling the caller cannot release it halfway.
        tokio::task::spawn_blocking(move || {
            let marker = self.read_marker()?.unwrap_or_default();
            let other_id = marker.has_other_id(&own);
            if in_use || other_id || marker.may_be_running(&own) {
                if own.pid.is_some() || (other_id && own.instance_id.is_some()) {
                    return Ok(());
                }
                return Err(VmError::InvalidSpec(format!(
                    "VM `{vm_id}` may be running but this handle has no pid; use the booted handle"
                )));
            }
            // Try every path. If one fails, keep the marker so that `destroy` can be repeated.
            let results: Vec<_> = paths.iter().map(|path| remove_path(path)).collect();
            results.into_iter().collect::<Result<(), _>>()?;
            self.remove_marker()
        })
        .await
        .map_err(|err| VmError::ControlProtocol(format!("runtime file removal: {err}")))?
    }

    fn read_marker(&self) -> Result<Option<InstanceMarker>, VmError> {
        match std::fs::read(&self.marker_path) {
            Ok(raw) => serde_json::from_slice(&raw).map(Some).map_err(|err| {
                VmError::ControlProtocol(format!("parse {}: {err}", self.marker_path.display()))
            }),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(VmError::Io {
                op: "read .instance.json",
                source,
            }),
        }
    }

    /// Records `handle` as the user of the directory.
    pub(crate) fn write_marker(&self, handle: &VmHandle) -> Result<(), VmError> {
        // Rename into place, so a crash cannot leave a partial marker.
        let partial = self.marker_path.with_extension("json.tmp");
        serde_json::to_vec(&InstanceMarker::of(handle))
            .map_err(std::io::Error::from)
            .and_then(|raw| std::fs::write(&partial, raw))
            .and_then(|()| std::fs::rename(&partial, &self.marker_path))
            .map_err(|source| VmError::Io {
                op: "write .instance.json",
                source,
            })
    }

    fn remove_marker(&self) -> Result<(), VmError> {
        remove_path(&self.marker_path)
    }
}

/// Removes a file or a directory tree. Succeeds if there is none.
fn remove_path(path: &Path) -> Result<(), VmError> {
    let removed = match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(err) => Err(err),
    };
    match removed {
        Err(source) if source.kind() != std::io::ErrorKind::NotFound => Err(VmError::Io {
            op: "remove runtime file",
            source,
        }),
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
/// stopped. If it fails or a child cannot be reaped, the handle and the marker keep the PIDs so that
/// `destroy` can clean up.
pub(crate) async fn abort_boot(
    handle: &mut VmHandle,
    held: Option<RuntimeDirLock>,
    started: &[(&OwnedChildren, Arc<OwnedChild>)],
    mut err: VmError,
) -> VmError {
    if started.is_empty() {
        return err;
    }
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
        let booted = InstanceMarker::of(handle);
        handle.clear_pids();
        let prepared = InstanceMarker::of(handle);
        // Claim the files again for a retry. The marker can lack a child whose write failed. Leave
        // it alone if another VM has replaced it, or a copy of this handle was booted meanwhile.
        let restored = match lock.read_marker() {
            Ok(Some(marker))
                if marker != prepared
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
    }
    err
}

async fn kill_and_reap_child(child: &mut Child, grace: Duration) -> std::io::Result<()> {
    if child.try_wait()?.is_some() {
        return Ok(());
    }
    if let Some(pid) = child.id().filter(|_| !grace.is_zero()) {
        let _ = Command::new("kill")
            .arg("-TERM")
            .arg(pid.to_string())
            .status()
            .await;
        if let Ok(exited) = tokio::time::timeout(grace, child.wait()).await {
            return exited.map(drop);
        }
    }
    child.start_kill()?;
    tokio::time::timeout(STOP_GRACE, child.wait())
        .await?
        .map(drop)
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
