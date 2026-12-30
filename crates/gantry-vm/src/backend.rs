use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::probe::HostReadiness;

/// Errors returned by a [`VmBackend`].
#[derive(Debug, Error)]
pub enum VmError {
    #[error("invalid VM specification: {0}")]
    InvalidSpec(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("required host capability missing: {0}")]
    MissingCapability(String),

    #[error("I/O error during `{op}`: {source}")]
    Io {
        op: Cow<'static, str>,
        #[source]
        source: std::io::Error,
    },

    #[error("external command `{cmd}` exited with status {code}: {stderr}")]
    CommandFailed {
        cmd: String,
        code: i32,
        stderr: String,
    },

    #[error("hypervisor control protocol error: {0}")]
    ControlProtocol(String),

    #[error("VM boot timed out: {0}")]
    BootTimedOut(String),
}

impl VmError {
    pub fn io(op: impl Into<Cow<'static, str>>, source: std::io::Error) -> Self {
        Self::Io {
            op: op.into(),
            source,
        }
    }
}

/// Guest operating system targeted by a VM lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuestOs {
    Linux,
    Windows,
    MacOs,
}

/// OS-specific boot and disk template specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum BootSpec {
    /// Direct Linux kernel boot with raw ext4 rootfs (Cloud Hypervisor default).
    LinuxDirect {
        kernel_path: PathBuf,
        initramfs_path: Option<PathBuf>,
        base_rootfs_path: PathBuf,
        #[serde(default)]
        extra_cmdline: String,
    },
    /// UEFI + Secure Boot + optional `swtpm` 2.0 boot on QEMU `q35` (Windows 11 Pro & Linux desktop GUI).
    QemuUefi {
        base_disk_path: PathBuf,
        ovmf_code_path: PathBuf,
        base_nvram_path: PathBuf,
        base_tpm_dir: Option<PathBuf>,
        secure_boot: bool,
        hyperv_enlightenments: bool,
    },
    /// Apple Silicon `Virtualization.framework` macOS guest bundle (Milestone 2 `gantry-vz-helper`).
    MacOsVz {
        bundle_path: PathBuf,
        auxiliary_storage_path: PathBuf,
    },
}

/// Parameters for a host-filtered TAP device attached to a VM in `NetworkSpec::Filtered` mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilteredTapConfig {
    pub tap_device: String,
    pub guest_ip: Ipv4Addr,
    pub host_ip: Ipv4Addr,
    pub cache_proxy_port: Option<u16>,
    pub allow_host_dns: bool,
}

/// Three explicit guest networking tiers.
///
/// `None` and `Mediated` attach **no guest NIC at all** (`eth0` absent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
pub enum NetworkSpec {
    /// Fully air-gapped: no guest NIC, only host `vsock`/serial control & bounded artifact export.
    #[default]
    None,
    /// No guest NIC: guest reaches only named host brokers over `vsock` (LLM/MCP UDS proxy, mirror).
    Mediated {
        vsock_cid: u32,
        services: Vec<String>,
    },
    /// Filtered public internet via per-lease TAP and strict `nftables` blocking LAN/Tailscale/metadata/IPv6.
    Filtered(FilteredTapConfig),
}

/// Virtual display configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum DisplaySpec {
    #[default]
    None,
    VirtualConsole {
        width: u32,
        height: u32,
    },
}

/// Copy-on-write cloning policy for base disk images.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ClonePolicy {
    /// Fail closed if instant copy-on-write reflink (`FICLONE`) is unavailable; never silently trigger a multi-GB copy.
    #[default]
    ReflinkOnly,
    /// Permit falling back to a full file copy when reflink is unsupported (explicitly budgeted).
    AllowFullCopy,
}

/// Optional host resource admission wrapper placed around the foreground VMM process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum AdmissionWrapper {
    /// Launch VMM directly (tests or hosts without Cede).
    #[default]
    Direct,
    /// Launch foreground VMM inside a Cede-supervised cgroup v2 scope (`cede run --service ...`).
    Cede {
        need_mib: u32,
        limit_mib: u32,
        wait_secs: u32,
    },
}

/// Workload-agnostic bootstrap payload executed inside an ephemeral VM.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct GuestWorkload {
    pub entrypoint: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub secret_env: BTreeMap<String, String>,
}

impl fmt::Debug for GuestWorkload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_keys: Vec<&str> = self.secret_env.keys().map(String::as_str).collect();
        f.debug_struct("GuestWorkload")
            .field("entrypoint", &self.entrypoint)
            .field("env", &self.env)
            .field("secret_env_keys", &redacted_keys)
            .finish()
    }
}

/// Complete specification for booting a single disposable VM across any supported OS backend.
#[derive(Clone, PartialEq, Eq)]
pub struct VmSpec {
    pub vm_id: String,
    pub os: GuestOs,
    pub vcpus: NonZeroU32,
    pub memory_mib: NonZeroU32,
    pub runtime_dir: PathBuf,
    pub boot: BootSpec,
    pub network: NetworkSpec,
    pub display: DisplaySpec,
    pub clone_policy: ClonePolicy,
    pub admission: AdmissionWrapper,
    /// Optional remaining startup budget (e.g. from a lease's hard TTL).
    pub boot_timeout: Option<Duration>,
    pub virtio_fs_socket: Option<PathBuf>,
    pub workload: GuestWorkload,
}

impl fmt::Debug for VmSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmSpec")
            .field("vm_id", &self.vm_id)
            .field("os", &self.os)
            .field("vcpus", &self.vcpus)
            .field("memory_mib", &self.memory_mib)
            .field("runtime_dir", &self.runtime_dir)
            .field("boot", &self.boot)
            .field("network", &self.network)
            .field("display", &self.display)
            .field("clone_policy", &self.clone_policy)
            .field("admission", &self.admission)
            .field("boot_timeout", &self.boot_timeout)
            .field("virtio_fs_socket", &self.virtio_fs_socket)
            .field("workload", &self.workload)
            .finish()
    }
}

/// How a recorded VMM was started, which decides what proves that it has stopped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchMode {
    /// Not booted, or recorded by a version that did not save the mode. In the second case `pid`
    /// may be a `cede run` client, so teardown refuses to signal it or to delete the disk.
    #[default]
    Unknown,
    /// `pid` is the VMM.
    Direct,
    /// `pid` is a `cede run` client. Only the end of its job proves that the VMM has stopped.
    Cede,
}

/// Handle to a prepared or running disposable VM instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmHandle {
    pub vm_id: String,
    /// Unique to each `prepare`. Tells this VM from others that used the same VM ID and runtime
    /// directory.
    #[serde(default)]
    pub instance_id: Option<String>,
    /// Unique to each boot. A caller that may die during `boot` can set it and record it beforehand:
    /// `destroy` then finds the VMM through the driver's own record of the same boot. Otherwise
    /// `boot` sets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    pub backend: String,
    pub os: GuestOs,
    pub runtime_dir: PathBuf,
    pub primary_disk_path: PathBuf,
    pub control_socket_path: PathBuf,
    pub pid: Option<u32>,
    /// Optional auxiliary helper process (for example, per-lease `swtpm` daemon).
    pub aux_pid: Option<u32>,
    /// Start time of `pid` in clock ticks since boot. Without it, `destroy` on a handle from
    /// another process refuses to signal `pid`.
    #[serde(default)]
    pub pid_start_ticks: Option<u64>,
    /// Start time of `aux_pid` in clock ticks since boot. Same rule as `pid_start_ticks`.
    #[serde(default)]
    pub aux_pid_start_ticks: Option<u64>,
    /// Cede job that runs the VMM, or `None` if it was launched directly. `pid` is then only the
    /// `cede run` client, which can exit before the VMM does.
    #[serde(default)]
    pub cede_job_id: Option<String>,
    /// How `pid` was started. [`LaunchMode::Unknown`] until `boot`.
    #[serde(default)]
    pub launch_mode: LaunchMode,
}

impl VmHandle {
    /// The ID for a boot of this handle that is about to start: the one that the caller has set, or
    /// a new one if there is none or an earlier boot has used it.
    pub(crate) fn next_boot_id(&self) -> String {
        let unused = self.pid.is_none()
            && self.aux_pid.is_none()
            && self.cede_job_id.is_none()
            && self.launch_mode == LaunchMode::Unknown;
        let chosen = self.boot_id.clone().filter(|_| unused);
        chosen.unwrap_or_else(|| Uuid::new_v4().to_string())
    }

    /// Forgets the last boot with both processes and the Cede job. Call this only once all of them
    /// have stopped.
    pub(crate) fn clear_pids(&mut self) {
        self.boot_id = None;
        self.pid = None;
        self.aux_pid = None;
        self.pid_start_ticks = None;
        self.aux_pid_start_ticks = None;
        self.cede_job_id = None;
        self.launch_mode = LaunchMode::Unknown;
    }
}

/// Observed runtime state returned by [`VmBackend::inspect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmRuntimeState {
    Prepared,
    Running,
    Stopped,
}

/// Exit outcome of a completed disposable VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmExitStatus {
    pub code: i32,
    pub clean_shutdown: bool,
}

/// Pluggable hypervisor / isolation backend trait across Linux, Windows 11, and macOS drivers.
#[async_trait]
pub trait VmBackend: Send + Sync {
    /// Human-readable backend identifier (e.g. `"cloud-hypervisor"`, `"qemu-desktop"`).
    fn name(&self) -> &'static str;

    /// Primary guest OS supported by this backend.
    fn supported_os(&self) -> GuestOs;

    /// Probes host prerequisites for this backend.
    fn probe(&self, data_dir: &Path) -> HostReadiness;

    /// Prepares isolated per-lease storage and hypervisor configuration artifacts.
    async fn prepare(&self, spec: &VmSpec) -> Result<VmHandle, VmError>;

    /// Boots the prepared VM.
    async fn boot(&self, handle: &mut VmHandle, spec: &VmSpec) -> Result<(), VmError>;

    /// Inspects live host-side VM process state.
    async fn inspect(&self, handle: &VmHandle) -> Result<VmRuntimeState, VmError>;

    /// Waits for the disposable VM process to exit.
    async fn wait(&self, handle: &VmHandle) -> Result<VmExitStatus, VmError>;

    /// Captures a host-side diagnostic screenshot when supported by the backend.
    async fn screenshot(&self, handle: &VmHandle, output_path: &Path) -> Result<(), VmError>;

    /// Idempotently destroys the VM, auxiliary daemons, and per-lease disk/socket artifacts.
    async fn destroy(&self, handle: &VmHandle) -> Result<(), VmError>;
}
