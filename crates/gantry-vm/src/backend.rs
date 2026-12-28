use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::path::PathBuf;

use async_trait::async_trait;
use serde::Serialize;
use thiserror::Error;

use crate::firewall::EgressPolicy;
use crate::probe::HostReadiness;

/// Errors returned by a [`VmBackend`].
#[derive(Debug, Error)]
pub enum VmError {
    #[error("invalid VM specification: {0}")]
    InvalidSpec(String),

    #[error("required host capability missing: {0}")]
    MissingCapability(String),

    #[error("I/O error during `{op}`: {source}")]
    Io {
        op: &'static str,
        #[source]
        source: std::io::Error,
    },

    #[error("external command `{cmd}` exited with status {code}: {stderr}")]
    CommandFailed {
        cmd: String,
        code: i32,
        stderr: String,
    },
}

/// Workload-agnostic bootstrap payload executed inside an ephemeral microVM.
///
/// CI adapters (e.g. GitHub Actions Scale Sets) and future agent/eval sandboxes
/// both pass commands and redacted secret environment variables through this
/// boundary so `gantry-vm` stays free of forge-specific coupling.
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

/// Complete specification for booting a single ephemeral microVM.
#[derive(Clone, PartialEq, Eq)]
pub struct VmSpec {
    pub vm_id: String,
    pub vcpus: NonZeroU32,
    pub memory_mib: NonZeroU32,
    pub kernel_path: PathBuf,
    pub base_rootfs_path: PathBuf,
    pub runtime_dir: PathBuf,
    pub tap_device: String,
    pub guest_ip: Ipv4Addr,
    pub host_ip: Ipv4Addr,
    pub cache_proxy_port: u16,
    pub virtio_fs_socket: Option<PathBuf>,
    pub vsock_cid: Option<u32>,
    pub workload: GuestWorkload,
    pub egress: EgressPolicy,
}

impl fmt::Debug for VmSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmSpec")
            .field("vm_id", &self.vm_id)
            .field("vcpus", &self.vcpus)
            .field("memory_mib", &self.memory_mib)
            .field("kernel_path", &self.kernel_path)
            .field("base_rootfs_path", &self.base_rootfs_path)
            .field("runtime_dir", &self.runtime_dir)
            .field("tap_device", &self.tap_device)
            .field("guest_ip", &self.guest_ip)
            .field("host_ip", &self.host_ip)
            .field("cache_proxy_port", &self.cache_proxy_port)
            .field("virtio_fs_socket", &self.virtio_fs_socket)
            .field("vsock_cid", &self.vsock_cid)
            .field("workload", &self.workload)
            .field("egress", &self.egress)
            .finish()
    }
}

/// Handle to a prepared or running ephemeral VM instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VmHandle {
    pub vm_id: String,
    pub backend: String,
    pub rootfs_clone_path: PathBuf,
    pub api_socket_path: PathBuf,
    pub pid: Option<u32>,
}

/// Exit outcome of a completed ephemeral job VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct VmExitStatus {
    pub code: i32,
    pub clean_shutdown: bool,
}

/// Pluggable hypervisor / isolation backend trait.
///
/// Linux defaults to [`crate::CloudHypervisorBackend`]; future backends include
/// Apple Silicon `apple/container` and `vfkit`.
#[async_trait]
pub trait VmBackend: Send + Sync {
    /// Human-readable backend identifier (e.g. `"cloud-hypervisor"`).
    fn name(&self) -> &'static str;

    /// Probes host prerequisites for this backend.
    fn probe(&self, data_dir: &std::path::Path) -> HostReadiness;

    /// Prepares isolated per-job storage (copy-on-write rootfs clone + VM config artifacts).
    async fn prepare(&self, spec: &VmSpec) -> Result<VmHandle, VmError>;

    /// Boots the prepared VM.
    async fn boot(&self, handle: &mut VmHandle, spec: &VmSpec) -> Result<(), VmError>;

    /// Waits for the ephemeral job VM to terminate.
    async fn wait(&self, handle: &VmHandle) -> Result<VmExitStatus, VmError>;

    /// Forcefully destroys the VM and removes all per-job disk/socket artifacts.
    async fn destroy(&self, handle: &VmHandle) -> Result<(), VmError>;
}
