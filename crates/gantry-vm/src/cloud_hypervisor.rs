use std::path::{Path, PathBuf};

use async_trait::async_trait;
use serde::Serialize;
use tokio::process::Command;

use crate::backend::{VmBackend, VmError, VmExitStatus, VmHandle, VmSpec};
use crate::probe::{HostReadiness, probe_host_readiness};

/// Cloud Hypervisor REST `vm.create` JSON configuration payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CloudHypervisorVmConfig {
    pub cpus: CpusConfig,
    pub memory: MemoryConfig,
    pub payload: PayloadConfig,
    pub disks: Vec<DiskConfig>,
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
    pub cmdline: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiskConfig {
    pub path: PathBuf,
    pub readonly: bool,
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

/// Builds a Cloud Hypervisor `vm.create` payload for a single ephemeral CI job VM.
pub fn build_vm_config(
    spec: &VmSpec,
    rootfs_clone_path: &Path,
) -> Result<CloudHypervisorVmConfig, VmError> {
    if !is_safe_identifier(&spec.vm_id) {
        return Err(VmError::InvalidSpec(format!(
            "vm_id `{}` must contain only ASCII alphanumerics, `-`, or `_`",
            spec.vm_id
        )));
    }
    if !is_safe_identifier(&spec.tap_device) {
        return Err(VmError::InvalidSpec(format!(
            "tap_device `{}` must contain only ASCII alphanumerics, `-`, or `_`",
            spec.tap_device
        )));
    }

    let memory_bytes = u64::from(spec.memory_mib.get())
        .checked_mul(1024 * 1024)
        .ok_or_else(|| VmError::InvalidSpec("memory_mib overflow".to_owned()))?;

    let has_virtio_fs = spec.virtio_fs_socket.is_some();
    let cmdline = format!(
        "console=ttyS0 root=/dev/vda rw ip={}::{}:255.255.255.252::eth0:off gantry.cache_port={} quiet",
        spec.guest_ip, spec.host_ip, spec.cache_proxy_port
    );

    let vsock = spec.vsock_cid.map(|cid| VsockConfig {
        cid,
        socket: spec.runtime_dir.join("vsock.sock"),
    });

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
            kernel: spec.kernel_path.clone(),
            cmdline,
        },
        disks: vec![DiskConfig {
            path: rootfs_clone_path.to_path_buf(),
            readonly: false,
        }],
        net: vec![NetConfig {
            tap: spec.tap_device.clone(),
            ip: spec.guest_ip.to_string(),
            mask: "255.255.255.252".to_owned(),
        }],
        rng: RngConfig {
            src: "/dev/urandom".to_owned(),
        },
        serial: ConsoleConfig {
            mode: "Tty".to_owned(),
        },
        console: ConsoleConfig {
            mode: "Off".to_owned(),
        },
        vsock,
        fs,
    })
}

/// Clones a base rootfs image into an ephemeral per-job disk using copy-on-write reflink when supported.
pub async fn clone_rootfs_cow(base_image: &Path, destination: &Path) -> Result<bool, VmError> {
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

    tokio::fs::copy(base_image, destination)
        .await
        .map_err(|source| VmError::Io {
            op: "copy base rootfs fallback",
            source,
        })?;
    Ok(false)
}

/// Linux KVM microVM backend powered by Cloud Hypervisor.
#[derive(Debug, Clone)]
pub struct CloudHypervisorBackend {
    binary: PathBuf,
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
        }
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

    fn probe(&self, data_dir: &Path) -> HostReadiness {
        probe_host_readiness(data_dir)
    }

    async fn prepare(&self, spec: &VmSpec) -> Result<VmHandle, VmError> {
        tokio::fs::create_dir_all(&spec.runtime_dir)
            .await
            .map_err(|source| VmError::Io {
                op: "create_dir_all(runtime_dir)",
                source,
            })?;

        let rootfs_clone_path = spec.runtime_dir.join("rootfs.img");
        let _used_cow = clone_rootfs_cow(&spec.base_rootfs_path, &rootfs_clone_path).await?;
        let vm_config = build_vm_config(spec, &rootfs_clone_path)?;
        let config_json = serde_json::to_vec_pretty(&vm_config)
            .map_err(|err| VmError::InvalidSpec(err.to_string()))?;

        tokio::fs::write(spec.runtime_dir.join("vm-config.json"), config_json)
            .await
            .map_err(|source| VmError::Io {
                op: "write vm-config.json",
                source,
            })?;

        Ok(VmHandle {
            vm_id: spec.vm_id.clone(),
            backend: self.name().to_owned(),
            rootfs_clone_path,
            api_socket_path: spec.runtime_dir.join("ch-api.sock"),
            pid: None,
        })
    }

    async fn boot(&self, handle: &mut VmHandle, _spec: &VmSpec) -> Result<(), VmError> {
        let status = Command::new(&self.binary)
            .arg("--version")
            .output()
            .await
            .map_err(|_| {
                VmError::MissingCapability(format!(
                    "`{}` binary not found on host; install Cloud Hypervisor to boot microVMs",
                    self.binary.display()
                ))
            })?;

        if !status.status.success() {
            return Err(VmError::CommandFailed {
                cmd: self.binary.display().to_string(),
                code: status.status.code().unwrap_or(1),
                stderr: String::from_utf8_lossy(&status.stderr).into_owned(),
            });
        }

        let _ = handle;
        Err(VmError::MissingCapability(
            "TAP setup and guest runner agent bootstrap are scheduled for Milestone 1".to_owned(),
        ))
    }

    async fn wait(&self, _handle: &VmHandle) -> Result<VmExitStatus, VmError> {
        Err(VmError::MissingCapability(
            "VM wait loop is scheduled for Milestone 1".to_owned(),
        ))
    }

    async fn destroy(&self, handle: &VmHandle) -> Result<(), VmError> {
        if handle.rootfs_clone_path.exists() {
            tokio::fs::remove_file(&handle.rootfs_clone_path)
                .await
                .map_err(|source| VmError::Io {
                    op: "remove rootfs clone",
                    source,
                })?;
        }
        if handle.api_socket_path.exists() {
            tokio::fs::remove_file(&handle.api_socket_path)
                .await
                .map_err(|source| VmError::Io {
                    op: "remove api socket",
                    source,
                })?;
        }
        Ok(())
    }
}

fn is_safe_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
