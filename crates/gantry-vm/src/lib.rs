//! Multi-OS disposable VM backend contract, Cloud Hypervisor (Linux) and QEMU `q35`+`swtpm`
//! (Windows 11 / desktop GUI) drivers, durable agent lease ledger (`gantry.receipt/v1`),
//! strict per-VM `nftables` egress isolation, and live host readiness probing.

mod backend;
mod cloud_hypervisor;
mod firewall;
mod lease;
mod probe;
mod qemu;

pub use backend::{
    AdmissionWrapper, BootSpec, ClonePolicy, DisplaySpec, FilteredTapConfig, GuestOs,
    GuestWorkload, NetworkSpec, VmBackend, VmError, VmExitStatus, VmHandle, VmRuntimeState, VmSpec,
};
pub use cloud_hypervisor::{
    CloudHypervisorBackend, CloudHypervisorVmConfig, build_vm_config, build_vmm_launch_argv,
    clone_rootfs_cow, unix_http_put,
};
pub use firewall::{EgressPolicy, FirewallSpec, render_nftables_ruleset};
pub use lease::{
    CreateLeaseRequest, GantryExitCode, GantryReceipt, LeaseRecord, LeaseState, LeaseStore,
    now_epoch_secs, remove_dir_if_exists, validate_lease_id,
};
pub use probe::{HostReadiness, ReadinessCheck, probe_host_readiness};
pub use qemu::{QemuDesktopBackend, QemuLeasePaths, build_qemu_argv, qmp_execute, qmp_screendump};
