//! Pluggable ephemeral microVM backend interface, Cloud Hypervisor configuration
//! and copy-on-write disk helpers, strict per-VM `nftables` egress isolation, and live host
//! readiness probing.

mod backend;
mod cloud_hypervisor;
mod firewall;
mod probe;

pub use backend::{GuestWorkload, VmBackend, VmError, VmExitStatus, VmHandle, VmSpec};
pub use cloud_hypervisor::{
    CloudHypervisorBackend, CloudHypervisorVmConfig, build_vm_config, clone_rootfs_cow,
};
pub use firewall::{EgressPolicy, FirewallSpec, render_nftables_ruleset};
pub use probe::{HostReadiness, ReadinessCheck, probe_host_readiness};
