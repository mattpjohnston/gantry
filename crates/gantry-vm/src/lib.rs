//! Multi-OS disposable VM backend contract, Cloud Hypervisor (Linux) and QEMU `q35`+`swtpm`
//! (Windows 11 / desktop GUI) drivers, declarative `gantry.run/v1` specs, durable agent lease ledger (`gantry.receipt/v1`),
//! strict per-VM `nftables` egress isolation, and live host readiness probing.

mod backend;
mod cloud_hypervisor;
mod firewall;
mod lease;
mod probe;
mod qemu;
mod spec;
pub mod workspace;

pub use backend::{
    AdmissionWrapper, BootSpec, ClonePolicy, DisplaySpec, FilteredTapConfig, GuestOs,
    GuestWorkload, LaunchMode, NetworkSpec, VmBackend, VmError, VmExitStatus, VmHandle,
    VmRuntimeState, VmSpec,
};
pub use cloud_hypervisor::{
    CedeJobState, CloudHypervisorBackend, CloudHypervisorVmConfig, TerminateOutcome,
    build_vm_config, build_vmm_launch_argv, clone_rootfs_cow, parse_cede_job_state,
    preserve_runtime_files_for_forensics, read_unix_http_response, remove_kept_subdir_if_vacant,
    resolve_recorded_launch, terminate_verified_pid, unix_http_put, validate_instance_marker_json,
    validate_kept_provenance_json,
};
pub use firewall::{EgressPolicy, FirewallSpec, render_nftables_ruleset};
pub use lease::{
    CreateLeaseRequest, GantryExitCode, GantryReceipt, GuestReportedEvidence, HostObservedEvidence,
    LeaseRecord, LeaseState, LeaseStore, PidCheck, ScreenshotEvidence, ScreenshotSource,
    check_owner_permission, check_pid, now_epoch_secs, parse_proc_stat_start_ticks,
    pid_matches_live_process, read_linux_pid_start_ticks, remove_dir_if_exists,
    sanitize_guest_output, validate_lease_id,
};
pub use probe::{HostReadiness, ReadinessCheck, probe_host_readiness};
pub use qemu::{
    QemuDesktopBackend, QemuLeasePaths, build_qemu_argv, parse_qemu_argv_json, qmp_execute,
    qmp_screendump, read_qmp_response, validate_qmp_greeting, validate_qmp_reply,
};
pub use spec::{RunSpec, RunStep, ScreenshotCaptureMode};
pub use workspace::{
    WorkspaceOptions, compute_host_diff, extract_workspace_confined, pack_workspace_tar,
};
