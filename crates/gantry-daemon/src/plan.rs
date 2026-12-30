//! Read-only resolution of daemon settings and VM launches.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf, absolute};

use gantry_policy::{AdmissionMode, GantryConfig, PolicyPlan, PolitenessConfig};
use gantry_vm::{
    AdmissionWrapper, BootSpec, ClonePolicy, CloudHypervisorBackend, DisplaySpec, GantryExitCode,
    GuestOs, GuestWorkload, NetworkSpec, QemuDesktopBackend, QemuLeasePaths, RunSpec, RunStep,
    ScreenshotCaptureMode, VmBackend, VmSpec, build_qemu_argv, build_vm_config,
    build_vmm_launch_argv,
};
use serde::{Deserialize, Serialize};

use crate::manager::{DaemonConfig, VMM_OVERHEAD_MIB};
use crate::ops;
use crate::protocol::DaemonError;
use crate::templates::load_template;

pub const DAEMON_PLAN_SCHEMA_V1: &str = "gantry.daemon-plan/v1";
pub const RUN_PLAN_SCHEMA_V1: &str = "gantry.run-plan/v1";

/// Only an explicit state directory overrides an inherited socket.
pub fn resolve_daemon_target(
    explicit_state_dir: Option<&Path>,
    explicit_socket: Option<&Path>,
) -> (PathBuf, PathBuf) {
    let inherited = |key: &str| {
        env::var_os(key)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    let state_dir = explicit_state_dir
        .map(Path::to_owned)
        .or_else(|| inherited("GANTRY_STATE_DIR"))
        .unwrap_or_else(|| PathBuf::from("/var/tmp/gantry"));
    let socket = match explicit_socket {
        Some(path) => path.to_owned(),
        None if explicit_state_dir.is_none() => {
            inherited("GANTRY_SOCKET").unwrap_or_else(|| state_dir.join("gantryd.sock"))
        }
        None => state_dir.join("gantryd.sock"),
    };
    (state_dir, socket)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonServeInputs {
    pub state_dir: PathBuf,
    pub socket: Option<PathBuf>,
    pub templates_dir: Option<PathBuf>,
    pub config: Option<PathBuf>,
    pub admission: Option<AdmissionMode>,
    pub cede_bin: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdmissionSource {
    AutoCede,
    AutoFallbackHost,
    Config,
    Flag,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DaemonPlan {
    pub schema: String,
    pub state_dir: PathBuf,
    pub socket: PathBuf,
    pub templates_dir: PathBuf,
    pub ovmf_code_path: PathBuf,
    pub config_path: Option<PathBuf>,
    pub admission: AdmissionMode,
    pub admission_source: AdmissionSource,
    pub cede_bin: PathBuf,
    pub cede_bin_installed: bool,
    pub admission_wait_secs: u32,
    pub max_slots: u32,
    pub politeness: PolitenessConfig,
    pub ready_timeout_secs: u64,
    pub half_closed_timeout_secs: u64,
    pub guest_workspace: Option<String>,
    pub policy: Option<PolicyPlan>,
}

fn is_installed(program: &Path) -> bool {
    if program.components().count() > 1 {
        return program.is_file();
    }
    env::var_os("PATH")
        .is_some_and(|path| env::split_paths(&path).any(|dir| dir.join(program).is_file()))
}

/// Resolve startup settings without opening a lease store or binding a socket.
pub fn resolve_daemon_plan(
    inputs: &DaemonServeInputs,
) -> Result<(DaemonConfig, PathBuf, DaemonPlan), DaemonError> {
    let mut config = DaemonConfig::new(absolute(&inputs.state_dir)?);
    let socket = match &inputs.socket {
        Some(path) => absolute(path)?,
        None => config.state_dir.join("gantryd.sock"),
    };
    if let Some(dir) = &inputs.templates_dir {
        config.templates_dir = absolute(dir)?;
    }
    config.cede_bin.clone_from(&inputs.cede_bin);
    let cede_bin_installed = is_installed(&config.cede_bin);
    let mut admission_source = if cede_bin_installed {
        config.admission = AdmissionMode::Cede;
        AdmissionSource::AutoCede
    } else {
        config.admission = AdmissionMode::FallbackHost;
        AdmissionSource::AutoFallbackHost
    };
    let mut policy = None;
    let mut config_path = None;
    if let Some(path) = &inputs.config {
        let in_file =
            |err: &dyn std::fmt::Display| DaemonError::usage(format!("{}: {err}", path.display()));
        config_path = Some(absolute(path).map_err(|err| in_file(&err))?);
        let text = fs::read_to_string(path).map_err(|err| in_file(&err))?;
        let file = GantryConfig::from_toml_str(&text).map_err(|err| in_file(&err))?;
        policy = Some(file.to_plan().map_err(|err| in_file(&err))?);
        config.max_slots = file.host.max_slots;
        config.politeness = file.politeness;
        config.admission = file.host.admission_mode;
        admission_source = AdmissionSource::Config;
    }
    if let Some(mode) = inputs.admission {
        config.admission = mode;
        admission_source = AdmissionSource::Flag;
    }
    let plan = DaemonPlan {
        schema: DAEMON_PLAN_SCHEMA_V1.to_owned(),
        state_dir: config.state_dir.clone(),
        socket: socket.clone(),
        templates_dir: config.templates_dir.clone(),
        ovmf_code_path: config.ovmf_code_path.clone(),
        config_path,
        admission: config.admission,
        admission_source,
        cede_bin: config.cede_bin.clone(),
        cede_bin_installed,
        admission_wait_secs: config.admission_wait_secs,
        max_slots: config.max_slots,
        politeness: config.politeness.clone(),
        ready_timeout_secs: config.ready_timeout.as_secs(),
        half_closed_timeout_secs: config.half_closed_timeout.as_secs(),
        guest_workspace: config.guest_workspace.clone(),
        policy,
    };
    Ok((config, socket, plan))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanKind {
    Run,
    Lease,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PlannedRunStep {
    Exec {
        argv: Vec<String>,
        cwd: Option<String>,
        env: BTreeMap<String, String>,
        timeout_secs: u64,
        allow_nonzero: bool,
    },
    GuiLaunch {
        argv: Vec<String>,
        cwd: Option<String>,
        env: BTreeMap<String, String>,
        wait_ms: u64,
    },
    Screenshot {
        name: String,
        source: ScreenshotCaptureMode,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedVmmLaunch {
    pub program: PathBuf,
    pub argv: Vec<String>,
    pub cloud_hypervisor_config: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunPlan {
    pub schema: String,
    pub kind: PlanKind,
    pub owner: String,
    pub idempotency_key: Option<String>,
    pub os: GuestOs,
    pub backend: String,
    pub template: Option<String>,
    pub image_digest: Option<String>,
    pub boot: BootSpec,
    pub vcpus: u32,
    pub memory_mib: u32,
    pub vmm_overhead_mib: u32,
    pub effective_memory_limit_mib: u32,
    pub admission_mode: AdmissionMode,
    pub admission: AdmissionWrapper,
    pub network: NetworkSpec,
    pub egress_mode: String,
    pub display: DisplaySpec,
    pub clone_policy: ClonePolicy,
    pub ttl_secs: u64,
    pub idle_timeout_secs: u64,
    pub keep_on_fail_secs: Option<u64>,
    pub workspace_in: Option<PathBuf>,
    pub workspace_out: Option<PathBuf>,
    pub guest_workspace: String,
    pub compute_diff: bool,
    pub steps: Vec<PlannedRunStep>,
    pub secret_env_keys: Vec<String>,
    pub config_fingerprint: String,
    pub vmm_launch: PlannedVmmLaunch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeasePlanInput {
    pub owner: String,
    pub idempotency_key: Option<String>,
    pub os: GuestOs,
    pub template: Option<String>,
    pub boot: Option<Box<BootSpec>>,
    pub vcpus: NonZeroU32,
    pub memory_mib: NonZeroU32,
    #[serde(default)]
    pub network: NetworkSpec,
    #[serde(default)]
    pub display: DisplaySpec,
    #[serde(default)]
    pub clone_policy: ClonePolicy,
    pub ttl_secs: u64,
    pub idle_timeout_secs: u64,
    pub keep_on_fail_secs: Option<u64>,
}

#[derive(Debug)]
pub(crate) struct ResolvedSpec {
    pub backend: String,
    pub image_digest: Option<String>,
    pub egress_mode: String,
    pub config_fingerprint: String,
}

pub(crate) fn resolve_spec_plan(
    config: &DaemonConfig,
    linux_backend: &str,
    qemu_backend: &str,
    spec: &RunSpec,
) -> Result<(BootSpec, ResolvedSpec), DaemonError> {
    spec.validate()?;
    let egress_mode = match spec.network {
        NetworkSpec::None => "none",
        NetworkSpec::Mediated { .. } => "mediated",
        NetworkSpec::Filtered(_) => {
            return Err(DaemonError::new(
                GantryExitCode::PolicyDenied,
                "`filtered` networking is not enforced yet (Milestone 4), because \
                 gantryd cannot install per-VM egress enforcement; use `none` or `mediated`",
            ));
        }
    };
    let (boot, image_digest) = if let Some(name) = &spec.template {
        let (dir, ovmf) = (&config.templates_dir, &config.ovmf_code_path);
        let template = load_template(dir, name, ovmf)?;
        if template.os != spec.os {
            let message = format!("template `{name}` is for {:?}", template.os);
            return Err(DaemonError::usage(message));
        }
        (template.boot, Some(template.image_digest))
    } else {
        let boot = spec.boot.clone();
        (
            boot.ok_or_else(|| DaemonError::usage("boot is missing"))?,
            None,
        )
    };
    let backend = match boot {
        BootSpec::LinuxDirect { .. } => linux_backend,
        BootSpec::QemuUefi { .. } => qemu_backend,
        BootSpec::MacOsVz { .. } => {
            return Err(DaemonError::infra("macOS guests are not supported yet"));
        }
    };
    // Keep this tuple compatible with existing leases and `lease_has_display`.
    let fingerprint = serde_json::to_string(&(
        &spec.template,
        &boot,
        &spec.network,
        &spec.display,
        &spec.clone_policy,
    ))
    .map_err(io::Error::from)?;
    Ok((
        boot,
        ResolvedSpec {
            backend: backend.to_owned(),
            image_digest,
            egress_mode: egress_mode.to_owned(),
            config_fingerprint: fingerprint,
        },
    ))
}

fn memory_limit_mib(spec: &RunSpec) -> u32 {
    spec.memory_mib.get().saturating_add(VMM_OVERHEAD_MIB)
}

/// The initial launch settings. Boot later caps the wait by the remaining lease lifetime.
pub(crate) fn vm_spec(
    config: &DaemonConfig,
    spec: &RunSpec,
    boot: BootSpec,
    vm_id: String,
    runtime_dir: PathBuf,
) -> VmSpec {
    let memory_mib = memory_limit_mib(spec);
    VmSpec {
        vm_id,
        os: spec.os,
        vcpus: spec.vcpus,
        memory_mib: spec.memory_mib,
        runtime_dir,
        boot,
        network: spec.network.clone(),
        display: spec.display,
        clone_policy: spec.clone_policy,
        admission: match config.admission {
            AdmissionMode::Cede => AdmissionWrapper::Cede {
                need_mib: memory_mib,
                limit_mib: memory_mib,
                wait_secs: config.admission_wait_secs,
            },
            AdmissionMode::FallbackHost => AdmissionWrapper::Direct,
        },
        boot_timeout: None,
        virtio_fs_socket: None,
        workload: GuestWorkload::default(),
    }
}

pub(crate) fn guest_workspace(config: &DaemonConfig, os: GuestOs) -> String {
    config.guest_workspace.clone().unwrap_or_else(|| match os {
        GuestOs::Windows => r"C:\workspace".to_owned(),
        GuestOs::Linux | GuestOs::MacOs => "/workspace".to_owned(),
    })
}

pub(crate) fn validate_workspace_paths(spec: &RunSpec) -> Result<(), DaemonError> {
    for dir in [&spec.workspace_in, &spec.workspace_out]
        .into_iter()
        .flatten()
    {
        ops::absolute(dir)?;
    }
    Ok(())
}

/// Resolve each step as it is used so live runs needn't copy all steps in advance.
pub(crate) fn planned_steps<'a>(
    spec: &'a RunSpec,
    workspace: &'a str,
) -> impl Iterator<Item = PlannedRunStep> + 'a {
    let resolve_cwd = move |cwd: Option<&Path>| match cwd {
        Some(dir) => Some(dir.to_string_lossy().into_owned()),
        None => spec.workspace_in.as_ref().map(|_| workspace.to_owned()),
    };
    spec.steps.iter().map(move |step| match step {
        RunStep::Exec {
            argv,
            cwd,
            env,
            timeout_secs,
            allow_nonzero,
        } => PlannedRunStep::Exec {
            argv: argv.clone(),
            cwd: resolve_cwd(cwd.as_deref()),
            env: env.clone(),
            timeout_secs: *timeout_secs,
            allow_nonzero: *allow_nonzero,
        },
        RunStep::GuiLaunch {
            argv,
            cwd,
            env,
            wait_ms,
        } => PlannedRunStep::GuiLaunch {
            argv: argv.clone(),
            cwd: resolve_cwd(cwd.as_deref()),
            env: env.clone(),
            wait_ms: *wait_ms,
        },
        RunStep::Screenshot { name, source } => PlannedRunStep::Screenshot {
            name: name.clone(),
            source: *source,
        },
    })
}

fn vmm_launch(config: &DaemonConfig, vm: &VmSpec) -> Result<PlannedVmmLaunch, DaemonError> {
    let dir = &vm.runtime_dir;
    let (binary, driver_args, cloud_hypervisor_config) = match &vm.boot {
        BootSpec::LinuxDirect { .. } => {
            let payload = build_vm_config(vm, &dir.join("rootfs.raw"))?;
            let api_args = vec![
                "--api-socket".to_owned(),
                dir.join("ch-api.sock").display().to_string(),
            ];
            (
                "cloud-hypervisor",
                api_args,
                Some(serde_json::to_value(payload).map_err(io::Error::from)?),
            )
        }
        BootSpec::QemuUefi { base_tpm_dir, .. } => {
            let paths = QemuLeasePaths {
                disk_overlay: dir.join("disk.qcow2"),
                nvram_clone: dir.join("nvram.qcow2"),
                tpm_dir: base_tpm_dir.as_ref().map(|_| dir.join("tpm")),
                swtpm_socket: base_tpm_dir.as_ref().map(|_| dir.join("swtpm.sock")),
                qmp_socket: dir.join("qmp.sock"),
                guest_agent_socket: dir.join("agent.sock"),
            };
            ("qemu-system-x86_64", build_qemu_argv(vm, &paths)?, None)
        }
        BootSpec::MacOsVz { .. } => {
            return Err(DaemonError::infra("macOS guests are not supported yet"));
        }
    };
    let (program, argv) = build_vmm_launch_argv(
        &config.cede_bin,
        vm.admission,
        Path::new(binary),
        &driver_args,
    );
    Ok(PlannedVmmLaunch {
        program,
        argv,
        cloud_hypervisor_config,
    })
}

pub fn plan_run(config: &DaemonConfig, spec: &RunSpec) -> Result<RunPlan, DaemonError> {
    plan_run_with_backends(
        config,
        CloudHypervisorBackend::default().name(),
        QemuDesktopBackend::default().name(),
        spec,
    )
}

pub fn plan_run_with_backends(
    config: &DaemonConfig,
    linux_backend: &str,
    qemu_backend: &str,
    spec: &RunSpec,
) -> Result<RunPlan, DaemonError> {
    validate_workspace_paths(spec)?;
    launch_plan(config, linux_backend, qemu_backend, spec, PlanKind::Run)
}

pub fn plan_lease(config: &DaemonConfig, input: &LeasePlanInput) -> Result<RunPlan, DaemonError> {
    plan_lease_with_backends(
        config,
        CloudHypervisorBackend::default().name(),
        QemuDesktopBackend::default().name(),
        input,
    )
}

pub fn plan_lease_with_backends(
    config: &DaemonConfig,
    linux_backend: &str,
    qemu_backend: &str,
    input: &LeasePlanInput,
) -> Result<RunPlan, DaemonError> {
    let spec = input.clone().into_validation_spec();
    launch_plan(config, linux_backend, qemu_backend, &spec, PlanKind::Lease)
}

fn launch_plan(
    config: &DaemonConfig,
    linux_backend: &str,
    qemu_backend: &str,
    spec: &RunSpec,
    kind: PlanKind,
) -> Result<RunPlan, DaemonError> {
    const VM_ID: &str = "planned-vm";
    let (boot, resolved) = resolve_spec_plan(config, linux_backend, qemu_backend, spec)?;
    let runtime_dir = config.state_dir.join("leases").join(VM_ID).join("runtime");
    let vm = vm_spec(config, spec, boot, VM_ID.to_owned(), runtime_dir);
    let vmm_launch = vmm_launch(config, &vm)?;
    let guest_workspace = guest_workspace(config, spec.os);
    let steps = match kind {
        PlanKind::Run => planned_steps(spec, &guest_workspace).collect(),
        PlanKind::Lease => Vec::new(),
    };
    Ok(RunPlan {
        schema: RUN_PLAN_SCHEMA_V1.to_owned(),
        kind,
        owner: spec.owner.clone(),
        idempotency_key: spec.idempotency_key.clone(),
        os: vm.os,
        backend: resolved.backend,
        template: spec.template.clone(),
        image_digest: resolved.image_digest,
        boot: vm.boot,
        vcpus: vm.vcpus.get(),
        memory_mib: vm.memory_mib.get(),
        vmm_overhead_mib: VMM_OVERHEAD_MIB,
        effective_memory_limit_mib: memory_limit_mib(spec),
        admission_mode: config.admission,
        admission: vm.admission,
        network: vm.network,
        egress_mode: resolved.egress_mode,
        display: vm.display,
        clone_policy: vm.clone_policy,
        ttl_secs: spec.ttl_secs,
        idle_timeout_secs: spec.idle_timeout_secs,
        keep_on_fail_secs: spec.keep_on_fail_secs,
        workspace_in: spec.workspace_in.clone(),
        workspace_out: spec.workspace_out.clone(),
        guest_workspace,
        compute_diff: spec.compute_diff,
        steps,
        secret_env_keys: spec.secret_env.keys().cloned().collect(),
        config_fingerprint: resolved.config_fingerprint,
        vmm_launch,
    })
}
