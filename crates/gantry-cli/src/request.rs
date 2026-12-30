//! Turns the command line into `gantry.daemon/v1` requests.

use std::env::{self, VarError};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use gantry_daemon::{DaemonError, DaemonRequest, ExecRequest, LeasePlanInput};
use gantry_guest_protocol::SecretEnv;
use gantry_vm::{BootSpec, GantryExitCode, NetworkSpec, RunSpec};

use crate::args::{Connection, CreateArgs, LeaseCommand, Network, RunArgs, SyncAction};

const DEFAULT_IDLE_SECS: u64 = 600;

pub(crate) fn usage(message: impl Into<String>) -> DaemonError {
    DaemonError::new(GantryExitCode::Usage, message)
}

impl LeaseCommand {
    pub(crate) fn into_request(self) -> Result<(Connection, DaemonRequest), DaemonError> {
        Ok(match self {
            Self::Run(args) => run(args)?,
            Self::Create(args) => create(args)?,
            Self::Inspect(args) => (
                args.connection,
                DaemonRequest::InspectLease {
                    lease_id: args.lease,
                    owner: args.owner,
                },
            ),
            Self::Sync { action } => match action {
                SyncAction::In(args) => {
                    let request = DaemonRequest::SyncIn {
                        lease_id: args.on.lease,
                        owner: args.on.owner,
                        host_dir: absolute(args.from.as_ref())?,
                        guest_dir: args.to,
                    };
                    (args.on.connection, request)
                }
                SyncAction::Out(args) => {
                    let request = DaemonRequest::SyncOut {
                        lease_id: args.on.lease,
                        owner: args.on.owner,
                        guest_dir: args.from,
                        host_dir: absolute(args.to.as_ref())?,
                    };
                    (args.on.connection, request)
                }
            },
            Self::Exec(args) => {
                let request = DaemonRequest::Exec(ExecRequest {
                    lease_id: args.on.lease,
                    owner: args.on.owner,
                    argv: args.command.argv,
                    cwd: args.command.cwd,
                    env: args.command.env.into_iter().collect(),
                    secret_env: secrets(args.command.secret_env_from_env)?,
                    timeout_secs: args.timeout_secs.get(),
                    session: args.session,
                    max_output_bytes: args.max_output_bytes,
                });
                (args.on.connection, request)
            }
            Self::GuiLaunch(args) => {
                let request = DaemonRequest::GuiLaunch {
                    lease_id: args.on.lease,
                    owner: args.on.owner,
                    argv: args.command.argv,
                    cwd: args.command.cwd,
                    env: args.command.env.into_iter().collect(),
                    secret_env: secrets(args.command.secret_env_from_env)?,
                    wait_ms: args.wait_ms,
                };
                (args.on.connection, request)
            }
            Self::Screenshot(args) => {
                let request = DaemonRequest::Screenshot {
                    lease_id: args.on.lease,
                    owner: args.on.owner,
                    name: args.name,
                    source: args.source,
                    output_path: args.output.as_deref().map(absolute).transpose()?,
                };
                (args.on.connection, request)
            }
            Self::Diff(args) => {
                let request = DaemonRequest::Diff {
                    lease_id: args.on.lease,
                    owner: args.on.owner,
                    baseline_dir: absolute(&args.baseline)?,
                    guest_dir: args.guest_dir,
                    output_path: args.output.as_deref().map(absolute).transpose()?,
                };
                (args.on.connection, request)
            }
            Self::Destroy(args) => {
                let request = DaemonRequest::DestroyLease {
                    lease_id: args.on.lease,
                    owner: args.on.owner,
                    force: args.force,
                };
                (args.on.connection, request)
            }
        })
    }
}

fn run(args: RunArgs) -> Result<(Connection, DaemonRequest), DaemonError> {
    let mut spec = Box::new(run_spec(&args.spec)?);
    let request = if args.print_plan {
        // The daemon only needs the names to plan a run. Keep values off the wire too.
        for value in spec.secret_env.values_mut() {
            value.clear();
        }
        DaemonRequest::PlanRun { spec }
    } else {
        DaemonRequest::Run { spec }
    };
    Ok((args.connection, request))
}

fn create(args: CreateArgs) -> Result<(Connection, DaemonRequest), DaemonError> {
    let network = match (args.network, args.vsock_cid) {
        (Network::None, None) => NetworkSpec::None,
        (Network::Mediated, Some(vsock_cid)) => NetworkSpec::Mediated {
            vsock_cid,
            services: Vec::new(),
        },
        (Network::Mediated, None) => return Err(usage("--network mediated needs --vsock-cid")),
        (Network::None, Some(_)) => return Err(usage("--vsock-cid needs --network mediated")),
    };
    let boot = args.boot_json.as_deref().map(boot_spec).transpose()?;
    let input = LeasePlanInput {
        owner: args.owner,
        idempotency_key: args.key,
        os: args.os.into(),
        template: args.template,
        boot: boot.map(Box::new),
        vcpus: args.vcpus,
        memory_mib: args.memory_mib,
        network,
        display: args.display,
        clone_policy: args.clone_policy,
        ttl_secs: args.ttl_secs,
        idle_timeout_secs: args
            .idle_secs
            .unwrap_or_else(|| args.ttl_secs.min(DEFAULT_IDLE_SECS)),
        keep_on_fail_secs: args.keep_on_fail_secs,
    };
    let request = if args.print_plan {
        DaemonRequest::PlanLease(Box::new(input))
    } else {
        DaemonRequest::CreateLease {
            owner: input.owner,
            idempotency_key: input.idempotency_key,
            os: input.os,
            template: input.template,
            boot: input.boot,
            vcpus: input.vcpus,
            memory_mib: input.memory_mib,
            network: input.network,
            display: input.display,
            clone_policy: input.clone_policy,
            ttl_secs: input.ttl_secs,
            idle_timeout_secs: input.idle_timeout_secs,
            keep_on_fail_secs: input.keep_on_fail_secs,
        }
    };
    Ok((args.connection, request))
}

/// Reads and checks a run spec, so that mistakes show even if gantryd is not running.
fn run_spec(path: &Path) -> Result<RunSpec, DaemonError> {
    let raw = read_input(path)?;
    let invalid =
        |err: &dyn std::fmt::Display| usage(format!("run spec {}: {err}", path.display()));
    // The text of the error can quote the value that it rejects, and a spec that does not parse
    // cannot tell which of its values are secret.
    let mut spec: RunSpec = serde_json::from_slice(&raw).map_err(|err| {
        let kind = match err.classify() {
            serde_json::error::Category::Io => "I/O error",
            serde_json::error::Category::Syntax => "invalid JSON syntax",
            serde_json::error::Category::Data => "invalid run spec schema or field value",
            serde_json::error::Category::Eof => "unexpected end of JSON input",
        };
        invalid(&format_args!(
            "{kind} at line {}, column {} (value details omitted)",
            err.line(),
            err.column()
        ))
    })?;
    spec.validate().map_err(|err| invalid(&err))?;
    for dir in [&mut spec.workspace_in, &mut spec.workspace_out]
        .into_iter()
        .flatten()
    {
        *dir = absolute(dir)?;
    }
    if let Some(boot) = &mut spec.boot {
        absolutize_boot(boot)?;
    }
    Ok(spec)
}

fn boot_spec(path: &Path) -> Result<BootSpec, DaemonError> {
    let mut boot = serde_json::from_slice(&read_input(path)?)
        .map_err(|err| usage(format!("boot spec {}: {err}", path.display())))?;
    absolutize_boot(&mut boot)?;
    Ok(boot)
}

fn read_input(path: &Path) -> Result<Vec<u8>, DaemonError> {
    let read = if path == Path::new("-") {
        let mut raw = Vec::new();
        io::stdin().lock().read_to_end(&mut raw).map(|_| raw)
    } else {
        fs::read(path)
    };
    read.map_err(|err| usage(format!("reading {}: {err}", path.display())))
}

/// The daemon has its own working directory, so every host path that it gets must be absolute.
fn absolute(path: &Path) -> Result<PathBuf, DaemonError> {
    std::path::absolute(path).map_err(|err| usage(format!("host path {}: {err}", path.display())))
}

fn absolutize_boot(boot: &mut BootSpec) -> Result<(), DaemonError> {
    let (required, optional) = match boot {
        BootSpec::LinuxDirect {
            kernel_path,
            initramfs_path,
            base_rootfs_path,
            ..
        } => (vec![kernel_path, base_rootfs_path], initramfs_path.as_mut()),
        BootSpec::QemuUefi {
            base_disk_path,
            ovmf_code_path,
            base_nvram_path,
            base_tpm_dir,
            ..
        } => (
            vec![base_disk_path, ovmf_code_path, base_nvram_path],
            base_tpm_dir.as_mut(),
        ),
        BootSpec::MacOsVz {
            bundle_path,
            auxiliary_storage_path,
        } => (vec![bundle_path, auxiliary_storage_path], None),
    };
    for path in required.into_iter().chain(optional) {
        *path = absolute(path)?;
    }
    Ok(())
}

/// Reads secrets from the environment, because other processes can see the command line.
fn secrets(names: Vec<String>) -> Result<SecretEnv, DaemonError> {
    // Someone who typed `KEY=VALUE` must not find the value in a log.
    if names
        .iter()
        .any(|name| name.is_empty() || name.contains(['=', '\0']))
    {
        return Err(usage(
            "--secret-env-from-env expects an environment variable name, not KEY=VALUE",
        ));
    }
    let read = |name: String| match env::var(&name) {
        Ok(value) => Ok((name, value)),
        Err(VarError::NotPresent) => Err(usage(format!(
            "--secret-env-from-env {name}: the variable is not set"
        ))),
        // Its value must not be shown.
        Err(VarError::NotUnicode(_)) => Err(usage(format!(
            "--secret-env-from-env {name}: the value is not UTF-8"
        ))),
    };
    names
        .into_iter()
        .map(read)
        .collect::<Result<_, _>>()
        .map(SecretEnv)
}
