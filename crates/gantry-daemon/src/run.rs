//! One-shot runs (`gantry.run/v1`).

use std::fs;
use std::path::{Path, PathBuf};

use gantry_guest_protocol::{AgentRequest, ExecSession, GuestClient, SecretEnv};
use gantry_vm::{
    GantryExitCode, GantryReceipt, GuestOs, GuestReportedEvidence, LeaseState, RunSpec, RunStep,
    ScreenshotEvidence, sanitize_guest_output,
};

use crate::guest::{self, ExecResult};
use crate::manager::{Held, LeaseManager, new_receipt, save_receipt};
use crate::ops::{absolute, empty_dir};
use crate::protocol::{DaemonError, DaemonResponse, ExecRequest, default_max_output_bytes};

/// How much of each output goes into the receipt. The artifact directory has the rest.
const TAIL_BYTES: usize = 16 * 1024;

#[derive(Default)]
struct Evidence {
    guest: GuestReportedEvidence,
    screenshots: Vec<ScreenshotEvidence>,
    diff_path: Option<PathBuf>,
}

impl LeaseManager {
    /// Runs `spec` and destroys the VM, whatever happens to the caller meanwhile.
    pub(crate) async fn run(&self, spec: &RunSpec) -> Result<DaemonResponse, DaemonError> {
        // Find mistakes in host paths before booting a VM.
        for dir in [&spec.workspace_in, &spec.workspace_out]
            .into_iter()
            .flatten()
        {
            absolute(dir)?;
        }
        if let Some(dir) = spec.workspace_in.as_ref().filter(|dir| !dir.is_dir()) {
            let message = format!("workspace_in {} is not a directory", dir.display());
            return Err(DaemonError::usage(message));
        }
        spec.workspace_out.as_deref().map_or(Ok(()), empty_dir)?;

        let mut reservation = self.reserve(spec).await?;
        if reservation.created {
            if let Err(err) = self.start(&mut reservation, spec).await {
                return Err(self.abandon(&mut reservation, spec, err).await);
            }
        } else if reservation.held.lease.state != LeaseState::Ready {
            // Another request with this key ran it while this one waited.
            return finished_run(&reservation.held);
        } else {
            self.connect(&mut reservation.held).await?;
        }
        let held = &mut reservation.held;
        let id = held.lease.lease_id.clone();
        held.lease = self.update(&id, |lease| lease.state = LeaseState::Running)?;

        let mut evidence = Evidence::default();
        let mut outcome = self
            .bounded(held, self.steps(held, spec, &mut evidence))
            .await;
        let guest_lost = |err: &DaemonError| err.exit_code == GantryExitCode::Undetermined;
        if !outcome.as_ref().is_err_and(guest_lost) {
            // The workspace of a failed run shows what went wrong.
            held.lease = self.update(&id, |lease| lease.state = LeaseState::Collecting)?;
            let collected = self
                .bounded(held, self.collect(held, spec, &mut evidence))
                .await;
            outcome = match (outcome, collected) {
                (Err(err), Err(also)) => Err(DaemonError {
                    message: format!("{}; collecting the workspace failed: {also}", err.message),
                    ..err
                }),
                (outcome, collected) => outcome.and(collected),
            };
        }
        let desktop = held
            .vm
            .desktop
            .and_then(|state| serde_json::to_value(state).ok());
        outcome = if !reservation.created {
            // The VM belongs to whoever created the lease.
            held.lease = self.update(&id, |lease| lease.state = LeaseState::Ready)?;
            outcome
        } else if let Err(err) = outcome {
            Err(self.settle(held, err).await)
        } else {
            self.teardown(held, false).await
        };

        let secrets: Vec<&str> = spec.secret_env.values().map(String::as_str).collect();
        let exit_code = outcome
            .as_ref()
            .map_or_else(|err| err.exit_code, |()| GantryExitCode::Ok);
        let receipt = new_receipt(&held.lease, spec, exit_code)
            .with_host_details(
                reservation.image_digest,
                desktop.and_then(|state| state.as_str().map(str::to_owned)),
                evidence.screenshots,
                evidence.diff_path,
            )
            .with_guest_reported(evidence.guest, &secrets);
        save_receipt(&receipt);
        let receipt = Box::new(receipt);
        match outcome {
            Ok(()) => Ok(DaemonResponse::RunFinished {
                receipt,
                message: None,
            }),
            Err(err) => {
                let message = sanitize_guest_output(&err.message, &secrets);
                if matches!(
                    exit_code,
                    GantryExitCode::GuestNonZero | GantryExitCode::TimedOut
                ) {
                    let message = Some(message);
                    return Ok(DaemonResponse::RunFinished { receipt, message });
                }
                Err(DaemonError {
                    message,
                    receipt: Some(receipt),
                    ..err
                })
            }
        }
    }

    fn guest_workspace(&self, os: GuestOs) -> String {
        let default = if os == GuestOs::Windows {
            r"C:\workspace"
        } else {
            "/workspace"
        };
        let configured = self.config.guest_workspace.clone();
        configured.unwrap_or_else(|| default.to_owned())
    }

    async fn steps(
        &self,
        held: &Held,
        spec: &RunSpec,
        evidence: &mut Evidence,
    ) -> Result<(), DaemonError> {
        let client = client(held)?;
        let workspace = self.guest_workspace(spec.os);
        if let Some(host_dir) = &spec.workspace_in {
            guest::sync_in(&client, host_dir, &workspace).await?;
        }
        // Steps start in the workspace if there is one.
        let cwd = |cwd: &Option<PathBuf>| match cwd {
            Some(dir) => Some(dir.to_string_lossy().into_owned()),
            None => spec.workspace_in.as_ref().map(|_| workspace.clone()),
        };
        let secret_env = SecretEnv(spec.secret_env.clone());
        for (index, step) in spec.steps.iter().enumerate() {
            let result = match step {
                RunStep::Exec {
                    argv,
                    cwd: dir,
                    env,
                    timeout_secs,
                    allow_nonzero,
                } => {
                    let args = ExecRequest {
                        lease_id: held.lease.lease_id.clone(),
                        owner: spec.owner.clone(),
                        argv: argv.clone(),
                        cwd: cwd(dir),
                        env: env.clone(),
                        secret_env: secret_env.clone(),
                        timeout_secs: *timeout_secs,
                        session: ExecSession::Headless,
                        max_output_bytes: default_max_output_bytes(),
                    };
                    let result = guest::exec(&client, args, &self.probe(&held.lease)).await;
                    evidence.record(held, index, &result)?;
                    match result.exit_code {
                        GantryExitCode::Ok => Ok(()),
                        GantryExitCode::GuestNonZero if *allow_nonzero => Ok(()),
                        exit_code => Err(DaemonError::new(exit_code, result.detail)),
                    }
                }
                RunStep::GuiLaunch {
                    argv,
                    cwd: dir,
                    env,
                    wait_ms,
                } => {
                    let request = AgentRequest::GuiLaunch {
                        argv: argv.clone(),
                        cwd: cwd(dir),
                        env: env.clone(),
                        secret_env: secret_env.clone(),
                        wait_ms: *wait_ms,
                    };
                    guest::gui_launch(&client, request, *wait_ms)
                        .await
                        .map(drop)
                }
                RunStep::Screenshot { name, source } => self
                    .screenshot(held, &client, name, *source, None)
                    .await
                    .map(|shot| evidence.screenshots.push(shot)),
            };
            result.map_err(|err| err.context(&format!("steps[{index}]")))?;
        }
        Ok(())
    }

    async fn collect(
        &self,
        held: &Held,
        spec: &RunSpec,
        evidence: &mut Evidence,
    ) -> Result<(), DaemonError> {
        let Some(host_dir) = &spec.workspace_out else {
            return Ok(());
        };
        fs::create_dir_all(host_dir)?;
        guest::sync_out(&client(held)?, &self.guest_workspace(spec.os), host_dir).await?;
        if let Some(baseline) = spec.workspace_in.as_ref().filter(|_| spec.compute_diff) {
            let diff_path = artifact_dir(held)?.join("workspace.diff");
            guest::write_diff(baseline, host_dir, &diff_path).await?;
            evidence.diff_path = Some(diff_path);
        }
        Ok(())
    }
}

impl Evidence {
    /// Saves the output of a step, and its end for the receipt.
    fn record(
        &mut self,
        held: &Held,
        index: usize,
        result: &ExecResult,
    ) -> Result<(), DaemonError> {
        let dir = artifact_dir(held)?;
        let mut tails = [None, None];
        let outputs = [("stdout", &result.stdout), ("stderr", &result.stderr)];
        for (tail, (name, text)) in tails.iter_mut().zip(outputs) {
            fs::write(dir.join(format!("step-{index}.{name}")), text)?;
            let start = text.ceil_char_boundary(text.len().saturating_sub(TAIL_BYTES));
            *tail = Some(text[start..].to_owned());
        }
        let [stdout_tail, stderr_tail] = tails;
        self.guest = GuestReportedEvidence {
            exit_code: result.guest_exit_code,
            stdout_tail,
            stderr_tail,
            timed_out: result.timed_out,
            screenshots: Vec::new(),
        };
        Ok(())
    }
}

fn client(held: &Held) -> Result<GuestClient, DaemonError> {
    let client = held.vm.client.clone();
    client.ok_or_else(|| DaemonError::infra("the guest agent is not connected"))
}

pub(crate) fn artifact_dir(held: &Held) -> Result<&Path, DaemonError> {
    let dir = held.lease.artifact_dir.as_deref();
    dir.ok_or_else(|| DaemonError::infra("the lease has no artifact directory"))
}

/// The response to a repeated request whose run has just ended.
fn finished_run(held: &Held) -> Result<DaemonResponse, DaemonError> {
    let raw = fs::read(artifact_dir(held)?.join("receipt.json"))?;
    let receipt: Box<GantryReceipt> = serde_json::from_slice(&raw).map_err(std::io::Error::from)?;
    let message = "another request with the same idempotency_key ran this".to_owned();
    let failures = [
        GantryExitCode::Undetermined,
        GantryExitCode::InfraFailed,
        GantryExitCode::Deferred,
    ];
    match failures
        .into_iter()
        .find(|exit_code| exit_code.code() == receipt.exit_code)
    {
        Some(exit_code) => {
            let receipt = Some(receipt);
            Err(DaemonError {
                receipt,
                ..DaemonError::new(exit_code, message)
            })
        }
        None => Ok(DaemonResponse::RunFinished {
            receipt,
            message: Some(message),
        }),
    }
}
