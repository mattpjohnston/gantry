//! One-shot runs (`gantry.run/v1`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use gantry_guest_protocol::{AgentRequest, DesktopState, ExecSession, GuestClient, SecretEnv};
use gantry_vm::{
    GantryExitCode, GantryReceipt, GuestOs, GuestReportedEvidence, LeaseState, RunSpec, RunStep,
    ScreenshotCaptureMode, ScreenshotEvidence, now_epoch_secs, sanitize_guest_output,
};
use tokio::time::Instant;

use crate::guest::{self, ExecResult};
use crate::manager::{DesktopWait, Ending, Held, LeaseManager, new_receipt, save_receipt};
use crate::ops::{AUTO_GUEST_LIMIT, ScreenshotCall, empty_dir};
use crate::plan::{self, PlannedRunStep};
use crate::protocol::{DaemonError, DaemonResponse, ExecRequest, default_max_output_bytes};
use crate::server::spawn_contained;

/// How much of each output goes into the receipt. The artifact directory has the rest.
const TAIL_BYTES: usize = 16 * 1024;

type Outcome = Result<(Box<GantryReceipt>, Option<String>), DaemonError>;

/// How the run that created a lease ended.
pub(crate) struct FinishedRun {
    spec: RunSpec,
    outcome: Outcome,
}

impl FinishedRun {
    pub(crate) fn new(spec: &RunSpec, outcome: &Outcome) -> Self {
        Self {
            spec: spec.clone(),
            outcome: outcome.clone(),
        }
    }
}

#[derive(Default)]
struct Evidence {
    guest: GuestReportedEvidence,
    screenshots: Vec<ScreenshotEvidence>,
    diff_path: Option<PathBuf>,
    desktop: Option<DesktopState>,
}

impl LeaseManager {
    /// Runs `spec` and destroys the VM, whatever happens to the caller meanwhile.
    pub(crate) async fn run(
        self: &Arc<Self>,
        spec: &RunSpec,
    ) -> Result<DaemonResponse, DaemonError> {
        // Find mistakes in host paths before booting a VM.
        plan::validate_workspace_paths(spec)?;
        if let Some(dir) = spec.workspace_in.as_ref().filter(|dir| !dir.is_dir()) {
            let message = format!("workspace_in {} is not a directory", dir.display());
            return Err(DaemonError::usage(message));
        }
        spec.workspace_out.as_deref().map_or(Ok(()), empty_dir)?;

        let mut reservation = self.reserve(spec).await?;
        let created = reservation.created;
        let mut held = if created {
            self.start_or_abandon(reservation, spec).await?
        } else if reservation.held.lease.state == LeaseState::Ready {
            self.admit(&mut reservation.held).await?;
            if run_needs_guest(spec) {
                self.connect(&mut reservation.held).await?;
            }
            reservation.held
        } else {
            return finished_run(&reservation.held, spec);
        };
        let lease_id = held.lease.lease_id.clone();
        let slot = Arc::clone(&held.slot);
        let owner = held.take_owner();
        let ran = spawn_contained({
            let manager = Arc::clone(self);
            let spec = spec.clone();
            async move {
                let mut evidence = Evidence::default();
                let outcome = manager.execute(&mut held, &spec, &mut evidence).await;
                (held, evidence, outcome)
            }
        })
        .await;
        let (mut held, evidence, outcome) = match ran {
            Ok((mut held, evidence, outcome)) => {
                held.set_owner(owner);
                (held, evidence, outcome)
            }
            Err(err) => {
                eprintln!("gantryd: run task for lease {lease_id} panicked: {err}");
                if created {
                    slot.stop.set();
                }
                let mut held = self.reacquire_after_panic(slot, owner, &lease_id).await?;
                close_client(&mut held);
                (
                    held,
                    Evidence::default(),
                    Err(DaemonError::undetermined(
                        "internal error while running workload",
                    )),
                )
            }
        };
        let held = &mut held;
        let desktop = held
            .vm
            .desktop
            .and_then(|state| serde_json::to_value(state).ok());
        let outcome = match outcome {
            // The VM belongs to whoever created the lease.
            outcome if !created => self.give_back(held, outcome).await,
            Ok(()) => self.teardown(held, Ending::Done).await,
            Err(err) => Err(self.settle(held, err).await),
        };
        let exit_code = outcome
            .as_ref()
            .map_or_else(|err| err.exit_code, |()| GantryExitCode::Ok);
        let secrets: Vec<&str> = spec.secret_env.values().map(String::as_str).collect();
        let receipt = new_receipt(&held.lease, exit_code)
            .with_host_details(
                held.lease.image_digest.clone(),
                desktop.and_then(|state| state.as_str().map(str::to_owned)),
                evidence.screenshots,
                evidence.diff_path,
            )
            .with_guest_reported(evidence.guest, &secrets);
        save_receipt(&receipt);
        let outcome = conclude(outcome, Box::new(receipt), &secrets);
        if created {
            held.vm.finished = Some(FinishedRun::new(spec, &outcome));
        }
        outcome.map(|(receipt, message)| DaemonResponse::RunFinished { receipt, message })
    }

    /// Runs the steps and collects the workspace. Whatever fails here, also saving the lease, the
    /// caller still has to end the VM.
    async fn execute(
        &self,
        held: &mut Held,
        spec: &RunSpec,
        evidence: &mut Evidence,
    ) -> Result<(), DaemonError> {
        let id = held.lease.lease_id.clone();
        held.lease = self.update(&id, |lease| lease.state = LeaseState::Running)?;
        let outcome = self.bounded(held, self.steps(held, spec, evidence)).await;
        if let Some(state) = evidence.desktop {
            held.vm.desktop = Some(state);
        }
        if is_unconfirmed(held, &outcome) {
            // A command may still run. The guest ends it when its connection closes.
            close_client(held);
            return outcome;
        }
        // The workspace of a failed run shows what went wrong.
        let collected = match self.update(&id, |lease| lease.state = LeaseState::Collecting) {
            Ok(lease) => {
                held.lease = lease;
                self.bounded(held, self.collect(held, spec, evidence)).await
            }
            Err(err) => Err(err.into()),
        };
        if is_unconfirmed(held, &collected) {
            close_client(held);
        }
        match (outcome, collected) {
            // How the steps failed is known, but not what the guest still does.
            (Err(err), Err(also)) if also.exit_code == GantryExitCode::Undetermined => Err(also
                .context("collecting the workspace failed")
                .context(&err.to_string())),
            (Err(err), Err(also)) => Err(DaemonError {
                message: format!("{}; collecting the workspace failed: {also}", err.message),
                ..err
            }),
            (outcome, collected) => outcome.and(collected),
        }
    }

    /// Makes a lease that this run did not create ready again, or destroys it if that fails, because
    /// then nothing could use it. Also destroys it if its hard TTL is over: that can have cut off a
    /// command, and only the end of the VM proves that it has stopped.
    async fn give_back(
        &self,
        held: &mut Held,
        outcome: Result<(), DaemonError>,
    ) -> Result<(), DaemonError> {
        if has_reached_hard_ttl(held) {
            close_client(held);
            return match (self.teardown(held, Ending::Done).await, outcome) {
                (Ok(()), outcome) => outcome,
                (Err(unproven), Ok(())) => Err(unproven),
                (Err(unproven), Err(err)) => Err(unproven.context(&err.to_string())),
            };
        }
        if held.lease.state == LeaseState::Ready {
            return outcome;
        }
        let ready = self.renew(&held.lease, |lease| lease.state = LeaseState::Ready);
        match ready.await {
            Ok(lease) => {
                held.lease = lease;
                outcome
            }
            Err(err) => Err(self.settle(held, err.into()).await),
        }
    }

    async fn steps(
        &self,
        held: &Held,
        spec: &RunSpec,
        evidence: &mut Evidence,
    ) -> Result<(), DaemonError> {
        let workspace = plan::guest_workspace(&self.config, spec.os);
        if let Some(host_dir) = &spec.workspace_in {
            let client = client(held)?;
            guest::sync_in(&client, host_dir, &workspace).await?;
        }
        let secret_env = SecretEnv(spec.secret_env.clone());
        for (index, step) in plan::planned_steps(spec, &workspace).enumerate() {
            let result = match step {
                PlannedRunStep::Exec {
                    argv,
                    cwd,
                    env,
                    timeout_secs,
                    allow_nonzero,
                } => {
                    let client = client(held)?;
                    let args = ExecRequest {
                        lease_id: held.lease.lease_id.clone(),
                        owner: spec.owner.clone(),
                        argv,
                        cwd,
                        env,
                        secret_env: secret_env.clone(),
                        timeout_secs,
                        session: ExecSession::Headless,
                        max_output_bytes: default_max_output_bytes(),
                    };
                    let result = guest::exec(&client, args, &self.probe(&held.lease)).await;
                    let recorded = evidence.record(held, index, &result);
                    match result.exit_code {
                        GantryExitCode::Ok => recorded,
                        GantryExitCode::GuestNonZero if allow_nonzero => recorded,
                        GantryExitCode::Undetermined => {
                            // The command may still run, also if its output cannot be saved.
                            client.close();
                            let unsaved = recorded.err().map_or_else(String::new, |err| {
                                format!("; its output was not saved: {err}")
                            });
                            let message = format!("{}{unsaved}", result.detail);
                            Err(DaemonError::undetermined(message))
                        }
                        exit_code => recorded.and(Err(DaemonError::new(exit_code, result.detail))),
                    }
                }
                PlannedRunStep::GuiLaunch {
                    argv,
                    cwd,
                    env,
                    wait_ms,
                } => {
                    let client = client(held)?;
                    self.wait_desktop_ready(
                        held,
                        &client,
                        DesktopWait::Unpaused(self.config.ready_timeout),
                        &mut evidence.desktop,
                    )
                    .await?;
                    let request = AgentRequest::GuiLaunch {
                        argv,
                        cwd,
                        env,
                        secret_env: secret_env.clone(),
                        wait_ms,
                    };
                    match guest::gui_launch(&client, request, wait_ms).await {
                        guest::GuiLaunchReply::Launched { desktop_state, .. } => {
                            evidence.desktop = Some(desktop_state);
                            Ok(())
                        }
                        guest::GuiLaunchReply::Failed {
                            error,
                            desktop_state,
                        } => {
                            if let Some(state) = desktop_state {
                                evidence.desktop = Some(state);
                            }
                            Err(error)
                        }
                    }
                }
                PlannedRunStep::Screenshot { name, source } => {
                    let client = (source != ScreenshotCaptureMode::Host)
                        .then(|| client(held))
                        .transpose()?;
                    self.capture_step(held, client.as_ref(), &name, source, evidence)
                        .await
                }
            };
            result.map_err(|err| err.context(&format!("steps[{index}]")))?;
        }
        Ok(())
    }

    async fn capture_step(
        &self,
        held: &Held,
        client: Option<&GuestClient>,
        name: &str,
        source: ScreenshotCaptureMode,
        evidence: &mut Evidence,
    ) -> Result<(), DaemonError> {
        let (client, guest_limit) = if source == ScreenshotCaptureMode::Host {
            (None, None)
        } else {
            let client =
                client.ok_or_else(|| DaemonError::infra("the guest agent is not connected"))?;
            let deadline = Instant::now() + AUTO_GUEST_LIMIT;
            self.ensure_desktop(held, client, source, deadline, evidence)
                .await?;
            let guest_limit = (source == ScreenshotCaptureMode::Auto)
                .then(|| deadline.saturating_duration_since(Instant::now()));
            (Some(client), guest_limit)
        };
        let shot = self
            .screenshot(
                held,
                client,
                ScreenshotCall {
                    name,
                    mode: source,
                    output_path: None,
                    guest_limit,
                },
                &mut evidence.desktop,
            )
            .await?;
        evidence.screenshots.push(shot);
        Ok(())
    }

    async fn ensure_desktop(
        &self,
        held: &Held,
        client: &GuestClient,
        source: ScreenshotCaptureMode,
        deadline: Instant,
        evidence: &mut Evidence,
    ) -> Result<(), DaemonError> {
        let wait = match source {
            ScreenshotCaptureMode::Guest => DesktopWait::Unpaused(self.config.ready_timeout),
            ScreenshotCaptureMode::Auto => {
                if Instant::now() >= deadline {
                    return Ok(());
                }
                DesktopWait::WallClock(deadline)
            }
            ScreenshotCaptureMode::Host => return Ok(()),
        };
        let waited = self
            .wait_desktop_ready(held, client, wait, &mut evidence.desktop)
            .await;
        if source == ScreenshotCaptureMode::Guest {
            waited?;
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
        guest::sync_out(
            &client(held)?,
            &plan::guest_workspace(&self.config, spec.os),
            host_dir,
        )
        .await?;
        if let Some(baseline) = spec.workspace_in.as_ref().filter(|_| spec.compute_diff) {
            let diff_path = artifact_dir(held)?.join("workspace.diff");
            guest::write_diff(baseline, host_dir, &diff_path, spec.os != GuestOs::Windows).await?;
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

/// Returns `false` when a run touches no workspace and every step is a host-only screenshot,
/// so reusing an already-ready lease does not need a live guest agent connection.
fn run_needs_guest(spec: &RunSpec) -> bool {
    spec.workspace_in.is_some()
        || spec.workspace_out.is_some()
        || spec.steps.iter().any(|step| {
            !matches!(
                step,
                RunStep::Screenshot {
                    source: ScreenshotCaptureMode::Host,
                    ..
                }
            )
        })
}

fn has_reached_hard_ttl(held: &Held) -> bool {
    held.slot.hard_ttl_expired.load(Ordering::Acquire)
        || now_epoch_secs() >= held.lease.hard_deadline_epoch_s
}

/// Whether `outcome` leaves open what the guest still does on its connection.
fn is_unconfirmed(held: &Held, outcome: &Result<(), DaemonError>) -> bool {
    outcome.as_ref().is_err_and(|err| {
        err.exit_code == GantryExitCode::Undetermined || has_reached_hard_ttl(held)
    })
}

fn close_client(held: &mut Held) {
    if let Some(client) = held.vm.client.take() {
        client.close();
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

/// Pairs the receipt of a run with why it failed. A run that failed for other reasons than its
/// command is an error, which has the receipt.
fn conclude(
    outcome: Result<(), DaemonError>,
    receipt: Box<GantryReceipt>,
    secrets: &[&str],
) -> Outcome {
    let Err(err) = outcome else {
        return Ok((receipt, None));
    };
    let message = sanitize_guest_output(&err.message, secrets);
    if matches!(
        err.exit_code,
        GantryExitCode::GuestNonZero | GantryExitCode::TimedOut
    ) {
        return Ok((receipt, Some(message)));
    }
    Err(DaemonError {
        message,
        receipt: Some(receipt),
        ..err
    })
}

/// The response to a request that waited for a lease which has ended meanwhile.
///
/// Only an identical run that created the lease and has finished answers it. Any receipt on disk may
/// be from an earlier use of the lease, and says nothing about this request.
fn finished_run(held: &Held, spec: &RunSpec) -> Result<DaemonResponse, DaemonError> {
    const NOTE: &str = "another request with the same idempotency_key ran this";
    match held.vm.finished.as_ref().filter(|run| run.spec == *spec) {
        Some(run) => match run.outcome.clone() {
            Ok((receipt, message)) => Ok(DaemonResponse::RunFinished {
                receipt,
                message: Some(message.map_or(NOTE.to_owned(), |why| format!("{NOTE}: {why}"))),
            }),
            Err(err) => Err(err.context(NOTE)),
        },
        None => Err(DaemonError::infra(format!(
            "lease `{}` of an earlier request with this key ended before this run could start",
            held.lease.lease_id
        ))),
    }
}
