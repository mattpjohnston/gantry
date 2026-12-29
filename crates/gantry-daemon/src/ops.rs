//! Dispatch of `gantry.daemon/v1` requests, and operations on a lease that is already running.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use gantry_guest_protocol::{AgentRequest, DesktopState, GuestClient};
use gantry_vm::{
    GantryExitCode, LeaseState, RunSpec, RunStep, ScreenshotCaptureMode, ScreenshotEvidence,
    ScreenshotSource, check_owner_permission, now_epoch_secs,
};
use tokio::time::{Instant, timeout, timeout_at};
use uuid::Uuid;

use crate::guest;
use crate::manager::{DesktopWait, Ending, Held, LeaseManager};
use crate::protocol::{DaemonError, DaemonRequest, DaemonResponse, SCHEMA_V1};
use crate::run::artifact_dir;
use crate::server::private_dir;
use crate::templates::is_safe_name;

/// How long an `Auto` screenshot waits for the guest to connect, and again for its picture. Shorter
/// than a call to the guest may take, so that a slow guest keeps its connection.
pub(crate) const AUTO_GUEST_LIMIT: Duration = Duration::from_secs(4);

impl LeaseManager {
    /// Serves one request. Do not drop the future early, because it may have to destroy a VM.
    pub async fn handle(self: &Arc<Self>, request: DaemonRequest) -> DaemonResponse {
        self.dispatch(request)
            .await
            .unwrap_or_else(DaemonResponse::Error)
    }

    #[allow(clippy::too_many_lines)] // 2026-12-29: one arm for each request type.
    async fn dispatch(
        self: &Arc<Self>,
        request: DaemonRequest,
    ) -> Result<DaemonResponse, DaemonError> {
        Ok(match request {
            DaemonRequest::Ping => DaemonResponse::Pong {
                schema: SCHEMA_V1.to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                admission: self.config.admission,
            },
            DaemonRequest::Run { spec } => self.run(&spec).await?,
            DaemonRequest::CreateLease {
                owner,
                idempotency_key,
                os,
                template,
                boot,
                vcpus,
                memory_mib,
                network,
                display,
                clone_policy,
                ttl_secs,
                idle_timeout_secs,
                keep_on_fail_secs,
            } => {
                let spec = RunSpec {
                    schema: RunSpec::SCHEMA_V1.to_owned(),
                    owner,
                    idempotency_key,
                    os,
                    template,
                    boot: boot.map(|boot| *boot),
                    vcpus,
                    memory_mib,
                    network,
                    display,
                    clone_policy,
                    ttl_secs,
                    idle_timeout_secs,
                    keep_on_fail_secs,
                    workspace_in: None,
                    workspace_out: None,
                    compute_diff: false,
                    // Never run. The spec is only validated, and that requires a step.
                    steps: vec![RunStep::Screenshot {
                        name: "unused".to_owned(),
                        source: ScreenshotCaptureMode::Auto,
                    }],
                    secret_env: std::collections::BTreeMap::new(),
                };
                self.create_lease(&spec).await?
            }
            DaemonRequest::ListLeases { owner } => DaemonResponse::Leases {
                leases: self.store().list(owner.as_deref())?,
            },
            DaemonRequest::InspectLease { lease_id, owner } => {
                let lease = self.lease(&lease_id)?;
                if let Some(owner) = owner {
                    check_owner_permission(&lease, &owner)?;
                }
                self.inspect(lease).await
            }
            DaemonRequest::SyncIn {
                lease_id,
                owner,
                host_dir,
                guest_dir,
            } => {
                absolute(&host_dir)?;
                let (held, client) = self.acquire(&lease_id, &owner).await?;
                let work = guest::sync_in(&client, &host_dir, &guest_dir);
                let archive_bytes = self.operate(&held, work).await?;
                DaemonResponse::Synced { archive_bytes }
            }
            DaemonRequest::SyncOut {
                lease_id,
                owner,
                guest_dir,
                host_dir,
            } => {
                absolute(&host_dir)?;
                empty_dir(&host_dir)?;
                let (held, client) = self.acquire(&lease_id, &owner).await?;
                fs::create_dir_all(&host_dir)?;
                let work = guest::sync_out(&client, &guest_dir, &host_dir);
                let archive_bytes = self.operate(&held, work).await?;
                DaemonResponse::Synced { archive_bytes }
            }
            DaemonRequest::Diff {
                lease_id,
                owner,
                baseline_dir,
                guest_dir,
                output_path,
            } => {
                absolute(&baseline_dir)?;
                output_path.as_deref().map_or(Ok(()), absolute)?;
                let (held, client) = self.acquire(&lease_id, &owner).await?;
                let artifacts = artifact_dir(&held)?;
                let diff_path = output_path.unwrap_or_else(|| artifacts.join("workspace.diff"));
                let export = artifacts.join(format!(".export-{}", Uuid::new_v4()));
                fs::create_dir(&export)?;
                let work = async {
                    guest::sync_out(&client, &guest_dir, &export).await?;
                    guest::write_diff(&baseline_dir, &export, &diff_path).await
                };
                let diff_bytes = self.operate(&held, work).await;
                fs::remove_dir_all(&export)?;
                DaemonResponse::DiffReady {
                    diff_path,
                    diff_bytes: diff_bytes?,
                }
            }
            DaemonRequest::Exec(request) => {
                program(&request.argv)?;
                if request.timeout_secs == 0 {
                    return Err(DaemonError::usage("timeout_secs must be positive"));
                }
                let (mut held, client) = self.acquire(&request.lease_id, &request.owner).await?;
                let probe = self.probe(&held.lease);
                let work = async { Ok(guest::exec(&client, request, &probe).await) };
                let result = self.operate(&held, work).await;
                let hard_ttl_hit = held.slot.hard_ttl_expired.load(Ordering::Acquire);
                let unconfirmed = result.as_ref().map_or(true, |result| {
                    result.exit_code == GantryExitCode::Undetermined
                });
                if unconfirmed || hard_ttl_hit {
                    // The command may still run. The guest ends it when its connection closes.
                    client.close();
                    held.vm.client = None;
                }
                let timed_out =
                    matches!(&result, Err(err) if err.exit_code == GantryExitCode::TimedOut);
                if hard_ttl_hit || timed_out {
                    // The hard TTL can have cut the command off before the guest could confirm its
                    // end, so only the end of the VM proves it.
                    let stopped = self.teardown(&mut held, Ending::Done).await;
                    stopped.map_err(|unproven| match &result {
                        Ok(_) => unproven,
                        Err(err) => unproven.context(&err.to_string()),
                    })?;
                }
                DaemonResponse::ExecFinished(result?)
            }
            DaemonRequest::GuiLaunch {
                lease_id,
                owner,
                argv,
                cwd,
                env,
                secret_env,
                wait_ms,
            } => {
                program(&argv)?;
                let (mut held, client) = self.acquire(&lease_id, &owner).await?;
                let request = AgentRequest::GuiLaunch {
                    argv,
                    cwd,
                    env,
                    secret_env,
                    wait_ms,
                };
                let work = async {
                    let waited = self
                        .wait_desktop_ready(
                            &held,
                            &client,
                            DesktopWait::Unpaused(self.config.ready_timeout),
                        )
                        .await?;
                    Ok((guest::gui_launch(&client, request, wait_ms).await, waited))
                };
                let (reply, waited) = self.operate(&held, work).await?;
                match reply {
                    guest::GuiLaunchReply::Launched { pid, desktop_state } => {
                        held.vm.desktop = Some(desktop_state);
                        DaemonResponse::GuiLaunched { pid, desktop_state }
                    }
                    guest::GuiLaunchReply::Failed {
                        error,
                        desktop_state,
                    } => {
                        if let Some(state) = desktop_state.or(waited) {
                            held.vm.desktop = Some(state);
                        }
                        return Err(error);
                    }
                }
            }
            DaemonRequest::Screenshot {
                lease_id,
                owner,
                name,
                source,
                output_path,
            } => {
                output_path.as_deref().map_or(Ok(()), absolute)?;
                if !is_safe_name(&name) {
                    return Err(DaemonError::usage(format!(
                        "invalid screenshot name {name:?}"
                    )));
                }
                let mut held = self.acquire_lease_handle(&lease_id, &owner).await?;
                let deadline = Instant::now() + AUTO_GUEST_LIMIT;
                let client = match source {
                    ScreenshotCaptureMode::Host => None,
                    ScreenshotCaptureMode::Guest => Some(self.connect(&mut held).await?),
                    ScreenshotCaptureMode::Auto => {
                        if Instant::now() >= deadline {
                            None
                        } else {
                            timeout_at(deadline, self.connect(&mut held))
                                .await
                                .ok()
                                .and_then(Result::ok)
                        }
                    }
                };
                let work = async {
                    let desktop = match (source, client.as_ref()) {
                        (ScreenshotCaptureMode::Guest, Some(client)) => {
                            self.wait_desktop_ready(
                                &held,
                                client,
                                DesktopWait::Unpaused(self.config.ready_timeout),
                            )
                            .await?
                        }
                        (ScreenshotCaptureMode::Auto, Some(client)) => {
                            if Instant::now() >= deadline {
                                None
                            } else {
                                self.wait_desktop_ready(
                                    &held,
                                    client,
                                    DesktopWait::WallClock(deadline),
                                )
                                .await
                                .ok()
                                .flatten()
                            }
                        }
                        _ => None,
                    };
                    let guest_limit = (source == ScreenshotCaptureMode::Auto)
                        .then(|| deadline.saturating_duration_since(Instant::now()));
                    let (shot, shot_desktop) = self
                        .screenshot(
                            &held,
                            client.as_ref(),
                            &name,
                            source,
                            output_path,
                            guest_limit,
                        )
                        .await;
                    Ok((shot, shot_desktop.or(desktop)))
                };
                let (screenshot, desktop) = self.operate(&held, work).await?;
                if let Some(state) = desktop {
                    held.vm.desktop = Some(state);
                }
                let screenshot = screenshot?;
                DaemonResponse::ScreenshotSaved { screenshot }
            }
            DaemonRequest::DestroyLease {
                lease_id,
                owner,
                force,
            } => {
                check_owner_permission(&self.lease(&lease_id)?, &owner)?;
                if force {
                    self.slot(&lease_id).stop.set();
                }
                let mut held = self.hold(&lease_id).await?;
                let ending = if force { Ending::Forced } else { Ending::Done };
                self.teardown(&mut held, ending).await?;
                DaemonResponse::LeaseDestroyed {
                    lease: Box::new(held.lease),
                }
            }
            DaemonRequest::TcpForward { .. } => {
                return Err(DaemonError::usage("tcp_forward needs a socket connection"));
            }
            DaemonRequest::Reconcile => {
                let (released, pending) = self.sweep().await?;
                DaemonResponse::Reconciled { released, pending }
            }
            DaemonRequest::Shutdown => {
                self.request_shutdown();
                DaemonResponse::ShuttingDown
            }
        })
    }

    async fn create_lease(&self, spec: &RunSpec) -> Result<DaemonResponse, DaemonError> {
        let mut reservation = self.reserve(spec).await?;
        let created = reservation.created;
        if created && let Err(err) = self.start(&mut reservation, spec).await {
            return Err(self.abandon(&mut reservation, spec, err).await);
        }
        let mut held = reservation.held;
        if held.lease.state != LeaseState::Ready {
            return Err(DaemonError::infra(format!(
                "lease `{}` of an earlier request with this key ended before it could be used",
                held.lease.lease_id
            )));
        }
        if !created {
            self.admit(&mut held).await?;
        }
        let lease = Box::new(held.lease);
        Ok(DaemonResponse::LeaseCreated { lease, created })
    }

    /// Does not wait for an operation in progress.
    async fn inspect(&self, lease: gantry_vm::LeaseRecord) -> DaemonResponse {
        let cede_pause = self.probe(&lease).status().await;
        let vm_state = match (lease.pid, self.backend(&lease.backend)) {
            (Some(_), Ok(backend)) => backend
                .inspect(&crate::manager::recover_handle(&lease))
                .await
                .ok(),
            _ => None,
        };
        DaemonResponse::Lease {
            lease: Box::new(lease),
            vm_state,
            cede_pause,
        }
    }

    /// Saves a screenshot. `Host` works without the guest. `Auto` asks the guest first, and uses the
    /// host's view of the display if the guest does not answer or cannot capture its desktop.
    pub(crate) async fn screenshot(
        &self,
        held: &Held,
        client: Option<&GuestClient>,
        name: &str,
        mode: ScreenshotCaptureMode,
        output_path: Option<PathBuf>,
        guest_limit: Option<Duration>,
    ) -> (
        Result<ScreenshotEvidence, DaemonError>,
        Option<DesktopState>,
    ) {
        let artifacts = match artifact_dir(held) {
            Ok(dir) => dir,
            Err(err) => return (Err(err), None),
        };
        let save_as = |bucket: &str| -> io::Result<PathBuf> {
            if let Some(path) = &output_path {
                return Ok(path.clone());
            }
            let dir = artifacts.join(bucket);
            private_dir(&dir)?;
            Ok(dir.join(format!("{name}.png")))
        };
        let mut guest_error = None;
        let mut observed_desktop = None;
        if mode != ScreenshotCaptureMode::Host {
            let reply = match client {
                None => guest::GuestScreenshotReply::Failed {
                    error: DaemonError::infra("the guest agent does not answer"),
                    desktop_state: None,
                },
                Some(client) if mode == ScreenshotCaptureMode::Guest => {
                    guest::screenshot(client).await
                }
                Some(client) => match guest_limit.unwrap_or(AUTO_GUEST_LIMIT) {
                    limit if limit.is_zero() => guest::GuestScreenshotReply::Failed {
                        error: DaemonError::infra("the guest took too long"),
                        desktop_state: None,
                    },
                    limit => timeout(limit, guest::screenshot(client))
                        .await
                        .unwrap_or_else(|_| guest::GuestScreenshotReply::Failed {
                            error: DaemonError::infra("the guest took too long"),
                            desktop_state: None,
                        }),
                },
            };
            match reply {
                guest::GuestScreenshotReply::Captured {
                    screenshot: shot,
                    desktop_state,
                } => {
                    let saved = save_as("guest").and_then(|path| {
                        fs::write(&path, &shot.png)?;
                        Ok(ScreenshotEvidence {
                            path,
                            source: match shot.backend.as_str() {
                                "dxgi" => ScreenshotSource::GuestDxgi,
                                "wgc" => ScreenshotSource::GuestWgc,
                                _ => ScreenshotSource::GuestOther,
                            },
                            captured_at_epoch_s: now_epoch_secs(),
                            width: Some(shot.width),
                            height: Some(shot.height),
                        })
                    });
                    return (saved.map_err(Into::into), Some(desktop_state));
                }
                guest::GuestScreenshotReply::Failed {
                    error,
                    desktop_state,
                } => {
                    observed_desktop = desktop_state;
                    if mode == ScreenshotCaptureMode::Guest {
                        return (Err(error), observed_desktop);
                    }
                    guest_error = Some(error);
                }
            }
        }
        // QEMU writes PNG when given a .png path.
        let path = match save_as("host") {
            Ok(path) => path,
            Err(err) => return (Err(err.into()), observed_desktop),
        };
        let backend = match self.backend(&held.lease.backend) {
            Ok(backend) => backend,
            Err(err) => return (Err(err.into()), observed_desktop),
        };
        if let Err(err) = backend.screenshot(&held.handle(), &path).await {
            let guest = guest_error.map_or_else(String::new, |err| format!("; guest: {err}"));
            return (
                Err(DaemonError::infra(format!("host screenshot: {err}{guest}"))),
                observed_desktop,
            );
        }
        (
            Ok(ScreenshotEvidence {
                path,
                source: ScreenshotSource::HostQmp,
                captured_at_epoch_s: now_epoch_secs(),
                width: None,
                height: None,
            }),
            observed_desktop,
        )
    }
}

fn program(argv: &[String]) -> Result<(), DaemonError> {
    if argv.first().is_none_or(String::is_empty) {
        return Err(DaemonError::usage("argv must start with a program"));
    }
    Ok(())
}

pub(crate) fn absolute(path: &Path) -> Result<(), DaemonError> {
    if path.is_absolute() {
        return Ok(());
    }
    let path = path.display();
    Err(DaemonError::usage(format!(
        "host path {path} must be absolute"
    )))
}

/// Fails unless `dir` is missing or an empty directory. Exported files never replace others.
pub(crate) fn empty_dir(dir: &Path) -> Result<(), DaemonError> {
    let problem = match fs::read_dir(dir).map(|mut entries| entries.next().is_none()) {
        Ok(true) => return Ok(()),
        Ok(false) => "it is not empty".to_owned(),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => err.to_string(),
    };
    let message = format!("cannot export to {}: {problem}", dir.display());
    Err(DaemonError::new(GantryExitCode::Usage, message))
}
