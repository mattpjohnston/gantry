//! Dispatch of `gantry.daemon/v1` requests, and operations on a lease that is already running.

use std::sync::Arc;

use gantry_vm::{LeaseState, RunSpec, RunStep, ScreenshotCaptureMode, check_owner_permission};

use crate::manager::LeaseManager;
use crate::protocol::{DaemonError, DaemonRequest, DaemonResponse, SCHEMA_V1};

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
                self.teardown(&mut held, false).await?;
                DaemonResponse::LeaseDestroyed {
                    lease: Box::new(held.lease),
                }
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
        let lease = reservation.held.lease;
        if lease.state != LeaseState::Ready {
            return Err(DaemonError::infra(format!(
                "lease `{}` of an earlier request with this key ended before it could be used",
                lease.lease_id
            )));
        }
        let lease = Box::new(self.renew(&lease.lease_id)?);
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
}
