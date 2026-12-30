//! Lease lifecycle: admission, boot, reuse, expiry and proven teardown.

use std::collections::HashMap;
use std::fs::{self, File, TryLockError};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use gantry_guest_protocol::{
    AgentRequest, AgentResponse, DesktopState, GuestClient, ProtocolError,
};
use gantry_policy::{AdmissionMode, PolitenessConfig, evaluate_capacity, sample_linux_pressure};
use gantry_vm::{
    AdmissionWrapper, BootSpec, CreateLeaseRequest, DisplaySpec, GantryExitCode, GantryReceipt,
    GuestOs, GuestWorkload, LaunchMode, LeaseRecord, LeaseState, LeaseStore, NetworkSpec, RunSpec,
    VmBackend, VmError, VmHandle, VmRuntimeState, VmSpec, check_owner_permission, now_epoch_secs,
    preserve_runtime_files_for_forensics, remove_dir_if_exists, remove_kept_subdir_if_vacant,
    resolve_recorded_launch,
};
use serde::de::IgnoredAny;
use tokio::sync::{OwnedMutexGuard, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until, timeout};
use uuid::Uuid;

use crate::cede_pause::{CedePauseStatus, PauseProbe};
use crate::guest::{self, GuestConnector};
use crate::protocol::DaemonError;
use crate::run::FinishedRun;
use crate::server::private_dir;
use crate::templates::load_template;

/// Memory for the VMM itself on top of guest memory.
const VMM_OVERHEAD_MIB: u32 = 512;
/// Exit code of `cede run` when it refuses a job for lack of capacity.
const CEDE_DEFERRED: i32 = 75;
/// How long a guest may take to power off before its disk is kept.
const POWER_OFF_GRACE: Duration = Duration::from_secs(10);
/// How long a guest that was ready before may take to answer a new connection.
const RECONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Directory below the runtime directory that holds the disk of a failed VM.
const KEPT_DIR: &str = "kept";

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub state_dir: PathBuf,
    pub templates_dir: PathBuf,
    pub ovmf_code_path: PathBuf,
    pub admission: AdmissionMode,
    pub cede_bin: PathBuf,
    /// How long Cede may queue a VM before it defers it.
    pub admission_wait_secs: u32,
    /// Limits for [`AdmissionMode::FallbackHost`], as is `max_slots`.
    pub politeness: PolitenessConfig,
    pub max_slots: u32,
    /// How long a VM may take from launch until its guest agent answers.
    pub ready_timeout: Duration,
    /// Guest directory for `workspace_in` and `workspace_out`. The default depends on the OS.
    pub guest_workspace: Option<String>,
    /// How long a TCP forward stays open without data once the caller has finished sending.
    pub half_closed_timeout: Duration,
}

impl DaemonConfig {
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        let state_dir = state_dir.into();
        Self {
            templates_dir: state_dir.join("templates"),
            state_dir,
            ovmf_code_path: "/usr/share/edk2/ovmf/OVMF_CODE_4M.secboot.qcow2".into(),
            admission: AdmissionMode::default(),
            cede_bin: "cede".into(),
            admission_wait_secs: 30,
            politeness: PolitenessConfig::default(),
            max_slots: 4,
            ready_timeout: Duration::from_secs(300),
            guest_workspace: None,
            half_closed_timeout: Duration::from_secs(30),
        }
    }
}

/// The driver for each kind of [`BootSpec`].
#[derive(Clone)]
pub struct Backends {
    pub linux_direct: Arc<dyn VmBackend>,
    pub qemu_uefi: Arc<dyn VmBackend>,
}

/// A flag that stays set.
#[derive(Default)]
pub(crate) struct Latch(watch::Sender<bool>);

impl Latch {
    pub(crate) fn set(&self) {
        self.0.send_replace(true);
    }

    pub(crate) fn is_set(&self) -> bool {
        *self.0.borrow()
    }

    pub(crate) async fn wait(&self) {
        let _ = self.0.subscribe().wait_for(|set| *set).await;
    }
}

/// The part of a lease that exists only in this process.
#[derive(Default)]
pub(crate) struct Vm {
    /// Set once this process has tried to boot the VM.
    pub handle: Option<VmHandle>,
    /// Shared by all operations: a QEMU guest has one port, and Windows GUI programs end with the
    /// connection that launched them.
    pub client: Option<GuestClient>,
    pub desktop: Option<DesktopState>,
    /// Set by the run that created the lease once it is over, for identical requests that wait.
    pub finished: Option<FinishedRun>,
    /// The disk is to be kept. The lease says so too, unless it could not be saved.
    retain: bool,
}

#[derive(Default)]
pub(crate) struct Slot {
    /// Acquired before `vm` so panic recovery keeps exclusive lease ownership ahead of waiters
    /// queued in `reserve()` when `vm` drops during unwind.
    owner: Arc<tokio::sync::Mutex<()>>,
    vm: Arc<tokio::sync::Mutex<Vm>>,
    /// Set once the VM is to be destroyed. Ends the operations that wait for it.
    pub stop: Latch,
    /// Set once an operation was cut off by the hard TTL. The wall clock can move back behind the
    /// deadline afterwards, but the VM still has to go.
    pub(crate) hard_ttl_expired: AtomicBool,
    /// See [`Admitted`].
    admitted: AtomicBool,
}

/// Shows that the lease of a slot is in use by an operation that was admitted, for as long as this
/// exists. Whoever only waits for admission holds the slot too, but may not keep an idle lease alive.
struct Admitted(Arc<Slot>);

impl Admitted {
    fn new(slot: &Arc<Slot>) -> Self {
        slot.admitted.store(true, Ordering::Release);
        Self(Arc::clone(slot))
    }
}

impl Drop for Admitted {
    fn drop(&mut self) {
        self.0.admitted.store(false, Ordering::Release);
    }
}

/// Why a VM is torn down, which decides what becomes of its files.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ending {
    /// Nothing went wrong, or its lease has expired.
    Done,
    /// An operation failed. Keeps the disk if the lease asks for it.
    Failed,
    /// Its owner wants it gone, also if its disk was to be kept.
    Forced,
}

/// What a teardown does with the files of a VM.
#[derive(Clone, Copy)]
struct Disposal {
    /// Keep the disk.
    retain: bool,
    /// Delete the kept disk and the artifacts. Never set together with `retain`.
    cleanup: bool,
}

impl Disposal {
    /// Records the teardown. Every change of a lease to `Destroying` by a teardown goes through here,
    /// so that none forgets what an earlier attempt was to keep or delete.
    fn record(self, lease: &mut LeaseRecord) {
        lease.state = LeaseState::Destroying;
        lease.retain_for_forensics = (lease.retain_for_forensics || self.retain) && !self.cleanup;
        lease.cleanup_artifacts_on_release |= self.cleanup;
    }
}

/// Exclusive use of one lease. Teardown and guest operations need it, so they never overlap.
pub(crate) struct Held {
    pub slot: Arc<Slot>,
    /// Dropped before `vm`, so that it cannot end the admission of the next holder.
    admitted: Option<Admitted>,
    pub vm: OwnedMutexGuard<Vm>,
    /// Dropped after `vm` so waiters waking on `owner` never observe `vm` still locked.
    owner: Option<OwnedMutexGuard<()>>,
    pub lease: LeaseRecord,
}

impl Held {
    pub(crate) fn take_owner(&mut self) -> Option<OwnedMutexGuard<()>> {
        self.owner.take()
    }

    pub(crate) fn set_owner(&mut self, owner: Option<OwnedMutexGuard<()>>) {
        self.owner = owner;
    }

    pub(crate) fn handle(&self) -> VmHandle {
        let booted_here = self.vm.handle.clone();
        booted_here.unwrap_or_else(|| recover_handle(&self.lease))
    }

    fn dispose(&self, ending: Ending) -> Disposal {
        let was_kept = self.lease.state == LeaseState::KeptForForensics;
        let keeps = self.lease.keep_on_fail_secs.is_some_and(|secs| secs > 0);
        let failed = ending == Ending::Failed && keeps && self.handle().pid.is_some();
        let wanted = self.vm.retain || self.lease.retain_for_forensics || failed;
        let cleanup = was_kept || (wanted && ending == Ending::Forced);
        Disposal {
            retain: wanted && !cleanup,
            cleanup,
        }
    }
}

pub(crate) struct Reservation {
    pub held: Held,
    pub created: bool,
    pub boot: BootSpec,
}

/// What a new lease records about its VM, and what a request must match to reuse one.
#[derive(PartialEq, Eq)]
struct VmConfig {
    os: GuestOs,
    memory_mib: u32,
    vcpus: u32,
    backend: String,
    image_digest: Option<String>,
    egress_mode: Option<String>,
    fingerprint: Option<String>,
}

impl VmConfig {
    fn of(lease: &LeaseRecord) -> Self {
        Self {
            os: lease.os,
            memory_mib: lease.memory_mib,
            vcpus: lease.vcpus,
            backend: lease.backend.clone(),
            image_digest: lease.image_digest.clone(),
            egress_mode: lease.egress_mode.clone(),
            fingerprint: lease.config_fingerprint.clone(),
        }
    }
}

pub struct LeaseManager {
    pub(crate) config: DaemonConfig,
    backends: Backends,
    connector: Arc<dyn GuestConnector>,
    store: Mutex<LeaseStore>,
    slots: Mutex<HashMap<String, Arc<Slot>>>,
    /// Held from the capacity check until the new lease counts as committed memory.
    admission: tokio::sync::Mutex<()>,
    pub(crate) shutdown: Latch,
    state_lock: File,
}

impl std::fmt::Debug for Backends {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Backends").finish_non_exhaustive()
    }
}

impl Drop for LeaseManager {
    /// Closing the file is not enough: a child process that is just being started has a copy of it.
    fn drop(&mut self) {
        let _ = self.state_lock.unlock();
    }
}

impl std::fmt::Debug for LeaseManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("LeaseManager");
        debug.field("config", &self.config).finish_non_exhaustive()
    }
}

/// How long [`LeaseManager::wait_desktop_ready`] waits for a Windows desktop to become ready.
pub(crate) enum DesktopWait {
    /// Explicit guest operations: time paused by Cede does not count toward `Duration`.
    Unpaused(Duration),
    /// `Auto` fallback: strict wall-clock deadline so host QMP fallback always runs in time.
    WallClock(Instant),
}

impl LeaseManager {
    /// Takes over `state_dir` and tears down what an earlier daemon left behind.
    ///
    /// Ready VMs that still run keep their leases. Fails if another daemon uses the directory, or if
    /// it cannot be told which VMs still run.
    pub async fn open(
        config: DaemonConfig,
        backends: Backends,
        connector: Arc<dyn GuestConnector>,
    ) -> Result<Arc<Self>, DaemonError> {
        private_dir(&config.state_dir)?;
        let state_lock = File::create(config.state_dir.join("gantryd.lock"))?;
        state_lock.try_lock().map_err(|err| {
            let problem = match err {
                TryLockError::WouldBlock => "another gantryd is using it".to_owned(),
                TryLockError::Error(err) => err.to_string(),
            };
            DaemonError::infra(format!("lock {}: {problem}", config.state_dir.display()))
        })?;
        let store = LeaseStore::open(&config.state_dir)?;
        let manager = Arc::new(Self {
            config,
            backends,
            connector,
            store: Mutex::new(store),
            slots: Mutex::default(),
            admission: tokio::sync::Mutex::default(),
            shutdown: Latch::default(),
            state_lock,
        });
        // A VM that Cede paused while no daemon ran was not idle.
        let leases = manager.store().list(None)?;
        for lease in leases.iter().filter(|lease| holds_vm(lease)) {
            manager.credit_pauses(lease).await?;
        }
        manager.reclaim()?;
        manager.sweep().await?;
        Ok(manager)
    }

    /// Marks what an earlier daemon left behind for teardown.
    fn reclaim(&self) -> Result<(), VmError> {
        let store = self.store();
        store.reconcile_on_startup(now_epoch_secs())?;
        // The request that was using such a VM died with the earlier daemon.
        for mut lease in store.list(None)? {
            if !lease.state.is_terminal() && lease.state != LeaseState::Ready {
                lease.state = LeaseState::Destroying;
                store.save(&lease)?;
            }
        }
        Ok(())
    }

    /// Interrupts operations in progress and stops [`crate::DaemonServer::run`]. Runs still destroy
    /// their VMs. Other leases keep theirs for the next daemon.
    pub fn request_shutdown(&self) {
        self.shutdown.set();
    }

    pub(crate) fn store(&self) -> MutexGuard<'_, LeaseStore> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn slots(&self) -> MutexGuard<'_, HashMap<String, Arc<Slot>>> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn slot(&self, lease_id: &str) -> Arc<Slot> {
        Arc::clone(self.slots().entry(lease_id.to_owned()).or_default())
    }

    pub(crate) fn lease(&self, lease_id: &str) -> Result<LeaseRecord, VmError> {
        find(&self.store(), lease_id)
    }

    /// Changes the stored lease. Every write goes through the `store` mutex, so none is lost.
    ///
    /// The lease is known to exist, so a failure is never the caller's mistake.
    pub(crate) fn update(
        &self,
        lease_id: &str,
        change: impl FnOnce(&mut LeaseRecord),
    ) -> Result<LeaseRecord, VmError> {
        let store = self.store();
        let saved = find(&store, lease_id).and_then(|mut lease| {
            change(&mut lease);
            store.save(&lease)
        });
        saved.map_err(|err| match err {
            VmError::InvalidSpec(problem) => VmError::Io {
                op: "update lease",
                source: io::Error::other(problem),
            },
            err => err,
        })
    }

    /// Restarts the idle timer of a lease in use, also if it ran out during the operation, and applies
    /// `change`. New operations need [`Self::admit`] instead.
    pub(crate) async fn renew(
        &self,
        lease: &LeaseRecord,
        change: impl FnOnce(&mut LeaseRecord),
    ) -> Result<LeaseRecord, VmError> {
        let pause = self.probe(lease).status().await;
        self.update(&lease.lease_id, |lease| {
            if restart_idle_timer(lease, pause) {
                change(lease);
            }
        })
    }

    /// Moves the idle timer on by the time for which Cede paused the VM since it was last set.
    async fn credit_pauses(&self, lease: &LeaseRecord) -> Result<LeaseRecord, VmError> {
        let probe = self.probe(lease);
        if !probe.has_job() {
            return Ok(lease.clone());
        }
        let pause = probe.status().await;
        self.update(&lease.lease_id, |lease| {
            let now = now_epoch_secs();
            let paused_ms = pause
                .pause_total_ms
                .saturating_sub(lease.pause_total_ms_baseline);
            let credited = lease
                .last_active_epoch_s
                .saturating_add(paused_ms.div_ceil(1000));
            lease.last_active_epoch_s = if pause.paused { now } else { now.min(credited) };
            see_pauses(lease, pause);
        })
    }

    pub(crate) fn backend(&self, name: &str) -> Result<Arc<dyn VmBackend>, VmError> {
        [&self.backends.linux_direct, &self.backends.qemu_uefi]
            .into_iter()
            .find(|backend| backend.name() == name)
            .cloned()
            .ok_or_else(|| VmError::MissingCapability(format!("no backend `{name}`")))
    }

    pub(crate) fn probe(&self, lease: &LeaseRecord) -> PauseProbe {
        PauseProbe::new(&self.config.cede_bin, lease.cede_job_id.as_deref())
    }

    /// Waits for exclusive use of a lease, and reads the lease again once it has it.
    pub(crate) async fn hold(&self, lease_id: &str) -> Result<Held, DaemonError> {
        self.hold_slot(self.slot(lease_id), lease_id).await
    }

    pub(crate) async fn hold_slot(
        &self,
        slot: Arc<Slot>,
        lease_id: &str,
    ) -> Result<Held, DaemonError> {
        let owner = Arc::clone(&slot.owner).lock_owned().await;
        let vm = Arc::clone(&slot.vm).lock_owned().await;
        let lease = self.lease(lease_id)?;
        Ok(Held {
            slot,
            admitted: None,
            vm,
            owner: Some(owner),
            lease,
        })
    }

    /// Reacquires `slot.vm` after an inner `spawn_contained` task unwound while the outer frame
    /// still held `owner`, preserving strict `owner -> vm` lock ordering with zero window for
    /// queued waiters to enter first.
    pub(crate) async fn reacquire_after_panic(
        &self,
        slot: Arc<Slot>,
        owner: Option<OwnedMutexGuard<()>>,
        lease_id: &str,
    ) -> Result<Held, DaemonError> {
        let vm = Arc::clone(&slot.vm).lock_owned().await;
        let lease = self.lease(lease_id)?;
        Ok(Held {
            slot,
            admitted: None,
            vm,
            owner,
            lease,
        })
    }

    /// Holds a ready lease for a new operation by `owner`. Asks nothing of the guest.
    pub(crate) async fn acquire_lease_handle(
        &self,
        lease_id: &str,
        owner: &str,
    ) -> Result<Held, DaemonError> {
        check_owner_permission(&self.lease(lease_id)?, owner)?;
        let mut held = self.hold(lease_id).await?;
        self.admit(&mut held).await?;
        Ok(held)
    }

    /// Holds a ready lease for a new operation by `owner` and connects to its guest.
    pub(crate) async fn acquire(
        &self,
        lease_id: &str,
        owner: &str,
    ) -> Result<(Held, GuestClient), DaemonError> {
        let mut held = self.acquire_lease_handle(lease_id, owner).await?;
        let client = self.connect(&mut held).await?;
        Ok((held, client))
    }

    /// Restarts the idle timer for a new operation. Fails unless the lease is ready, not expired and
    /// not replaced by a newer one. A hard TTL that was reached once stays so, whatever the clock says.
    pub(crate) async fn admit(&self, held: &mut Held) -> Result<(), DaemonError> {
        held.admitted = None;
        let lease_id = held.lease.lease_id.clone();
        let state = held.lease.state;
        if state != LeaseState::Ready {
            return Err(DaemonError::usage(format!(
                "lease `{lease_id}` is {state:?} and cannot be used"
            )));
        }
        if held.slot.hard_ttl_expired.load(Ordering::Acquire) {
            return Err(DaemonError::usage(format!(
                "lease `{lease_id}` has expired (hard TTL reached)"
            )));
        }
        self.credit_pauses(&held.lease).await?;
        held.lease = self.store().touch(&lease_id, now_epoch_secs())?;
        held.admitted = Some(Admitted::new(&held.slot));
        Ok(())
    }

    /// Returns a client that the guest answers.
    pub(crate) async fn connect(&self, held: &mut Held) -> Result<GuestClient, DaemonError> {
        if let Some(client) = held.vm.client.clone() {
            let probe = self.probe(&held.lease);
            let ping =
                guest::call_unpaused(&client, AgentRequest::Ping, guest::CALL_TIMEOUT, &probe);
            let answered = self.bounded(held, async { Ok(ping.await.is_ok()) }).await?;
            if answered {
                return Ok(client);
            }
            // The port of a QEMU guest takes one connection at a time, and an open TCP forward would
            // keep this one.
            client.close();
            held.vm.client = None;
        }
        let ready = self.wait_ready(held, RECONNECT_TIMEOUT);
        let (client, desktop) = self.bounded(held, ready).await?;
        held.vm.client = Some(client.clone());
        held.vm.desktop = Some(desktop);
        Ok(client)
    }

    /// Runs an admitted operation within [`Self::bounded`], then restarts the idle timer: a long
    /// operation is not idle time. A lease past its hard TTL is not renewed.
    pub(crate) async fn operate<T>(
        &self,
        held: &Held,
        work: impl Future<Output = Result<T, DaemonError>>,
    ) -> Result<T, DaemonError> {
        let result = self.bounded(held, work).await;
        if !held.slot.hard_ttl_expired.load(Ordering::Acquire)
            && let Err(err) = self.renew(&held.lease, |_| {}).await
        {
            let id = &held.lease.lease_id;
            eprintln!("gantryd: cannot restart the idle timer of lease {id}: {err}");
        }
        result
    }

    /// Runs `work` until it ends, the lease is to be destroyed or reaches its hard TTL, or the daemon
    /// shuts down.
    pub(crate) async fn bounded<T>(
        &self,
        held: &Held,
        work: impl Future<Output = Result<T, DaemonError>>,
    ) -> Result<T, DaemonError> {
        let deadline = held.lease.hard_deadline_epoch_s;
        let left = Duration::from_secs(deadline.saturating_sub(now_epoch_secs()));
        tokio::select! {
            biased;
            () = held.slot.stop.wait() => {
                Err(DaemonError::undetermined("interrupted because the lease is being destroyed"))
            }
            () = self.shutdown.wait() => {
                Err(DaemonError::undetermined("interrupted because gantryd is shutting down"))
            }
            result = work => result,
            () = sleep(left) => {
                held.slot.hard_ttl_expired.store(true, Ordering::Release);
                Err(DaemonError::new(GantryExitCode::TimedOut, "the lease reached its hard TTL"))
            }
        }
    }

    /// Resolves the image and the driver of `spec`.
    fn resolve(&self, spec: &RunSpec) -> Result<(BootSpec, VmConfig), DaemonError> {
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
            let (dir, ovmf) = (&self.config.templates_dir, &self.config.ovmf_code_path);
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
            BootSpec::LinuxDirect { .. } => &self.backends.linux_direct,
            BootSpec::QemuUefi { .. } => &self.backends.qemu_uefi,
            BootSpec::MacOsVz { .. } => {
                return Err(DaemonError::infra("macOS guests are not supported yet"));
            }
        };
        // With the fields of `VmConfig`, all that `start` puts in the `VmSpec` of this request.
        let fingerprint = serde_json::to_string(&(
            &spec.template,
            &boot,
            &spec.network,
            &spec.display,
            &spec.clone_policy,
        ))
        .map_err(io::Error::from)?;
        let config = VmConfig {
            os: spec.os,
            memory_mib: spec.memory_mib.get(),
            vcpus: spec.vcpus.get(),
            backend: backend.name().to_owned(),
            image_digest,
            egress_mode: Some(egress_mode.to_owned()),
            fingerprint: Some(fingerprint),
        };
        Ok((boot, config))
    }

    /// Creates a lease, or waits for the active one with the same idempotency key.
    pub(crate) async fn reserve(&self, spec: &RunSpec) -> Result<Reservation, DaemonError> {
        let (boot, config) = self.resolve(spec)?;
        if spec.idempotency_key.is_some() {
            // Otherwise a lease that Cede paused would look idle and be replaced.
            let leases = self.store().list(Some(&spec.owner))?;
            for lease in leases.iter().filter(|lease| {
                lease.state == LeaseState::Ready && lease.idempotency_key == spec.idempotency_key
            }) {
                self.credit_pauses(lease).await?;
            }
        }
        let admission = self.admission.lock().await;
        let (lease, created, slot) = {
            let store = self.store();
            let (lease, created) = store.create_or_get(&CreateLeaseRequest {
                owner: spec.owner.clone(),
                idempotency_key: spec.idempotency_key.clone(),
                os: config.os,
                backend: config.backend.clone(),
                memory_mib: config.memory_mib,
                vcpus: config.vcpus,
                ttl_secs: spec.ttl_secs,
                idle_timeout_secs: spec.idle_timeout_secs,
                keep_on_fail_secs: spec.keep_on_fail_secs,
                now_epoch_s: now_epoch_secs(),
            })?;
            // Before the lease can be released, so that a run which ends now is seen in this slot.
            let slot = self.slot(&lease.lease_id);
            (lease, created, slot)
        };
        if !created {
            // Its creator may still be booting it, and must not hold up other admissions.
            drop(admission);
        }
        let mut reservation = Reservation {
            held: self.hold_slot(slot, &lease.lease_id).await?,
            created,
            boot,
        };
        if created {
            // A new lease has not been idle.
            reservation.held.admitted = Some(Admitted::new(&reservation.held.slot));
            if let Err(err) = self.set_up(&mut reservation.held, config) {
                return Err(self.abandon(&mut reservation, spec, err).await);
            }
        } else if VmConfig::of(&reservation.held.lease) != config {
            return Err(DaemonError::usage(format!(
                "idempotency_key belongs to lease `{}` with another os, size, backend, image, \
                 network, display or clone policy",
                lease.lease_id
            )));
        }
        Ok(reservation)
    }

    /// Records what a new lease will run, and checks that the host has room for it.
    fn set_up(&self, held: &mut Held, config: VmConfig) -> Result<(), DaemonError> {
        held.lease = self.update(&held.lease.lease_id, |lease| {
            lease.image_digest = config.image_digest;
            lease.egress_mode = config.egress_mode;
            lease.config_fingerprint = config.fingerprint;
        })?;
        self.check_capacity(&held.lease)
    }

    /// Without Cede, defers a new lease unless the host has room for it.
    fn check_capacity(&self, lease: &LeaseRecord) -> Result<(), DaemonError> {
        if self.config.admission == AdmissionMode::Cede {
            return Ok(());
        }
        let defer = |reason| Err(DaemonError::new(GantryExitCode::Deferred, reason));
        let Some(sample) = sample_linux_pressure() else {
            return defer("cannot read host memory and pressure from /proc".to_owned());
        };
        let leases = self.store().list(None)?;
        let others = leases
            .iter()
            .filter(|other| !other.state.is_terminal() && other.lease_id != lease.lease_id)
            .count();
        let committed = self.store().total_committed_memory_mib()? - u64::from(lease.memory_mib);
        let decision = evaluate_capacity(
            &self.config.politeness,
            &sample,
            false,
            self.config
                .max_slots
                .saturating_sub(u32::try_from(others).unwrap_or(u32::MAX)),
            u64::from(lease.memory_mib) + u64::from(VMM_OVERHEAD_MIB),
            committed,
        );
        match (decision.target_slots, decision.hold_reason) {
            (0, Some(reason)) => defer(format!("host has no capacity: {reason:?}")),
            (0, None) => defer(format!("all {} VM slots are in use", self.config.max_slots)),
            _ => Ok(()),
        }
    }

    /// Boots the VM of a new lease and waits for its guest agent.
    pub(crate) async fn start(
        &self,
        reservation: &mut Reservation,
        spec: &RunSpec,
    ) -> Result<(), DaemonError> {
        let held = &mut reservation.held;
        let id = held.lease.lease_id.clone();
        let backend = self.backend(&held.lease.backend)?;
        let artifact_dir = self.config.state_dir.join("artifacts").join(&id);
        private_dir(&artifact_dir)?;
        held.lease = self.update(&id, |lease| {
            lease.state = LeaseState::Preparing;
            lease.artifact_dir = Some(artifact_dir);
        })?;
        let memory_mib = spec.memory_mib.get().saturating_add(VMM_OVERHEAD_MIB);
        let mut vm_spec = VmSpec {
            vm_id: id.clone(),
            os: spec.os,
            vcpus: spec.vcpus,
            memory_mib: spec.memory_mib,
            runtime_dir: held.lease.runtime_dir.clone(),
            boot: reservation.boot.clone(),
            network: spec.network.clone(),
            display: spec.display,
            clone_policy: spec.clone_policy,
            admission: match self.config.admission {
                AdmissionMode::Cede => AdmissionWrapper::Cede {
                    need_mib: memory_mib,
                    limit_mib: memory_mib,
                    wait_secs: self.config.admission_wait_secs,
                },
                AdmissionMode::FallbackHost => AdmissionWrapper::Direct,
            },
            boot_timeout: None,
            virtio_fs_socket: None,
            workload: GuestWorkload::default(),
        };
        let mut handle = backend.prepare(&vm_spec).await?;
        handle.boot_id = Some(Uuid::new_v4().to_string());
        held.vm.handle = Some(handle.clone());
        // Record the prepared handle and `Booting` before computing remaining TTL so a slow ledger
        // write cannot make the boot budget stale and teardown can still delete the prepared disk.
        held.lease = self.update(&id, |lease| {
            lease.state = LeaseState::Booting;
            lease.instance_id.clone_from(&handle.instance_id);
            lease.boot_id.clone_from(&handle.boot_id);
            lease.launch_mode = match self.config.admission {
                AdmissionMode::Cede => LaunchMode::Cede,
                AdmissionMode::FallbackHost => LaunchMode::Direct,
            };
        })?;
        let remaining_ttl = hard_deadline_remaining(held.lease.hard_deadline_epoch_s);
        if remaining_ttl == Some(Duration::ZERO) {
            held.slot.hard_ttl_expired.store(true, Ordering::Release);
            return Err(DaemonError::new(
                GantryExitCode::TimedOut,
                "the lease reached its hard TTL",
            ));
        }
        vm_spec.boot_timeout = remaining_ttl;
        if let (AdmissionWrapper::Cede { wait_secs, .. }, Some(left)) =
            (&mut vm_spec.admission, remaining_ttl)
        {
            *wait_secs = (*wait_secs).min(u32::try_from(left.as_secs()).unwrap_or(u32::MAX));
        }
        let booted = backend.boot(&mut handle, &vm_spec).await;
        // A failed boot can leave processes that teardown must know about.
        held.vm.handle = Some(handle.clone());
        held.lease = self.update(&id, |lease| record_launch(lease, &handle))?;
        booted.map_err(|err| match err {
            VmError::CommandFailed { code, .. }
                if code == CEDE_DEFERRED && self.config.admission == AdmissionMode::Cede =>
            {
                DaemonError::new(GantryExitCode::Deferred, err.to_string())
            }
            VmError::BootTimedOut(message) => {
                held.slot.hard_ttl_expired.store(true, Ordering::Release);
                DaemonError::new(
                    GantryExitCode::TimedOut,
                    format!("the lease reached its hard TTL during boot: {message}"),
                )
            }
            err => err.into(),
        })?;
        let ready = self.wait_ready(held, self.config.ready_timeout);
        let (client, desktop) = self.bounded(held, ready).await?;
        held.vm.client = Some(client);
        held.vm.desktop = Some(desktop);
        let ready = self.renew(&held.lease, |lease| lease.state = LeaseState::Ready);
        held.lease = ready.await?;
        Ok(())
    }

    async fn wait_ready(
        &self,
        held: &Held,
        limit: Duration,
    ) -> Result<(GuestClient, DesktopState), DaemonError> {
        let (backend, handle) = (self.backend(&held.lease.backend)?, held.handle());
        let probe = self.probe(&held.lease);
        let limit = probe.limit(limit).await;
        let not_ready = |vm, err: &ProtocolError| {
            DaemonError::infra(format!("no guest agent is ready and the VM is {vm}: {err}"))
        };
        let mut last = ProtocolError::Timeout;
        let ready = async {
            loop {
                let err = match guest::handshake(&*self.connector, &held.lease).await {
                    Ok(ready) => return Ok(ready),
                    Err(err) => err,
                };
                if matches!(backend.inspect(&handle).await, Ok(VmRuntimeState::Stopped)) {
                    return Err(not_ready("stopped", &err));
                }
                if matches!(err, ProtocolError::Version(_)) {
                    return Err(not_ready("running", &err));
                }
                last = err;
                sleep(Duration::from_millis(100)).await;
            }
        };
        tokio::select! {
            biased;
            result = ready => result,
            () = limit.reached() => Err(not_ready("running", &last)),
        }
    }

    /// Polls `DesktopStateQuery` (never a second `Ping`, which terminates Windows GUI apps) until
    /// a Windows guest with a virtual display reaches `DesktopReady` or a terminal
    /// locked/secure-desktop state. Always queries freshly so subsequent locks are detected, and
    /// writes every observed state into `observed` before any further await.
    pub(crate) async fn wait_desktop_ready(
        &self,
        held: &Held,
        client: &GuestClient,
        wait: DesktopWait,
        observed: &mut Option<DesktopState>,
    ) -> Result<(), DaemonError> {
        if held.lease.os != GuestOs::Windows || !lease_has_display(&held.lease) {
            return Ok(());
        }
        let (backend, handle) = (self.backend(&held.lease.backend)?, held.handle());
        let probe = self.probe(&held.lease);
        let expired = async {
            match wait {
                DesktopWait::Unpaused(limit) => probe.limit(limit).await.reached().await,
                DesktopWait::WallClock(deadline) => sleep_until(deadline).await,
            }
        };
        tokio::select! {
            biased;
            result = poll_desktop_ready(&*backend, &handle, client, &probe, observed) => result,
            () = expired => Ok(()),
        }
    }

    /// Boots a newly created lease inside a panic-contained task. On failure or panic,
    /// tears down/abandons the lease and returns the error with a saved receipt.
    pub(crate) async fn start_or_abandon(
        self: &Arc<Self>,
        mut reservation: Reservation,
        spec: &RunSpec,
    ) -> Result<Held, DaemonError> {
        let lease_id = reservation.held.lease.lease_id.clone();
        let slot = Arc::clone(&reservation.held.slot);
        let boot = reservation.boot.clone();
        let owner = reservation.held.take_owner();
        let started = crate::server::spawn_contained({
            let manager = Arc::clone(self);
            let spec = spec.clone();
            async move {
                let result = manager.start(&mut reservation, &spec).await;
                (reservation, result)
            }
        })
        .await;
        match started {
            Ok((mut reservation, Ok(()))) => {
                reservation.held.set_owner(owner);
                Ok(reservation.held)
            }
            Ok((mut reservation, Err(err))) => {
                reservation.held.set_owner(owner);
                Err(self.abandon(&mut reservation, spec, err).await)
            }
            Err(err) => {
                eprintln!("gantryd: start task for lease {lease_id} panicked: {err}");
                slot.stop.set();
                let held = self.reacquire_after_panic(slot, owner, &lease_id).await?;
                let mut reservation = Reservation {
                    held,
                    created: true,
                    boot,
                };
                Err(self
                    .abandon(
                        &mut reservation,
                        spec,
                        DaemonError::undetermined("internal error while starting VM"),
                    )
                    .await)
            }
        }
    }

    /// Tears down a VM that could not be started. Returns `err` with a receipt.
    pub(crate) async fn abandon(
        &self,
        reservation: &mut Reservation,
        spec: &RunSpec,
        err: DaemonError,
    ) -> DaemonError {
        let held = &mut reservation.held;
        let mut err = self.settle(held, err).await;
        let receipt = new_receipt(&held.lease, err.exit_code);
        save_receipt(&receipt);
        err.receipt = Some(Box::new(receipt));
        held.vm.finished = Some(FinishedRun::new(spec, &Err(err.clone())));
        err
    }

    /// Ends the VM of a failed operation. If that fails too, the outcome is `undetermined`.
    pub(crate) async fn settle(&self, held: &mut Held, err: DaemonError) -> DaemonError {
        match self.teardown(held, Ending::Failed).await {
            Ok(()) => err,
            Err(unproven) => unproven.context(&err.to_string()),
        }
    }

    /// Stops the VM and releases the lease, or keeps the disk. `ending` and the lease decide that.
    ///
    /// Until the backend proves that the VM has stopped and the lease records it, the lease stays
    /// `Destroying`: its memory stays committed. The next sweep tries again.
    pub(crate) async fn teardown(
        &self,
        held: &mut Held,
        ending: Ending,
    ) -> Result<(), DaemonError> {
        let id = held.lease.lease_id.clone();
        held.slot.stop.set();
        let disposal = held.dispose(ending);
        match self.stop_vm(held, disposal).await {
            Ok(lease) => {
                if lease.state == LeaseState::Released {
                    self.slots().remove(&id);
                }
                held.lease = lease;
                Ok(())
            }
            Err(err) => {
                let mut message =
                    format!("teardown of lease `{id}` is not proven and will be retried: {err}");
                disposal.record(&mut held.lease);
                match self.update(&id, |lease| disposal.record(lease)) {
                    Ok(lease) => held.lease = lease,
                    // The sweep retries all the same, because `stop` is set.
                    Err(err) => message = format!("{message}; the lease was not updated: {err}"),
                }
                Err(DaemonError::undetermined(message))
            }
        }
    }

    async fn stop_vm(&self, held: &mut Held, disposal: Disposal) -> Result<LeaseRecord, VmError> {
        if held.lease.state == LeaseState::Released {
            return Ok(held.lease.clone());
        }
        let id = held.lease.lease_id.clone();
        let (backend, mut handle) = (self.backend(&held.lease.backend)?, held.handle());
        let Disposal { retain, cleanup } = disposal;
        held.vm.retain = retain;
        let recovered = held.vm.handle.is_none();
        if recovered {
            handle = resolve_recorded_launch(&handle).await?;
        }
        // What is to be kept or deleted has to outlive this daemon, so record it first. So does what
        // only the driver's own record says about the VM, because `destroy` deletes that.
        let must_persist = retain || cleanup || needs_launch(&held.lease, &handle, recovered);
        let recorded = self.update(&id, |lease| {
            disposal.record(lease);
            record_launch(lease, &handle);
        });
        match recorded {
            Ok(lease) => held.lease = lease,
            Err(err) if must_persist => return Err(err),
            // Stop the VM regardless. Its disk may be what fills up the filesystem of the leases.
            Err(err) => eprintln!("gantryd: cannot record the teardown of lease {id}: {err}"),
        }
        let client = held.vm.client.take();
        if retain {
            preserve_disk(&*backend, &handle, client).await?;
        } else if let Some(client) = client {
            client.close();
        }
        backend.destroy(&handle).await?;
        held.vm.handle = None;
        if retain {
            let kept = self
                .store()
                .complete_forensic_retention(&id, now_epoch_secs())?;
            held.vm.retain = false;
            return Ok(kept);
        }
        if held.lease.cleanup_artifacts_on_release {
            remove_kept_subdir_if_vacant(&held.lease.runtime_dir, KEPT_DIR).await?;
            if let Some(artifact_dir) = &held.lease.artifact_dir {
                remove_dir_if_exists(artifact_dir)?;
            }
        }
        self.store().mark_released(&id, now_epoch_secs())
    }

    /// Tears down expired leases and retries unfinished teardowns. Returns the IDs of the leases that
    /// it released and of those that it could not tear down or check.
    pub async fn sweep(self: &Arc<Self>) -> Result<(Vec<String>, Vec<String>), DaemonError> {
        let leases = self.store().list(None)?;
        let mut jobs = JoinSet::new();
        let mut task_leases = HashMap::new();
        for lease in leases {
            if lease.state == LeaseState::Released {
                continue;
            }
            let slot = self.slot(&lease.lease_id);
            let manager = Arc::clone(self);
            if let Ok(owner) = Arc::clone(&slot.owner).try_lock_owned()
                && let Ok(vm) = Arc::clone(&slot.vm).try_lock_owned()
            {
                let lease_id = lease.lease_id.clone();
                let handle = jobs.spawn(async move {
                    let result = manager.reap(slot, owner, vm, &lease.lease_id).await;
                    (lease.lease_id, result)
                });
                task_leases.insert(handle.id(), lease_id);
                continue;
            }
            // An operation is using it, and enforces the hard TTL itself, or waits for admission.
            let idle_secs = now_epoch_secs().saturating_sub(lease.last_active_epoch_s);
            if holds_vm(&lease) && idle_secs > lease.idle_timeout_secs / 2 {
                let lease_id = lease.lease_id.clone();
                let handle = jobs.spawn(async move {
                    let pause = manager.probe(&lease).status().await;
                    let renewed = manager.update(&lease.lease_id, |lease| {
                        // Checked last: the operation may have ended while Cede was asked, or the
                        // hard TTL may have cut it off.
                        if slot.admitted.load(Ordering::Acquire)
                            && !slot.hard_ttl_expired.load(Ordering::Acquire)
                        {
                            restart_idle_timer(lease, pause);
                        }
                    });
                    (lease.lease_id, renewed.map(|_| false).map_err(Into::into))
                });
                task_leases.insert(handle.id(), lease_id);
            }
        }
        let (mut released, mut pending) = (Vec::new(), Vec::new());
        while let Some(done) = jobs.join_next_with_id().await {
            match done {
                Ok((_, (id, Ok(true)))) => released.push(id),
                Ok((_, (_, Ok(false)))) => {}
                Ok((_, (id, Err(err)))) => {
                    eprintln!("gantryd: lease {id}: {err}");
                    pending.push(id);
                }
                Err(err) => {
                    if let Some(id) = task_leases.remove(&err.id()) {
                        eprintln!("gantryd: reaping lease {id} panicked: {err}");
                        pending.push(id);
                    } else {
                        eprintln!("gantryd: reaping a lease: {err}");
                    }
                }
            }
        }
        Ok((released, pending))
    }

    /// Tears down a lease if that is due. Returns `true` if it is now released.
    async fn reap(
        &self,
        slot: Arc<Slot>,
        owner: OwnedMutexGuard<()>,
        vm: OwnedMutexGuard<Vm>,
        lease_id: &str,
    ) -> Result<bool, DaemonError> {
        let lease = self.lease(lease_id)?;
        let mut held = Held {
            slot,
            admitted: None,
            vm,
            owner: Some(owner),
            lease,
        };
        if !self.is_due(&mut held).await? {
            return Ok(false);
        }
        self.teardown(&mut held, Ending::Done).await?;
        Ok(held.lease.state == LeaseState::Released)
    }

    /// Whether to tear down a lease now. Time that Cede kept the VM paused does not count as idle.
    async fn is_due(&self, held: &mut Held) -> Result<bool, VmError> {
        let now = now_epoch_secs();
        let lease = &held.lease;
        // Neither flag says anything about a disk that was kept, which has its own time limit.
        let must_end =
            held.slot.stop.is_set() || held.slot.hard_ttl_expired.load(Ordering::Acquire);
        let overdue = lease.state == LeaseState::Destroying || (holds_vm(lease) && must_end);
        if overdue || !lease.is_expired_at(now) {
            return Ok(overdue);
        }
        if lease.state == LeaseState::KeptForForensics || now >= lease.hard_deadline_epoch_s {
            return Ok(true);
        }
        held.lease = self.credit_pauses(lease).await?;
        Ok(held.lease.is_expired_at(now))
    }
}

/// Whether the lease has a VM, or will have one, that is not being torn down.
fn holds_vm(lease: &LeaseRecord) -> bool {
    !lease.state.is_terminal() && lease.state != LeaseState::Destroying
}

/// Returns `false` and changes nothing if the lease has ended.
fn restart_idle_timer(lease: &mut LeaseRecord, pause: CedePauseStatus) -> bool {
    let is_active = holds_vm(lease);
    if is_active {
        lease.last_active_epoch_s = now_epoch_secs();
        see_pauses(lease, pause);
    }
    is_active
}

/// Counts every pause so far as over, so that it cannot extend the idle timer again.
fn see_pauses(lease: &mut LeaseRecord, pause: CedePauseStatus) {
    // The total is 0 if Cede could not be asked.
    lease.pause_total_ms_baseline = lease.pause_total_ms_baseline.max(pause.pause_total_ms);
}

fn find(store: &LeaseStore, lease_id: &str) -> Result<LeaseRecord, VmError> {
    let found = store.get(lease_id)?;
    found.ok_or_else(|| VmError::InvalidSpec(format!("lease `{lease_id}` not found")))
}

/// Describes the VM as the lease recorded it, whatever the request that used it asked for.
pub(crate) fn new_receipt(lease: &LeaseRecord, exit_code: GantryExitCode) -> GantryReceipt {
    let egress = lease.egress_mode.as_deref().unwrap_or("unknown");
    let mut receipt = GantryReceipt::from_lease(lease, exit_code, egress, now_epoch_secs());
    receipt
        .host_observed
        .image_digest
        .clone_from(&lease.image_digest);
    receipt
}

/// Writes `receipt.json` beside the artifacts of the lease. The caller also gets the receipt in the
/// response, so a failure is only logged.
pub(crate) fn save_receipt(receipt: &GantryReceipt) {
    let Some(dir) = &receipt.host_observed.artifact_dir else {
        return;
    };
    let saved = serde_json::to_vec_pretty(receipt)
        .map_err(io::Error::from)
        .and_then(|json| fs::write(dir.join("receipt.json"), json));
    if let Err(err) = saved {
        eprintln!(
            "gantryd: cannot save the receipt of {}: {err}",
            receipt.lease_id
        );
    }
}

/// Powers the guest off if it still answers, then keeps the VM's files: see
/// [`preserve_runtime_files_for_forensics`]. Can be repeated.
async fn preserve_disk(
    backend: &dyn VmBackend,
    handle: &VmHandle,
    client: Option<GuestClient>,
) -> Result<(), VmError> {
    if let Some(client) = client {
        let request = AgentRequest::ShutdownRequest { force: false };
        let reply = client.call(request, guest::CALL_TIMEOUT).await;
        if reply.is_ok_and(|r| r.body == AgentResponse::ShutdownReply { accepted: true }) {
            let _ = timeout(POWER_OFF_GRACE, backend.wait(handle)).await;
        }
        client.close();
    }
    let kept = preserve_runtime_files_for_forensics(handle, KEPT_DIR).await;
    kept.map_err(|err| {
        VmError::ControlProtocol(format!(
            "{err}; destroy the lease with `force` to delete its disk instead"
        ))
    })
}

/// Computes the exact sub-second remaining time, or `None` if `hard_deadline_epoch_s` overflows
/// `SystemTime`.
fn hard_deadline_remaining(hard_deadline_epoch_s: u64) -> Option<Duration> {
    let deadline =
        SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(hard_deadline_epoch_s))?;
    Some(
        deadline
            .duration_since(SystemTime::now())
            .unwrap_or(Duration::ZERO),
    )
}

/// Records how the VM was launched, which is what [`recover_handle`] needs to tell it by.
fn record_launch(lease: &mut LeaseRecord, handle: &VmHandle) {
    lease.boot_id.clone_from(&handle.boot_id);
    lease.pid = handle.pid;
    lease.pid_start_ticks = handle.pid_start_ticks;
    lease.aux_pid = handle.aux_pid;
    lease.aux_pid_start_ticks = handle.aux_pid_start_ticks;
    lease.cede_job_id.clone_from(&handle.cede_job_id);
    lease.launch_mode = handle.launch_mode;
}

/// Whether `lease` must have what `handle` says about the launch before the VM may be destroyed.
///
/// A lease launched through Cede without a job ID can never be released once the driver's record is
/// gone. That is also so if `handle` shows that the boot failed and left no job. A PID is only needed
/// if it was `recovered` from that record: a VM that this process booted without Cede is destroyed even
/// if nothing can be recorded, and does not run on.
fn needs_launch(lease: &LeaseRecord, handle: &VmHandle, recovered: bool) -> bool {
    let is_new = |known: Option<u32>, recorded| known.is_some() && known != recorded;
    let job = handle.cede_job_id.is_some() && handle.cede_job_id != lease.cede_job_id;
    let no_job = lease.launch_mode == LaunchMode::Cede
        && lease.cede_job_id.is_none()
        && handle.launch_mode == LaunchMode::Unknown;
    let process = is_new(handle.pid, lease.pid) || is_new(handle.aux_pid, lease.aux_pid);
    job || no_job || (recovered && process)
}

/// Returns `true` when the lease's recorded display spec is not `DisplaySpec::None`.
pub(crate) fn lease_has_display(lease: &LeaseRecord) -> bool {
    let Some(raw) = lease.config_fingerprint.as_deref() else {
        return false;
    };
    let Ok((_, _, _, display, _)) =
        serde_json::from_str::<(IgnoredAny, IgnoredAny, IgnoredAny, DisplaySpec, IgnoredAny)>(raw)
    else {
        return false;
    };
    display != DisplaySpec::None
}

async fn poll_desktop_ready(
    backend: &dyn VmBackend,
    handle: &VmHandle,
    client: &GuestClient,
    probe: &PauseProbe,
    observed: &mut Option<DesktopState>,
) -> Result<(), DaemonError> {
    loop {
        let state = guest::desktop_state(client, probe).await?;
        *observed = Some(state);
        if matches!(
            state,
            DesktopState::DesktopReady
                | DesktopState::DesktopLocked
                | DesktopState::SecureDesktopActive
        ) {
            return Ok(());
        }
        if matches!(backend.inspect(handle).await, Ok(VmRuntimeState::Stopped)) {
            return Err(DaemonError::infra(format!(
                "the VM stopped while waiting for desktop readiness (last state: {state:?})"
            )));
        }
        sleep(Duration::from_millis(250)).await;
    }
}

/// Rebuilds the handle of a VM that an earlier daemon booted, from the lease alone.
///
/// The driver compares it with its own marker in the runtime directory, and refuses to destroy a VM
/// if they disagree. Reading that marker here would defeat the check: only the driver may complete the
/// handle from it, in [`resolve_recorded_launch`].
pub(crate) fn recover_handle(lease: &LeaseRecord) -> VmHandle {
    let dir = &lease.runtime_dir;
    let (disk, socket) = if lease.backend == "cloud-hypervisor" {
        ("rootfs.raw", "ch-api.sock")
    } else {
        ("disk.qcow2", "qmp.sock")
    };
    VmHandle {
        vm_id: lease.lease_id.clone(),
        instance_id: lease.instance_id.clone(),
        boot_id: lease.boot_id.clone(),
        backend: lease.backend.clone(),
        os: lease.os,
        runtime_dir: dir.clone(),
        primary_disk_path: dir.join(disk),
        control_socket_path: dir.join(socket),
        pid: lease.pid,
        aux_pid: lease.aux_pid,
        pid_start_ticks: lease.pid_start_ticks,
        aux_pid_start_ticks: lease.aux_pid_start_ticks,
        cede_job_id: lease.cede_job_id.clone(),
        launch_mode: lease.launch_mode,
    }
}
