//! Lease lifecycle: admission, boot, reuse, expiry and proven teardown.

use std::collections::HashMap;
use std::fs::{self, File, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use gantry_guest_protocol::{
    AgentRequest, AgentResponse, DesktopState, GuestClient, ProtocolError,
};
use gantry_policy::{AdmissionMode, PolitenessConfig, evaluate_capacity, sample_linux_pressure};
use gantry_vm::{
    AdmissionWrapper, BootSpec, CreateLeaseRequest, GantryExitCode, GantryReceipt, GuestWorkload,
    LaunchMode, LeaseRecord, LeaseState, LeaseStore, NetworkSpec, RunSpec, VmBackend, VmError,
    VmHandle, VmRuntimeState, VmSpec, check_owner_permission, now_epoch_secs, remove_dir_if_exists,
};
use serde::Deserialize;
use tokio::sync::{OwnedMutexGuard, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

use crate::cede_pause::PauseProbe;
use crate::guest::{self, GuestConnector};
use crate::protocol::DaemonError;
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
    /// Pause time already credited to the idle timer.
    pause_seen_ms: u64,
}

#[derive(Default)]
pub(crate) struct Slot {
    vm: Arc<tokio::sync::Mutex<Vm>>,
    /// Set once the VM is to be destroyed. Ends the operations that wait for it.
    pub stop: Latch,
}

/// Exclusive use of one lease. Teardown and guest operations need it, so they never overlap.
pub(crate) struct Held {
    pub slot: Arc<Slot>,
    pub vm: OwnedMutexGuard<Vm>,
    pub lease: LeaseRecord,
}

impl Held {
    pub(crate) fn handle(&self) -> VmHandle {
        let booted_here = self.vm.handle.clone();
        booted_here.unwrap_or_else(|| recover_handle(&self.lease))
    }
}

pub(crate) struct Reservation {
    pub held: Held,
    pub created: bool,
    pub boot: BootSpec,
    pub image_digest: Option<String>,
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
        store.reconcile_on_startup(now_epoch_secs())?;
        // The request that was using such a VM died with the earlier daemon.
        for mut lease in store.list(None)? {
            if !lease.state.is_terminal() && lease.state != LeaseState::Ready {
                lease.state = LeaseState::Destroying;
                store.save(&lease)?;
            }
        }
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
        manager.sweep().await?;
        Ok(manager)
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
    pub(crate) fn update(
        &self,
        lease_id: &str,
        change: impl FnOnce(&mut LeaseRecord),
    ) -> Result<LeaseRecord, VmError> {
        let store = self.store();
        let mut lease = find(&store, lease_id)?;
        change(&mut lease);
        store.save(&lease)
    }

    /// Restarts the idle timer, also of a lease that ran out of idle time during an operation.
    pub(crate) fn renew(&self, lease_id: &str) -> Result<LeaseRecord, VmError> {
        self.update(lease_id, |lease| {
            lease.last_active_epoch_s = now_epoch_secs();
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
        let slot = self.slot(lease_id);
        let vm = Arc::clone(&slot.vm).lock_owned().await;
        let lease = self.lease(lease_id)?;
        Ok(Held { slot, vm, lease })
    }

    /// Holds a ready lease for an operation by `owner` and connects to its guest.
    pub(crate) async fn acquire(
        &self,
        lease_id: &str,
        owner: &str,
    ) -> Result<(Held, GuestClient), DaemonError> {
        check_owner_permission(&self.lease(lease_id)?, owner)?;
        let mut held = self.hold(lease_id).await?;
        let client = self.connect(&mut held).await?;
        Ok((held, client))
    }

    /// Restarts the idle timer of a ready lease and returns a client that the guest answers.
    pub(crate) async fn connect(&self, held: &mut Held) -> Result<GuestClient, DaemonError> {
        let lease_id = held.lease.lease_id.clone();
        let state = held.lease.state;
        if state != LeaseState::Ready || now_epoch_secs() >= held.lease.hard_deadline_epoch_s {
            return Err(DaemonError::usage(format!(
                "lease `{lease_id}` is {state:?} or expired and cannot be used"
            )));
        }
        held.lease = self.renew(&lease_id)?;
        if let Some(client) = held.vm.client.clone()
            && let Ok(_) = client.call(AgentRequest::Ping, guest::CALL_TIMEOUT).await
        {
            return Ok(client);
        }
        let ready = self.wait_ready(held, RECONNECT_TIMEOUT);
        let (client, desktop) = self.bounded(held, ready).await?;
        held.vm.client = Some(client.clone());
        held.vm.desktop = Some(desktop);
        Ok(client)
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
                Err(DaemonError::new(GantryExitCode::TimedOut, "the lease reached its hard TTL"))
            }
        }
    }

    /// Creates a lease, or waits for the active one with the same idempotency key.
    pub(crate) async fn reserve(&self, spec: &RunSpec) -> Result<Reservation, DaemonError> {
        spec.validate()?;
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
        let admission = self.admission.lock().await;
        let (lease, created) = self.store().create_or_get(&CreateLeaseRequest {
            owner: spec.owner.clone(),
            idempotency_key: spec.idempotency_key.clone(),
            os: spec.os,
            backend: backend.name().to_owned(),
            memory_mib: spec.memory_mib.get(),
            vcpus: spec.vcpus.get(),
            ttl_secs: spec.ttl_secs,
            idle_timeout_secs: spec.idle_timeout_secs,
            keep_on_fail_secs: spec.keep_on_fail_secs,
            now_epoch_s: now_epoch_secs(),
        })?;
        if !created {
            // Its creator may still be booting it, and must not hold up other admissions.
            drop(admission);
        }
        let mut reservation = Reservation {
            held: self.hold(&lease.lease_id).await?,
            created,
            boot,
            image_digest,
        };
        if created {
            if let Err(err) = self.check_capacity(&lease) {
                return Err(self.abandon(&mut reservation, spec, err).await);
            }
        } else if (
            lease.os,
            lease.memory_mib,
            lease.vcpus,
            lease.backend.as_str(),
        ) != (
            spec.os,
            spec.memory_mib.get(),
            spec.vcpus.get(),
            backend.name(),
        ) {
            return Err(DaemonError::usage(format!(
                "idempotency_key belongs to lease `{}` with another os, size or backend",
                lease.lease_id
            )));
        }
        Ok(reservation)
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
        fs::create_dir_all(&artifact_dir)?;
        held.lease = self.update(&id, |lease| {
            lease.state = LeaseState::Preparing;
            lease.artifact_dir = Some(artifact_dir);
        })?;
        let memory_mib = spec.memory_mib.get().saturating_add(VMM_OVERHEAD_MIB);
        let vm_spec = VmSpec {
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
            virtio_fs_socket: None,
            workload: GuestWorkload::default(),
        };
        let mut handle = backend.prepare(&vm_spec).await?;
        held.lease = self.update(&id, |lease| lease.state = LeaseState::Booting)?;
        let booted = backend.boot(&mut handle, &vm_spec).await;
        // A failed boot can leave processes that teardown must know about.
        held.vm.handle = Some(handle.clone());
        held.lease = self.update(&id, |lease| {
            lease.pid = handle.pid;
            lease.pid_start_ticks = handle.pid_start_ticks;
            lease.aux_pid = handle.aux_pid;
            lease.aux_pid_start_ticks = handle.aux_pid_start_ticks;
            lease.cede_job_id = handle.cede_job_id;
            lease.launch_mode = handle.launch_mode;
        })?;
        booted.map_err(|err| match err {
            VmError::CommandFailed { code, .. }
                if code == CEDE_DEFERRED && self.config.admission == AdmissionMode::Cede =>
            {
                DaemonError::new(GantryExitCode::Deferred, err.to_string())
            }
            err => err.into(),
        })?;
        let ready = self.wait_ready(held, self.config.ready_timeout);
        let (client, desktop) = self.bounded(held, ready).await?;
        held.vm.client = Some(client);
        held.vm.desktop = Some(desktop);
        held.lease = self.update(&id, |lease| {
            lease.state = LeaseState::Ready;
            lease.last_active_epoch_s = now_epoch_secs();
        })?;
        Ok(())
    }

    async fn wait_ready(
        &self,
        held: &Held,
        limit: Duration,
    ) -> Result<(GuestClient, DesktopState), DaemonError> {
        let (backend, handle) = (self.backend(&held.lease.backend)?, held.handle());
        let deadline = Instant::now() + limit;
        loop {
            let err = match guest::handshake(&*self.connector, &held.lease).await {
                Ok(ready) => return Ok(ready),
                Err(err) => err,
            };
            let stopped = matches!(backend.inspect(&handle).await, Ok(VmRuntimeState::Stopped));
            if stopped || Instant::now() >= deadline || matches!(err, ProtocolError::Version(_)) {
                let vm = if stopped { "stopped" } else { "running" };
                return Err(DaemonError::infra(format!(
                    "no guest agent is ready and the VM is {vm}: {err}"
                )));
            }
            sleep(Duration::from_millis(100)).await;
        }
    }

    /// Tears down a VM that could not be started. Returns `err` with a receipt.
    pub(crate) async fn abandon(
        &self,
        reservation: &mut Reservation,
        spec: &RunSpec,
        err: DaemonError,
    ) -> DaemonError {
        let mut err = self.settle(&mut reservation.held, err).await;
        let digest = reservation.image_digest.take();
        let receipt = new_receipt(&reservation.held.lease, spec, err.exit_code).with_host_details(
            digest,
            None,
            Vec::new(),
            None,
        );
        save_receipt(&receipt);
        err.receipt = Some(Box::new(receipt));
        err
    }

    /// Ends the VM of a failed operation. If that fails too, the outcome is `undetermined`.
    pub(crate) async fn settle(&self, held: &mut Held, err: DaemonError) -> DaemonError {
        match self.teardown(held, true).await {
            Ok(()) => err,
            Err(unproven) => unproven.context(&err.to_string()),
        }
    }

    /// Stops the VM and releases the lease, or keeps the disk if `failed` and the lease asks for it.
    ///
    /// Until the backend proves that the VM has stopped, the lease stays `Destroying`: its disk is
    /// not deleted and its memory stays committed. The next sweep tries again.
    pub(crate) async fn teardown(&self, held: &mut Held, failed: bool) -> Result<(), DaemonError> {
        let id = held.lease.lease_id.clone();
        held.slot.stop.set();
        match self.stop_vm(held, failed).await {
            Ok(lease) => {
                if lease.state == LeaseState::Released {
                    self.slots().remove(&id);
                }
                held.lease = lease;
                Ok(())
            }
            Err(err) => {
                held.lease = self.update(&id, |lease| lease.state = LeaseState::Destroying)?;
                Err(DaemonError::undetermined(format!(
                    "teardown of lease `{id}` is not proven and will be retried: {err}"
                )))
            }
        }
    }

    async fn stop_vm(&self, held: &mut Held, failed: bool) -> Result<LeaseRecord, VmError> {
        let lease = self.lease(&held.lease.lease_id)?;
        let id = lease.lease_id.as_str();
        if lease.state == LeaseState::Released {
            return Ok(lease);
        }
        let (backend, handle) = (self.backend(&lease.backend)?, held.handle());
        let client = held.vm.client.take();
        let mut keep = failed && lease.keep_on_fail_secs.is_some() && handle.pid.is_some();
        if keep && let Err(err) = preserve_disk(&*backend, &handle, client).await {
            eprintln!("gantryd: cannot keep the disk of lease {id}: {err}");
            keep = false;
        }
        if !keep {
            self.update(id, |lease| lease.state = LeaseState::Destroying)?;
        }
        backend.destroy(&handle).await?;
        held.vm.handle = None;
        if keep {
            return self.store().mark_kept_for_forensics(id, now_epoch_secs());
        }
        remove_dir_if_exists(&lease.runtime_dir)?;
        if lease.state == LeaseState::KeptForForensics
            && let Some(artifact_dir) = &lease.artifact_dir
        {
            remove_dir_if_exists(artifact_dir)?;
        }
        self.store().mark_released(id, now_epoch_secs())
    }

    /// Tears down expired leases and retries unfinished teardowns. Returns the IDs of the leases that
    /// it released and of those it could not.
    pub async fn sweep(self: &Arc<Self>) -> Result<(Vec<String>, Vec<String>), DaemonError> {
        let leases = self.store().list(None)?;
        let mut jobs = JoinSet::new();
        for lease in leases {
            if lease.state == LeaseState::Released {
                continue;
            }
            let slot = self.slot(&lease.lease_id);
            let Ok(vm) = Arc::clone(&slot.vm).try_lock_owned() else {
                // An operation is using it, and enforces the hard TTL itself.
                let idle_secs = now_epoch_secs().saturating_sub(lease.last_active_epoch_s);
                if lease.state != LeaseState::Destroying && idle_secs > lease.idle_timeout_secs / 2
                {
                    self.renew(&lease.lease_id)?;
                }
                continue;
            };
            let manager = Arc::clone(self);
            jobs.spawn(async move {
                let lease = manager.lease(&lease.lease_id).ok()?;
                let mut held = Held { slot, vm, lease };
                if !manager.is_due(&mut held).await {
                    return None;
                }
                let result = manager.teardown(&mut held, false).await;
                if let Err(err) = &result {
                    eprintln!("gantryd: {err}");
                }
                Some((held.lease.lease_id, result.is_ok()))
            });
        }
        let (mut released, mut pending) = (Vec::new(), Vec::new());
        while let Some(done) = jobs.join_next().await {
            if let Ok(Some((id, ok))) = done {
                if ok { &mut released } else { &mut pending }.push(id);
            }
        }
        Ok((released, pending))
    }

    /// Whether to tear down a lease now. Time that Cede kept the VM paused does not count as idle.
    async fn is_due(&self, held: &mut Held) -> bool {
        let now = now_epoch_secs();
        let lease = &held.lease;
        if lease.state == LeaseState::Destroying || !lease.is_expired_at(now) {
            return lease.state == LeaseState::Destroying;
        }
        if lease.state == LeaseState::KeptForForensics || now >= lease.hard_deadline_epoch_s {
            return true;
        }
        let pause = self.probe(lease).status().await;
        let credit_secs = pause.pause_total_ms.saturating_sub(held.vm.pause_seen_ms) / 1000;
        if !pause.paused && credit_secs == 0 {
            return true;
        }
        held.vm.pause_seen_ms = pause.pause_total_ms;
        let renewed = self.update(&held.lease.lease_id, |lease| {
            lease.last_active_epoch_s = if pause.paused {
                now
            } else {
                now.min(lease.last_active_epoch_s.saturating_add(credit_secs))
            };
        });
        renewed.is_ok_and(|lease| lease.is_expired_at(now))
    }
}

fn find(store: &LeaseStore, lease_id: &str) -> Result<LeaseRecord, VmError> {
    let found = store.get(lease_id)?;
    found.ok_or_else(|| VmError::InvalidSpec(format!("lease `{lease_id}` not found")))
}

pub(crate) fn new_receipt(
    lease: &LeaseRecord,
    spec: &RunSpec,
    exit_code: GantryExitCode,
) -> GantryReceipt {
    let egress = match spec.network {
        NetworkSpec::None => "none",
        NetworkSpec::Mediated { .. } => "mediated",
        NetworkSpec::Filtered(_) => "filtered",
    };
    GantryReceipt::from_lease(lease, exit_code, egress, now_epoch_secs())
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

/// Powers the guest off if it still answers, then links the VM's files into `kept` in its runtime
/// directory. The links outlive `destroy`, which is the only way to stop a VMM and deletes its disk.
async fn preserve_disk(
    backend: &dyn VmBackend,
    handle: &VmHandle,
    client: Option<GuestClient>,
) -> io::Result<()> {
    if let Some(client) = client {
        let request = AgentRequest::ShutdownRequest { force: false };
        let reply = client.call(request, guest::CALL_TIMEOUT).await;
        if reply.is_ok_and(|r| r.body == AgentResponse::ShutdownReply { accepted: true }) {
            let _ = timeout(POWER_OFF_GRACE, backend.wait(handle)).await;
        }
    }
    link_tree(&handle.runtime_dir, &handle.runtime_dir.join("kept"))
}

/// Hard-links the regular files below `from`, except hidden ones.
fn link_tree(from: &Path, to: &Path) -> io::Result<()> {
    let entries: Vec<_> = fs::read_dir(from)?.collect::<Result<_, _>>()?;
    fs::create_dir(to)?;
    for entry in entries {
        let (name, kind) = (entry.file_name(), entry.file_type()?);
        if kind.is_dir() {
            link_tree(&entry.path(), &to.join(name))?;
        } else if kind.is_file() && !name.as_encoded_bytes().starts_with(b".") {
            fs::hard_link(entry.path(), to.join(name))?;
        }
    }
    Ok(())
}

/// Rebuilds the handle of a VM that an earlier daemon booted.
///
/// The lease has no instance ID, and no PIDs if that daemon died during boot. The driver's own marker
/// has both. Without them the driver refuses to destroy the VM.
pub(crate) fn recover_handle(lease: &LeaseRecord) -> VmHandle {
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct Marker {
        instance_id: Option<String>,
        pid: Option<u32>,
        pid_start_ticks: Option<u64>,
        aux_pid: Option<u32>,
        aux_pid_start_ticks: Option<u64>,
        cede_job_id: Option<String>,
        launch_mode: LaunchMode,
    }
    let dir = &lease.runtime_dir;
    let marker: Marker = fs::read(dir.join(".instance.json"))
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default();
    let (disk, socket) = if lease.backend == "cloud-hypervisor" {
        ("rootfs.raw", "ch-api.sock")
    } else {
        ("disk.qcow2", "qmp.sock")
    };
    let mut handle = VmHandle {
        vm_id: lease.lease_id.clone(),
        instance_id: marker.instance_id,
        backend: lease.backend.clone(),
        os: lease.os,
        runtime_dir: dir.clone(),
        primary_disk_path: dir.join(disk),
        control_socket_path: dir.join(socket),
        pid: marker.pid,
        aux_pid: marker.aux_pid,
        pid_start_ticks: marker.pid_start_ticks,
        aux_pid_start_ticks: marker.aux_pid_start_ticks,
        cede_job_id: lease.cede_job_id.clone().or(marker.cede_job_id),
        launch_mode: marker.launch_mode,
    };
    if lease.pid.is_some() {
        (handle.pid, handle.pid_start_ticks) = (lease.pid, lease.pid_start_ticks);
        (handle.aux_pid, handle.aux_pid_start_ticks) = (lease.aux_pid, lease.aux_pid_start_ticks);
    }
    if lease.launch_mode != LaunchMode::Unknown {
        handle.launch_mode = lease.launch_mode;
    }
    handle
}
