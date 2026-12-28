use std::fs::{self, File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::backend::{GuestOs, VmError};

/// Unambiguous machine exit codes for the Gantry CLI and agent callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum GantryExitCode {
    Ok = 0,
    GuestNonZero = 1,
    Usage = 2,
    Undetermined = 3,
    InfraFailed = 70,
    Deferred = 75,
    PolicyDenied = 77,
    TimedOut = 124,
}

impl GantryExitCode {
    /// Numeric process exit code.
    pub const fn code(self) -> i32 {
        self as i32
    }

    /// Canonical `outcome.kind` string paired with this exit code.
    pub const fn outcome_kind(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::GuestNonZero => "guest_nonzero",
            Self::Usage => "usage",
            Self::Undetermined => "undetermined",
            Self::InfraFailed => "infra_failed",
            Self::Deferred => "deferred",
            Self::PolicyDenied => "policy_denied",
            Self::TimedOut => "timed_out",
        }
    }
}

/// Durable lifecycle state for a host-owned VM lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    Reserved,
    Preparing,
    Booting,
    Ready,
    Running,
    Collecting,
    Destroying,
    Released,
    KeptForForensics,
}

impl LeaseState {
    /// Returns `true` when the lease is no longer holding active VM compute.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Released | Self::KeptForForensics)
    }
}

/// Durable lease record persisted under `<state_dir>/leases/<lease_id>.json`.
///
/// Leases are owned by a logical `owner` (such as an agent `run_id`), never a transient PID,
/// so agents survive context compaction and crash reconciliation cleans up leaked resources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRecord {
    pub lease_id: String,
    pub owner: String,
    pub idempotency_key: Option<String>,
    pub os: GuestOs,
    pub backend: String,
    pub state: LeaseState,
    pub memory_mib: u32,
    pub vcpus: u32,
    pub created_at_epoch_s: u64,
    pub last_active_epoch_s: u64,
    pub hard_deadline_epoch_s: u64,
    pub idle_timeout_secs: u64,
    pub keep_on_fail_secs: Option<u64>,
    pub runtime_dir: PathBuf,
    pub pid: Option<u32>,
    pub aux_pid: Option<u32>,
    /// Start time of `pid` in clock ticks since boot. Detects a reused PID.
    #[serde(default)]
    pub pid_start_ticks: Option<u64>,
    /// Start time of `aux_pid` in clock ticks since boot.
    #[serde(default)]
    pub aux_pid_start_ticks: Option<u64>,
    /// Host directory holding artifacts exported from this lease.
    #[serde(default)]
    pub artifact_dir: Option<PathBuf>,
}

impl LeaseRecord {
    /// Returns `true` if the lease is due for teardown at `now_epoch_s`.
    ///
    /// Active leases expire on the hard TTL or the idle timer. `KeptForForensics` leases expire
    /// when their retention ends. `Released` leases never expire.
    pub const fn is_expired_at(&self, now_epoch_s: u64) -> bool {
        if let Some(kept_until) = self.kept_until_epoch_s() {
            return now_epoch_s >= kept_until;
        }
        if self.state.is_terminal() {
            return false;
        }
        now_epoch_s >= self.hard_deadline_epoch_s
            || now_epoch_s
                >= self
                    .last_active_epoch_s
                    .saturating_add(self.idle_timeout_secs)
    }

    /// When retention ends for a `KeptForForensics` lease, or `None` in any other state.
    ///
    /// A kept lease with no `keep_on_fail_secs` falls back to its hard TTL, so its disk is not
    /// kept forever.
    pub const fn kept_until_epoch_s(&self) -> Option<u64> {
        if !matches!(self.state, LeaseState::KeptForForensics) {
            return None;
        }
        match self.keep_on_fail_secs {
            Some(secs) => Some(self.last_active_epoch_s.saturating_add(secs)),
            None => Some(self.hard_deadline_epoch_s),
        }
    }

    fn has_live_processes(&self) -> bool {
        self.pid
            .is_some_and(|pid| pid_matches_live_process(pid, self.pid_start_ticks))
            && self
                .aux_pid
                .is_none_or(|pid| pid_matches_live_process(pid, self.aux_pid_start_ticks))
    }

    /// Moves the lease to `Destroying` and forgets PIDs that no longer belong to it, so teardown
    /// does not signal an unrelated process.
    fn begin_teardown(&mut self) {
        self.state = LeaseState::Destroying;
        if can_read_proc_stat() {
            forget_dead_pid(&mut self.pid, &mut self.pid_start_ticks);
            forget_dead_pid(&mut self.aux_pid, &mut self.aux_pid_start_ticks);
        }
    }

    fn ensure_active(&self, action: &str) -> Result<(), VmError> {
        if self.state.is_terminal() || self.state == LeaseState::Destroying {
            return Err(VmError::InvalidSpec(format!(
                "lease `{}` cannot be {action} in state {:?}",
                self.lease_id, self.state
            )));
        }
        Ok(())
    }
}

/// Parameters for creating or idempotently re-acquiring a VM lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateLeaseRequest {
    pub owner: String,
    pub idempotency_key: Option<String>,
    pub os: GuestOs,
    pub backend: String,
    pub memory_mib: u32,
    pub vcpus: u32,
    pub ttl_secs: u64,
    pub idle_timeout_secs: u64,
    pub keep_on_fail_secs: Option<u64>,
    pub now_epoch_s: u64,
}

/// Where a screenshot was captured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenshotSource {
    /// Host capture through QEMU QMP `screendump`.
    HostQmp,
    /// Guest capture through Windows DXGI.
    GuestDxgi,
    /// Guest capture through Windows Graphics Capture.
    GuestWgc,
    /// Any other guest capture.
    GuestOther,
}

/// A screenshot file saved on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenshotEvidence {
    pub path: PathBuf,
    pub source: ScreenshotSource,
    pub captured_at_epoch_s: u64,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

/// Facts the host observed itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostObservedEvidence {
    pub effective_memory_mib: u32,
    pub effective_vcpus: u32,
    pub egress_mode: String,
    pub image_digest: Option<String>,
    pub started_at_epoch_s: u64,
    pub finished_at_epoch_s: u64,
    pub desktop_state: Option<String>,
    pub screenshots: Vec<ScreenshotEvidence>,
    pub diff_path: Option<PathBuf>,
    pub artifact_dir: Option<PathBuf>,
    pub destroyed: bool,
    pub kept_until_epoch_s: Option<u64>,
}

/// Claims made by the guest. A compromised guest can forge every field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestReportedEvidence {
    pub exit_code: Option<i32>,
    pub stdout_tail: Option<String>,
    pub stderr_tail: Option<String>,
    pub timed_out: bool,
}

/// Run receipt that keeps host observations apart from untrusted guest claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GantryReceipt {
    pub schema: String,
    pub lease_id: String,
    pub owner: String,
    pub os: GuestOs,
    pub backend: String,
    pub outcome_kind: String,
    pub exit_code: i32,
    pub retryable: bool,
    pub host_observed: HostObservedEvidence,
    pub guest_reported: GuestReportedEvidence,
    /// What the caller may do next: `retry`, `inspect`, or `destroy`.
    pub permitted_next_actions: Vec<String>,
}

impl GantryReceipt {
    /// Schema identifier for Gantry v1 receipts.
    pub const SCHEMA_V1: &'static str = "gantry.receipt/v1";

    /// Builds a receipt from a lease record and the outcome the host observed.
    ///
    /// The start time is the lease creation time. Guest evidence starts empty. Next actions
    /// follow from the lease state and `exit`.
    pub fn from_lease(
        lease: &LeaseRecord,
        exit: GantryExitCode,
        egress_mode: impl Into<String>,
        finished_at_epoch_s: u64,
    ) -> Self {
        let retryable = matches!(exit, GantryExitCode::Deferred | GantryExitCode::InfraFailed);
        Self {
            schema: Self::SCHEMA_V1.to_owned(),
            lease_id: lease.lease_id.clone(),
            owner: lease.owner.clone(),
            os: lease.os,
            backend: lease.backend.clone(),
            outcome_kind: exit.outcome_kind().to_owned(),
            exit_code: exit.code(),
            retryable,
            host_observed: HostObservedEvidence {
                effective_memory_mib: lease.memory_mib,
                effective_vcpus: lease.vcpus,
                egress_mode: egress_mode.into(),
                image_digest: None,
                started_at_epoch_s: lease.created_at_epoch_s,
                finished_at_epoch_s,
                desktop_state: None,
                screenshots: Vec::new(),
                diff_path: None,
                artifact_dir: lease.artifact_dir.clone(),
                destroyed: lease.state == LeaseState::Released,
                kept_until_epoch_s: lease.kept_until_epoch_s(),
            },
            guest_reported: GuestReportedEvidence::default(),
            permitted_next_actions: next_actions(lease.state, retryable),
        }
    }

    /// Attaches what the guest claimed. Leaves the host outcome unchanged.
    #[must_use]
    pub fn with_guest_reported(mut self, guest: GuestReportedEvidence) -> Self {
        self.guest_reported = guest;
        self
    }

    /// Attaches the optional facts the host collected during the run.
    #[must_use]
    pub fn with_host_details(
        mut self,
        image_digest: Option<String>,
        desktop_state: Option<String>,
        screenshots: Vec<ScreenshotEvidence>,
        diff_path: Option<PathBuf>,
    ) -> Self {
        self.host_observed.image_digest = image_digest;
        self.host_observed.desktop_state = desktop_state;
        self.host_observed.screenshots = screenshots;
        self.host_observed.diff_path = diff_path;
        self
    }

    /// Replaces the next actions derived from the lease state.
    #[must_use]
    pub fn with_next_actions<S: Into<String>>(
        mut self,
        actions: impl IntoIterator<Item = S>,
    ) -> Self {
        self.permitted_next_actions = actions.into_iter().map(Into::into).collect();
        self
    }
}

fn next_actions(state: LeaseState, retryable: bool) -> Vec<String> {
    let on_lease: &[&str] = match state {
        LeaseState::Released => &[],
        LeaseState::Destroying => &["inspect"],
        _ => &["inspect", "destroy"],
    };
    retryable
        .then_some("retry")
        .into_iter()
        .chain(on_lease.iter().copied())
        .map(str::to_owned)
        .collect()
}

/// Filesystem-backed durable lease ledger with atomic lockfile and write-and-rename persistence.
#[derive(Debug, Clone)]
pub struct LeaseStore {
    root_dir: PathBuf,
}

impl LeaseStore {
    /// Opens or initializes a lease store at `root_dir`.
    pub fn open(root_dir: impl Into<PathBuf>) -> Result<Self, VmError> {
        let root_dir = root_dir.into();
        fs::create_dir_all(root_dir.join("leases")).map_err(|source| VmError::Io {
            op: "create_dir_all(leases)",
            source,
        })?;
        fs::create_dir_all(root_dir.join("runtime")).map_err(|source| VmError::Io {
            op: "create_dir_all(runtime)",
            source,
        })?;
        Ok(Self { root_dir })
    }

    /// Creates a new lease or returns the existing non-terminal lease matching `(owner, idempotency_key)`.
    pub fn create_or_get(&self, req: &CreateLeaseRequest) -> Result<(LeaseRecord, bool), VmError> {
        if req.owner.trim().is_empty() {
            return Err(VmError::InvalidSpec(
                "lease owner must not be empty".to_owned(),
            ));
        }
        if req.ttl_secs == 0 || req.idle_timeout_secs == 0 {
            return Err(VmError::InvalidSpec(
                "lease ttl_secs and idle_timeout_secs must be positive".to_owned(),
            ));
        }

        let _guard = StoreLockGuard::acquire(&self.root_dir)?;

        if let Some(key) = req.idempotency_key.as_deref() {
            for existing in self.list_unlocked(Some(&req.owner))? {
                if !existing.state.is_terminal()
                    && existing.state != LeaseState::Destroying
                    && existing.idempotency_key.as_deref() == Some(key)
                {
                    return Ok((existing, false));
                }
            }
        }

        let short_id = Uuid::new_v4().simple().to_string();
        let lease_id = format!("l_{}", &short_id[..12]);
        let record = LeaseRecord {
            lease_id: lease_id.clone(),
            owner: req.owner.clone(),
            idempotency_key: req.idempotency_key.clone(),
            os: req.os,
            backend: req.backend.clone(),
            state: LeaseState::Reserved,
            memory_mib: req.memory_mib,
            vcpus: req.vcpus,
            created_at_epoch_s: req.now_epoch_s,
            last_active_epoch_s: req.now_epoch_s,
            hard_deadline_epoch_s: req.now_epoch_s.saturating_add(req.ttl_secs),
            idle_timeout_secs: req.idle_timeout_secs,
            keep_on_fail_secs: req.keep_on_fail_secs,
            runtime_dir: self.root_dir.join("runtime").join(&lease_id),
            pid: None,
            aux_pid: None,
            pid_start_ticks: None,
            aux_pid_start_ticks: None,
            artifact_dir: None,
        };
        self.save_unlocked(&record)?;
        Ok((record, true))
    }

    /// Loads a lease by ID.
    pub fn get(&self, lease_id: &str) -> Result<Option<LeaseRecord>, VmError> {
        validate_lease_id(lease_id)?;
        let path = self.lease_path(lease_id);
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read(&path).map_err(|source| VmError::Io {
            op: "read lease record",
            source,
        })?;
        let parsed = serde_json::from_slice(&raw).map_err(|err| {
            VmError::ControlProtocol(format!("corrupt lease `{lease_id}`: {err}"))
        })?;
        Ok(Some(parsed))
    }

    fn require(&self, lease_id: &str) -> Result<LeaseRecord, VmError> {
        self.get(lease_id)?
            .ok_or_else(|| VmError::InvalidSpec(format!("lease `{lease_id}` not found")))
    }

    /// Persists a lease record atomically via temporary file + rename under the store lock.
    pub fn save(&self, record: &LeaseRecord) -> Result<(), VmError> {
        let _guard = StoreLockGuard::acquire(&self.root_dir)?;
        self.save_unlocked(record)
    }

    fn save_unlocked(&self, record: &LeaseRecord) -> Result<(), VmError> {
        validate_lease_id(&record.lease_id)?;
        let path = self.lease_path(&record.lease_id);
        let tmp = self.root_dir.join("leases").join(format!(
            ".{}.{}.tmp",
            record.lease_id,
            Uuid::new_v4().simple()
        ));
        let bytes = serde_json::to_vec_pretty(record)
            .map_err(|err| VmError::ControlProtocol(format!("serialize lease: {err}")))?;
        fs::write(&tmp, bytes).map_err(|source| VmError::Io {
            op: "write lease temp file",
            source,
        })?;
        fs::rename(&tmp, &path).map_err(|source| VmError::Io {
            op: "rename lease file",
            source,
        })?;
        Ok(())
    }

    /// Lists all leases, optionally filtered by `owner`.
    pub fn list(&self, owner: Option<&str>) -> Result<Vec<LeaseRecord>, VmError> {
        self.list_unlocked(owner)
    }

    fn list_unlocked(&self, owner: Option<&str>) -> Result<Vec<LeaseRecord>, VmError> {
        let dir = self.root_dir.join("leases");
        let mut records = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|source| VmError::Io {
            op: "read_dir(leases)",
            source,
        })? {
            let entry = entry.map_err(|source| VmError::Io {
                op: "read_dir entry",
                source,
            })?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read(&path).map_err(|source| VmError::Io {
                op: "read lease file",
                source,
            })?;
            let record: LeaseRecord = serde_json::from_slice(&raw).map_err(|err| {
                VmError::ControlProtocol(format!("corrupt lease {}: {err}", path.display()))
            })?;
            if owner.is_none_or(|wanted| record.owner == wanted) {
                records.push(record);
            }
        }
        records.sort_by(|a, b| a.lease_id.cmp(&b.lease_id));
        Ok(records)
    }

    /// Sums committed memory (in MiB) across all non-terminal leases.
    pub fn total_committed_memory_mib(&self) -> Result<u64, VmError> {
        let total = self
            .list(None)?
            .into_iter()
            .filter(|lease| !lease.state.is_terminal())
            .map(|lease| u64::from(lease.memory_mib))
            .sum();
        Ok(total)
    }

    /// Renews a lease's idle timer without extending past its hard TTL.
    ///
    /// Rejects leases that are terminal or already transitioning through `Destroying`.
    pub fn touch(&self, lease_id: &str, now_epoch_s: u64) -> Result<LeaseRecord, VmError> {
        let _guard = StoreLockGuard::acquire(&self.root_dir)?;
        let mut lease = self.require(lease_id)?;
        lease.ensure_active("renewed")?;
        lease.last_active_epoch_s = now_epoch_s.min(lease.hard_deadline_epoch_s);
        self.save_unlocked(&lease)?;
        Ok(lease)
    }

    /// Records that a failed VM is stopped and its disk is kept for `keep_on_fail_secs`.
    ///
    /// Stop the VMM and helper processes first: this clears their PIDs from the lease. Rejects
    /// leases without a positive `keep_on_fail_secs`, and leases already being torn down, kept,
    /// or released.
    pub fn mark_kept_for_forensics(
        &self,
        lease_id: &str,
        now_epoch_s: u64,
    ) -> Result<LeaseRecord, VmError> {
        let _guard = StoreLockGuard::acquire(&self.root_dir)?;
        let lease = self.require(lease_id)?;
        lease.ensure_active("kept")?;
        if lease.keep_on_fail_secs.is_none_or(|secs| secs == 0) {
            return Err(VmError::InvalidSpec(format!(
                "lease `{lease_id}` needs a positive keep_on_fail_secs to be kept"
            )));
        }
        self.retire(lease, LeaseState::KeptForForensics, now_epoch_s)
    }

    /// Records that teardown finished. Releasing a released lease changes nothing.
    ///
    /// Destroy the VM first: this clears its PIDs from the lease.
    pub fn mark_released(&self, lease_id: &str, now_epoch_s: u64) -> Result<LeaseRecord, VmError> {
        let _guard = StoreLockGuard::acquire(&self.root_dir)?;
        let lease = self.require(lease_id)?;
        if lease.state == LeaseState::Released {
            return Ok(lease);
        }
        self.retire(lease, LeaseState::Released, now_epoch_s)
    }

    fn retire(
        &self,
        mut lease: LeaseRecord,
        state: LeaseState,
        now_epoch_s: u64,
    ) -> Result<LeaseRecord, VmError> {
        lease.state = state;
        lease.last_active_epoch_s = now_epoch_s;
        lease.pid = None;
        lease.aux_pid = None;
        lease.pid_start_ticks = None;
        lease.aux_pid_start_ticks = None;
        self.save_unlocked(&lease)?;
        Ok(lease)
    }

    /// Finds leases left over from an earlier daemon and moves them to
    /// [`LeaseState::Destroying`]. The caller must tear each one down, then call
    /// [`Self::mark_released`].
    ///
    /// Call this once at daemon startup, before accepting requests. A lease that another process
    /// is still preparing has no PID yet and would be reclaimed.
    ///
    /// | State | Reclaimed when |
    /// |---|---|
    /// | `Released` | never |
    /// | `KeptForForensics` | its retention has ended |
    /// | `Destroying` | always, because the earlier teardown did not finish |
    /// | any other | it has expired, it has no `pid`, or its `pid` or `aux_pid` is not the live process it recorded |
    ///
    /// The no-`pid` rule covers `Reserved` and `Preparing` leases whose daemon crashed before
    /// boot. Returned leases keep only PIDs that still match a live process.
    ///
    /// Fails without changing any lease if `/proc` is unavailable, because every VM would look
    /// dead.
    pub fn reconcile_on_startup(&self, now_epoch_s: u64) -> Result<Vec<LeaseRecord>, VmError> {
        if !can_read_proc_stat() {
            return Err(VmError::MissingCapability(
                "startup reconciliation needs Linux /proc".to_owned(),
            ));
        }
        let _guard = StoreLockGuard::acquire(&self.root_dir)?;
        let mut orphaned = Vec::new();
        for mut lease in self.list_unlocked(None)? {
            let reclaim = match lease.state {
                LeaseState::Released => false,
                LeaseState::KeptForForensics => lease.is_expired_at(now_epoch_s),
                LeaseState::Destroying => true,
                _ => lease.is_expired_at(now_epoch_s) || !lease.has_live_processes(),
            };
            if reclaim {
                lease.begin_teardown();
                self.save_unlocked(&lease)?;
                orphaned.push(lease);
            }
        }
        Ok(orphaned)
    }

    /// Moves every expired lease to [`LeaseState::Destroying`] for host teardown and returns them.
    ///
    /// Covers the hard TTL, the idle timer, and the end of `KeptForForensics` retention.
    pub fn mark_expired_for_reconciliation(
        &self,
        now_epoch_s: u64,
    ) -> Result<Vec<LeaseRecord>, VmError> {
        let _guard = StoreLockGuard::acquire(&self.root_dir)?;
        let mut expired = Vec::new();
        for mut lease in self.list_unlocked(None)? {
            if lease.state != LeaseState::Destroying && lease.is_expired_at(now_epoch_s) {
                lease.begin_teardown();
                self.save_unlocked(&lease)?;
                expired.push(lease);
            }
        }
        Ok(expired)
    }

    fn lease_path(&self, lease_id: &str) -> PathBuf {
        self.root_dir
            .join("leases")
            .join(format!("{lease_id}.json"))
    }
}

/// Exclusive OS file lock on the store. The kernel releases it when the holder exits, so a crashed
/// daemon never blocks the next startup.
struct StoreLockGuard {
    _file: File,
}

impl StoreLockGuard {
    fn acquire(root_dir: &Path) -> Result<Self, VmError> {
        let path = root_dir.join(".leases.lock");
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|source| VmError::Io {
                op: "open lease store lock",
                source,
            })?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(TryLockError::WouldBlock) if Instant::now() >= deadline => {
                    return Err(VmError::ControlProtocol(format!(
                        "timed out acquiring lease store lock {}",
                        path.display()
                    )));
                }
                Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(10)),
                Err(TryLockError::Error(source)) => {
                    return Err(VmError::Io {
                        op: "acquire lease store lock",
                        source,
                    });
                }
            }
        }
    }
}

/// Checks that `caller_owner` owns `lease`.
pub fn check_owner_permission(lease: &LeaseRecord, caller_owner: &str) -> Result<(), VmError> {
    if caller_owner.trim().is_empty() {
        return Err(VmError::InvalidSpec(
            "caller owner must not be empty".to_owned(),
        ));
    }
    if lease.owner != caller_owner {
        return Err(VmError::InvalidSpec(format!(
            "lease `{}` belongs to another owner",
            lease.lease_id
        )));
    }
    Ok(())
}

/// Reads the start time of `pid`, in clock ticks since boot, from `/proc/<pid>/stat`.
///
/// Returns `None` if the process does not exist or the host has no Linux `/proc`.
pub fn read_linux_pid_start_ticks(pid: u32) -> Option<u64> {
    parse_proc_stat_start_ticks(&read_proc_stat(pid)?)
}

/// Parses `starttime` (field 22) from a `/proc/<pid>/stat` line.
pub fn parse_proc_stat_start_ticks(stat_line: &str) -> Option<u64> {
    parse_proc_stat(stat_line).map(|(_, start_ticks)| start_ticks)
}

/// Returns `true` if `pid` is running and, when `expected_start_ticks` is set, started at that time.
///
/// Zombie and dead processes do not match. Without `expected_start_ticks` a reused PID cannot be
/// detected. Always returns `false` on hosts without Linux `/proc`.
pub fn pid_matches_live_process(pid: u32, expected_start_ticks: Option<u64>) -> bool {
    let Some(stat_line) = read_proc_stat(pid) else {
        return false;
    };
    parse_proc_stat(&stat_line).is_some_and(|(state, start_ticks)| {
        !matches!(state, "Z" | "X" | "x")
            && expected_start_ticks.is_none_or(|expected| expected == start_ticks)
    })
}

fn forget_dead_pid(pid: &mut Option<u32>, start_ticks: &mut Option<u64>) {
    if pid.is_some_and(|pid| !pid_matches_live_process(pid, *start_ticks)) {
        *pid = None;
        *start_ticks = None;
    }
}

fn can_read_proc_stat() -> bool {
    read_linux_pid_start_ticks(std::process::id()).is_some()
}

fn read_proc_stat(pid: u32) -> Option<String> {
    // A process name can hold any bytes, so do not require UTF-8.
    let raw = fs::read(format!("/proc/{pid}/stat")).ok()?;
    Some(String::from_utf8_lossy(&raw).into_owned())
}

/// Returns the state (field 3) and start time (field 22).
fn parse_proc_stat(stat_line: &str) -> Option<(&str, u64)> {
    // The process name in field 2 can contain spaces and parentheses. No later field can.
    let (_, after_name) = stat_line.rsplit_once(')')?;
    let mut fields = after_name.split_ascii_whitespace();
    let state = fields.next()?;
    let start_ticks = fields.nth(18)?.parse().ok()?;
    Some((state, start_ticks))
}

/// Validates a lease ID before using it in filesystem paths.
pub fn validate_lease_id(lease_id: &str) -> Result<(), VmError> {
    if lease_id.is_empty()
        || lease_id.len() > 32
        || !lease_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(VmError::InvalidSpec(format!(
            "invalid lease_id `{lease_id}`"
        )));
    }
    Ok(())
}

/// Returns current UNIX epoch seconds.
pub fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Removes a directory recursively if it exists.
pub fn remove_dir_if_exists(path: &Path) -> Result<(), VmError> {
    if path.exists() {
        fs::remove_dir_all(path).map_err(|source| VmError::Io {
            op: "remove_dir_all",
            source,
        })?;
    }
    Ok(())
}
