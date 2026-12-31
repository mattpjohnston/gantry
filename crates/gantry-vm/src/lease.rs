use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::backend::{GuestOs, LaunchMode, VmError};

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
    /// Start time of `pid` in clock ticks since boot. Record it with `pid`: without it, teardown
    /// refuses to stop the process or delete its disk for as long as anything has that PID.
    #[serde(default)]
    pub pid_start_ticks: Option<u64>,
    /// Start time of `aux_pid` in clock ticks since boot. Same rule as `pid_start_ticks`.
    #[serde(default)]
    pub aux_pid_start_ticks: Option<u64>,
    /// Cede job that runs the VMM, or `None` if it was launched directly. Record it with `pid`:
    /// the job can outlive that process, so teardown needs it to prove that the VMM has stopped.
    #[serde(default)]
    pub cede_job_id: Option<String>,
    /// How `pid` was started. Record it with `pid`: without it, teardown refuses to stop the
    /// process or delete its disk unless `cede_job_id` is known.
    #[serde(default)]
    pub launch_mode: LaunchMode,
    /// Host directory holding artifacts exported from this lease.
    #[serde(default)]
    pub artifact_dir: Option<PathBuf>,
    /// Counts the times this lease was persisted. [`LeaseStore::save`] rejects a record whose
    /// revision is not the stored one.
    #[serde(default)]
    pub revision: u64,
    /// A newer lease has taken over this one's idempotency key. It can no longer be renewed or
    /// reacquired, but it counts toward committed memory until it is torn down.
    #[serde(default)]
    pub superseded: bool,
    /// The `VmHandle::instance_id` of its VM. Record it before boot: teardown compares it with the
    /// driver's own record of the runtime directory.
    #[serde(default)]
    pub instance_id: Option<String>,
    /// The `VmHandle::boot_id` of its VM. Record it before boot, with `instance_id` and
    /// `launch_mode`: if the daemon dies during the boot, teardown finds the VMM by these three.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    /// The VM failed and its disk is to be kept. Record it before teardown starts, which then ends
    /// with [`LeaseStore::complete_forensic_retention`] however often it is retried.
    #[serde(default)]
    pub retain_for_forensics: bool,
    /// Retention has ended. Teardown must delete the kept disk and `artifact_dir` before
    /// [`LeaseStore::mark_released`].
    #[serde(default)]
    pub cleanup_artifacts_on_release: bool,
    /// Digest of the image that the VM was created from, if it is known.
    #[serde(default)]
    pub image_digest: Option<String>,
    /// Network mode that the VM was created with.
    #[serde(default)]
    pub egress_mode: Option<String>,
    /// Canonical form of the boot and network configuration that the VM was created with. A request
    /// with another one cannot reuse the lease.
    #[serde(default)]
    pub config_fingerprint: Option<String>,
    /// Total time for which Cede had paused the VM when `last_active_epoch_s` was last set. Only
    /// pauses after that extend the idle timer.
    #[serde(default)]
    pub pause_total_ms_baseline: u64,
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

    /// Returns this lease in state `Destroying`, without the PIDs proven not to belong to it.
    ///
    /// Keeps an unverifiable PID, with no start time. Teardown refuses to signal it and keeps the
    /// disk. Always keeps the Cede job ID and the launch mode, because the job can outlive its
    /// client. Fails if a PID cannot be checked, because its VM may still be running.
    ///
    /// For a `KeptForForensics` lease this ends the retention, so it records that the kept files
    /// are to be deleted: the new state no longer shows that.
    fn for_teardown(&self, proc_root: &Path) -> Result<Self, VmError> {
        let verify = |pid: Option<u32>, start_ticks| match pid {
            None => Ok(None),
            Some(pid) => match check_pid(proc_root, pid, start_ticks) {
                PidCheck::Match | PidCheck::Unverifiable => Ok(Some(pid)),
                PidCheck::Dead | PidCheck::Mismatch => Ok(None),
                PidCheck::ProbeError(reason) => Err(VmError::MissingCapability(format!(
                    "cannot check pid {pid} of lease `{}`: {reason}",
                    self.lease_id
                ))),
            },
        };
        let pid = verify(self.pid, self.pid_start_ticks)?;
        let aux_pid = verify(self.aux_pid, self.aux_pid_start_ticks)?;
        let was_kept = self.state == LeaseState::KeptForForensics;
        Ok(Self {
            state: LeaseState::Destroying,
            cleanup_artifacts_on_release: self.cleanup_artifacts_on_release || was_kept,
            retain_for_forensics: self.retain_for_forensics && !was_kept,
            pid,
            aux_pid,
            pid_start_ticks: self.pid_start_ticks.filter(|_| pid.is_some()),
            aux_pid_start_ticks: self.aux_pid_start_ticks.filter(|_| aux_pid.is_some()),
            ..self.clone()
        })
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

impl ScreenshotSource {
    /// Returns `true` if the host captured the frame without help from the guest.
    pub const fn is_host(self) -> bool {
        matches!(self, Self::HostQmp)
    }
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
    /// Host captures only. Guest captures belong in [`GuestReportedEvidence::screenshots`].
    pub screenshots: Vec<ScreenshotEvidence>,
    pub diff_path: Option<PathBuf>,
    pub artifact_dir: Option<PathBuf>,
    pub destroyed: bool,
    pub kept_until_epoch_s: Option<u64>,
}

/// Claims made by the guest. A compromised guest can forge every field.
///
/// `Debug` prints only the length of each output tail. Serializing includes the text, so attach
/// this through [`GantryReceipt::with_guest_reported`], which redacts secrets.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestReportedEvidence {
    pub exit_code: Option<i32>,
    pub stdout_tail: Option<String>,
    pub stderr_tail: Option<String>,
    pub timed_out: bool,
    /// Frames captured inside the guest.
    pub screenshots: Vec<ScreenshotEvidence>,
}

impl fmt::Debug for GuestReportedEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redact = |tail: &Option<String>| {
            tail.as_ref()
                .map(|text| format!("<redacted, {} bytes>", text.len()))
        };
        f.debug_struct("GuestReportedEvidence")
            .field("exit_code", &self.exit_code)
            .field("stdout_tail", &redact(&self.stdout_tail))
            .field("stderr_tail", &redact(&self.stderr_tail))
            .field("timed_out", &self.timed_out)
            .field("screenshots", &self.screenshots)
            .finish()
    }
}

/// Replaces every non-empty value from `secret_values` in `text` with `[REDACTED]`.
///
/// Matches exact text only. Redact the full output before cutting a tail from it, because half a
/// secret does not match. An encoded secret, such as base64, does not match either.
pub fn sanitize_guest_output(text: &str, secret_values: &[&str]) -> String {
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for secret in secret_values.iter().filter(|secret| !secret.is_empty()) {
        for start in 0..text.len() {
            if text.as_bytes()[start..].starts_with(secret.as_bytes()) {
                spans.push((start, start + secret.len()));
            }
        }
    }
    // Overlapping matches share one marker, so no part of either secret is left behind.
    spans.sort_unstable();
    let mut clean = String::with_capacity(text.len());
    let mut done = 0;
    for (start, end) in spans {
        if start >= done {
            clean.push_str(&text[done..start]);
            clean.push_str("[REDACTED]");
        }
        done = done.max(end);
    }
    clean.push_str(&text[done..]);
    clean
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
        // These outcomes mean that no VM ran, so the requested size never took effect.
        let (effective_memory_mib, effective_vcpus) = match exit {
            GantryExitCode::Usage | GantryExitCode::Deferred | GantryExitCode::PolicyDenied => {
                (0, 0)
            }
            _ => (lease.memory_mib, lease.vcpus),
        };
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
                effective_memory_mib,
                effective_vcpus,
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
    ///
    /// Pass every workload `secret_env` value in `secret_values`. They are removed from both
    /// output tails by [`sanitize_guest_output`].
    ///
    /// Drops screenshots labelled as host captures, because a guest cannot vouch for one.
    #[must_use]
    pub fn with_guest_reported(
        mut self,
        mut guest: GuestReportedEvidence,
        secret_values: &[&str],
    ) -> Self {
        for tail in [&mut guest.stdout_tail, &mut guest.stderr_tail] {
            *tail = tail
                .take()
                .map(|text| sanitize_guest_output(&text, secret_values));
        }
        guest.screenshots.retain(|shot| !shot.source.is_host());
        // Keep guest screenshots already added by `with_host_details`.
        guest
            .screenshots
            .splice(0..0, self.guest_reported.screenshots);
        self.guest_reported = guest;
        self
    }

    /// Attaches the optional details the host collected during the run.
    ///
    /// Sorts `screenshots` by source: host captures go to `host_observed` and guest captures to
    /// `guest_reported`.
    #[must_use]
    pub fn with_host_details(
        mut self,
        image_digest: Option<String>,
        desktop_state: Option<String>,
        screenshots: Vec<ScreenshotEvidence>,
        diff_path: Option<PathBuf>,
    ) -> Self {
        let (host, guest): (Vec<_>, Vec<_>) = screenshots
            .into_iter()
            .partition(|shot| shot.source.is_host());
        self.host_observed.image_digest = image_digest;
        self.host_observed.desktop_state = desktop_state;
        self.host_observed.screenshots = host;
        self.host_observed.diff_path = diff_path;
        self.guest_reported.screenshots.extend(guest);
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

/// Durable lease ledger on the filesystem.
///
/// Writers hold an advisory `flock` on a lock file that is never deleted. Each record is replaced
/// by write and rename.
#[derive(Debug, Clone)]
pub struct LeaseStore {
    root_dir: PathBuf,
    proc_root: PathBuf,
}

impl LeaseStore {
    /// Opens or initializes a lease store at `root_dir`.
    pub fn open(root_dir: impl Into<PathBuf>) -> Result<Self, VmError> {
        let root_dir = root_dir.into();
        create_private_dir_all(&root_dir.join("leases"))
            .map_err(|source| VmError::io("create_dir_all(leases)", source))?;
        create_private_dir_all(&root_dir.join("runtime"))
            .map_err(|source| VmError::io("create_dir_all(runtime)", source))?;
        Ok(Self {
            root_dir,
            proc_root: PathBuf::from("/proc"),
        })
    }

    /// Opens a lease store without creating any directories.
    pub fn open_read_only(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            proc_root: PathBuf::from("/proc"),
        }
    }

    /// Checks PIDs against a procfs mounted somewhere other than `/proc`.
    #[must_use]
    pub fn with_proc_root(mut self, proc_root: impl Into<PathBuf>) -> Self {
        self.proc_root = proc_root.into();
        self
    }

    /// Creates a new lease or returns the existing one matching `(owner, idempotency_key)`.
    ///
    /// Never returns a lease that is terminal, being destroyed, or expired at `now_epoch_s`. The
    /// caller gets a new lease instead. An expired one is marked superseded, so that a delayed
    /// renewal cannot revive it, and is left for reconciliation.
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
            for mut existing in self.list_unlocked(Some(&req.owner))? {
                if existing.state.is_terminal()
                    || existing.state == LeaseState::Destroying
                    || existing.superseded
                    || existing.idempotency_key.as_deref() != Some(key)
                {
                    continue;
                }
                if !existing.is_expired_at(req.now_epoch_s) {
                    return Ok((existing, false));
                }
                // Save this before the replacement. If saving that fails, the key has no usable
                // lease and a retry creates one. The other order could leave it with two.
                existing.superseded = true;
                self.save_unlocked(existing)?;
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
            cede_job_id: None,
            launch_mode: LaunchMode::Unknown,
            artifact_dir: None,
            revision: 0,
            superseded: false,
            instance_id: None,
            boot_id: None,
            retain_for_forensics: false,
            cleanup_artifacts_on_release: false,
            image_digest: None,
            egress_mode: None,
            config_fingerprint: None,
            pause_total_ms_baseline: 0,
        };
        Ok((self.save_unlocked(record)?, true))
    }

    /// Loads a lease by ID.
    pub fn get(&self, lease_id: &str) -> Result<Option<LeaseRecord>, VmError> {
        validate_lease_id(lease_id)?;
        let raw = match fs::read(self.lease_path(lease_id)) {
            Ok(raw) => raw,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(VmError::io("read lease record", source));
            }
        };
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
    ///
    /// Returns the stored record, which has the next revision. Use it for later saves. Fails and
    /// changes nothing if the lease was persisted since `record` was read, so that an old copy
    /// cannot bring back a released or kept lease.
    pub fn save(&self, record: &LeaseRecord) -> Result<LeaseRecord, VmError> {
        let _guard = StoreLockGuard::acquire(&self.root_dir)?;
        self.save_unlocked(record.clone())
    }

    fn save_unlocked(&self, mut record: LeaseRecord) -> Result<LeaseRecord, VmError> {
        if let Some(stored) = self.get(&record.lease_id)?
            && stored.revision != record.revision
        {
            return Err(VmError::InvalidSpec(format!(
                "lease `{}` is at revision {} in state {:?}, so revision {} cannot be saved",
                record.lease_id, stored.revision, stored.state, record.revision
            )));
        }
        record.revision = record.revision.checked_add(1).ok_or_else(|| {
            VmError::InvalidSpec(format!(
                "lease `{}` has no revisions left and cannot be saved",
                record.lease_id
            ))
        })?;
        let path = self.lease_path(&record.lease_id);
        let tmp = self.root_dir.join("leases").join(format!(
            ".{}.{}.tmp",
            record.lease_id,
            Uuid::new_v4().simple()
        ));
        let bytes = serde_json::to_vec_pretty(&record)
            .map_err(|err| VmError::ControlProtocol(format!("serialize lease: {err}")))?;
        fs::write(&tmp, bytes).map_err(|source| VmError::io("write lease temp file", source))?;
        fs::rename(&tmp, &path).map_err(|source| VmError::io("rename lease file", source))?;
        Ok(record)
    }

    /// Lists all leases, optionally filtered by `owner`.
    pub fn list(&self, owner: Option<&str>) -> Result<Vec<LeaseRecord>, VmError> {
        self.list_unlocked(owner)
    }

    fn list_unlocked(&self, owner: Option<&str>) -> Result<Vec<LeaseRecord>, VmError> {
        let dir = self.root_dir.join("leases");
        let mut records = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|source| VmError::io("read_dir(leases)", source))? {
            let entry = entry.map_err(|source| VmError::io("read_dir entry", source))?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read(&path).map_err(|source| VmError::io("read lease file", source))?;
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
    /// Rejects leases that are terminal, already transitioning through `Destroying`, superseded, or
    /// expired at `now_epoch_s`.
    pub fn touch(&self, lease_id: &str, now_epoch_s: u64) -> Result<LeaseRecord, VmError> {
        let _guard = StoreLockGuard::acquire(&self.root_dir)?;
        let mut lease = self.require(lease_id)?;
        lease.ensure_active("renewed")?;
        if lease.superseded {
            return Err(VmError::InvalidSpec(format!(
                "lease `{lease_id}` was replaced by a newer lease and cannot be renewed"
            )));
        }
        if lease.is_expired_at(now_epoch_s) {
            return Err(VmError::InvalidSpec(format!(
                "lease `{lease_id}` has expired and cannot be renewed"
            )));
        }
        lease.last_active_epoch_s = now_epoch_s;
        self.save_unlocked(lease)
    }

    /// Records that a failed VM is stopped and its disk is kept for `keep_on_fail_secs`.
    ///
    /// `LeaseStore` is a pure filesystem ledger without hypervisor or Cede access. Callers
    /// (such as `gantryd`) must preserve the disk via [`crate::preserve_runtime_files_for_forensics`]
    /// first, then prove VMM, helper, and Cede shutdown via [`crate::VmBackend::destroy`] (which
    /// deletes the original disk), before calling this method: retiring clears `pid`, `aux_pid`,
    /// `pid_start_ticks`, `aux_pid_start_ticks`, `cede_job_id`, `launch_mode`, `instance_id`, and
    /// `boot_id`, so the ledger cannot track those resources afterward.
    ///
    /// Rejects leases without a positive `keep_on_fail_secs`, and leases already being torn down,
    /// kept, or released.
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

    /// Like [`Self::mark_kept_for_forensics`], but also for a lease that is being torn down.
    ///
    /// `LeaseStore` is a pure filesystem ledger without hypervisor or Cede access. Callers
    /// (such as `gantryd`) must preserve the disk via [`crate::preserve_runtime_files_for_forensics`]
    /// first, then prove VMM, helper, and Cede shutdown via [`crate::VmBackend::destroy`] (which
    /// deletes the original disk), before calling this method: retiring clears `pid`, `aux_pid`,
    /// `pid_start_ticks`, `aux_pid_start_ticks`, `cede_job_id`, `launch_mode`, `instance_id`, and
    /// `boot_id`, so the ledger cannot track those resources afterward.
    ///
    /// Rejects a lease that was not marked with `retain_for_forensics` beforehand, because its disk
    /// may be gone.
    pub fn complete_forensic_retention(
        &self,
        lease_id: &str,
        now_epoch_s: u64,
    ) -> Result<LeaseRecord, VmError> {
        let _guard = StoreLockGuard::acquire(&self.root_dir)?;
        let lease = self.require(lease_id)?;
        if lease.state.is_terminal()
            || !lease.retain_for_forensics
            || lease.keep_on_fail_secs.is_none_or(|secs| secs == 0)
        {
            return Err(VmError::InvalidSpec(format!(
                "lease `{lease_id}` in state {:?} is not marked to be kept",
                lease.state
            )));
        }
        self.retire(lease, LeaseState::KeptForForensics, now_epoch_s)
    }

    /// Records that teardown finished. Releasing a released lease changes nothing.
    ///
    /// `LeaseStore` is a pure filesystem ledger without hypervisor or Cede access. Callers
    /// (such as `gantryd`) must prove VMM, helper, and Cede shutdown via
    /// [`crate::VmBackend::destroy`] before calling this method: retiring clears `pid`, `aux_pid`,
    /// `pid_start_ticks`, `aux_pid_start_ticks`, `cede_job_id`, `launch_mode`, `instance_id`, and
    /// `boot_id`, so the ledger cannot track those resources afterward.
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
        lease.cede_job_id = None;
        lease.launch_mode = LaunchMode::Unknown;
        lease.instance_id = None;
        lease.boot_id = None;
        lease.retain_for_forensics = false;
        if state == LeaseState::Released {
            lease.cleanup_artifacts_on_release = false;
        }
        self.save_unlocked(lease)
    }

    /// Finds leases left over from an earlier daemon and moves them to
    /// [`LeaseState::Destroying`]. The caller must tear each one down, then call
    /// [`Self::mark_released`], or [`Self::complete_forensic_retention`] if the lease is marked with
    /// `retain_for_forensics`.
    ///
    /// Call this once at daemon startup, before accepting requests. A lease that another process
    /// is still preparing has no PID yet and would be reclaimed.
    ///
    /// | State | Reclaimed when |
    /// |---|---|
    /// | `Released` | never |
    /// | `KeptForForensics` | its retention has ended |
    /// | `Destroying` | always, because the earlier teardown did not finish |
    /// | any other | it has expired, it has no `pid`, or its `pid` or `aux_pid` is not a verified live process |
    ///
    /// The no-`pid` rule covers `Reserved` and `Preparing` leases whose daemon crashed before
    /// boot. Returned leases hold only PIDs that [`check_pid`] reports as [`PidCheck::Match`] or
    /// [`PidCheck::Unverifiable`]. An unverifiable process may be the VM, so destroying that lease
    /// fails and keeps its disk until the PID is gone. Do not release it before then.
    ///
    /// Returns an error and changes no lease if any PID it needs to check gives
    /// [`PidCheck::ProbeError`]. Do not start the daemon in that case, because a VM may be
    /// running that it cannot account for.
    pub fn reconcile_on_startup(&self, now_epoch_s: u64) -> Result<Vec<LeaseRecord>, VmError> {
        let _guard = StoreLockGuard::acquire(&self.root_dir)?;
        let mut orphaned = Vec::new();
        for lease in self.list_unlocked(None)? {
            let expired = lease.is_expired_at(now_epoch_s);
            if lease.state.is_terminal() && !expired {
                continue;
            }
            let teardown = lease.for_teardown(&self.proc_root)?;
            // A PID kept without a start time is not known to be this lease's process.
            let alive = teardown.pid_start_ticks.is_some()
                && teardown.aux_pid == lease.aux_pid
                && teardown.aux_pid.is_some() == teardown.aux_pid_start_ticks.is_some();
            if expired || !alive || lease.state == LeaseState::Destroying {
                orphaned.push(teardown);
            }
        }
        // Save only after every check succeeded.
        orphaned
            .into_iter()
            .map(|lease| self.save_unlocked(lease))
            .collect()
    }

    /// Moves expired leases to [`LeaseState::Destroying`] for host teardown and returns them.
    ///
    /// Covers the hard TTL, the idle timer, and the end of `KeptForForensics` retention.
    /// Returned leases hold the same PIDs as in [`Self::reconcile_on_startup`].
    ///
    /// Skips a lease if checking its PIDs gives [`PidCheck::ProbeError`], so that one unreadable
    /// process does not block the others. That lease is unchanged, and the next call tries again.
    pub fn mark_expired_for_reconciliation(
        &self,
        now_epoch_s: u64,
    ) -> Result<Vec<LeaseRecord>, VmError> {
        let _guard = StoreLockGuard::acquire(&self.root_dir)?;
        let mut expired = Vec::new();
        for lease in self.list_unlocked(None)? {
            if lease.state == LeaseState::Destroying || !lease.is_expired_at(now_epoch_s) {
                continue;
            }
            if let Ok(teardown) = lease.for_teardown(&self.proc_root) {
                expired.push(self.save_unlocked(teardown)?);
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

/// Exclusive OS file lock on the store.
struct StoreLockGuard {
    _lock: FileLock,
}

impl StoreLockGuard {
    fn acquire(root_dir: &Path) -> Result<Self, VmError> {
        Ok(Self {
            _lock: FileLock::acquire(&root_dir.join(".leases.lock"), Duration::from_secs(5))?,
        })
    }
}

/// Exclusive OS lock on an open file. The kernel releases it when the holder exits, so a crashed
/// daemon never blocks the next one.
#[derive(Debug)]
pub(crate) struct FileLock {
    _file: File,
}

impl FileLock {
    /// Locks `path`, creating it if needed. Blocks the thread for up to `timeout`.
    pub(crate) fn acquire(path: &Path, timeout: Duration) -> Result<Self, VmError> {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(|source| VmError::io("open lock file", source))?;
        let deadline = Instant::now() + timeout;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(TryLockError::WouldBlock) if Instant::now() >= deadline => {
                    return Err(VmError::ControlProtocol(format!(
                        "timed out acquiring lock {}",
                        path.display()
                    )));
                }
                Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(10)),
                Err(TryLockError::Error(source)) => {
                    return Err(VmError::io("acquire lock file", source));
                }
            }
        }
    }
}

/// Checks that `caller_owner` owns `lease`.
pub fn check_owner_permission(lease: &LeaseRecord, caller_owner: &str) -> Result<(), VmError> {
    if caller_owner.trim().is_empty() {
        return Err(VmError::PermissionDenied(
            "caller owner must not be empty".to_owned(),
        ));
    }
    if lease.owner != caller_owner {
        return Err(VmError::PermissionDenied(format!(
            "lease `{}` belongs to another owner",
            lease.lease_id
        )));
    }
    Ok(())
}

/// Result of checking a recorded PID against the process that now has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PidCheck {
    /// The process is running and started at the recorded time. Only this result permits a signal.
    Match,
    /// No such process, or it has fully exited and is a zombie. A process whose main thread has
    /// exited while other threads run is not dead.
    Dead,
    /// Another process or thread has the PID, or a stat line outside `/proc` is malformed.
    Mismatch,
    /// No start time was recorded, so ownership cannot be proven.
    Unverifiable,
    /// The process could not be read. It may still be running.
    ProbeError(String),
}

/// Checks `pid` against the start time recorded for it, using the procfs at `proc_root`.
///
/// On Linux, `/proc` is checked together with a pidfd, which stays bound to one process and shows
/// when all of its threads have exited. Any other root has only its stat files to go by.
pub fn check_pid(proc_root: &Path, pid: u32, expected_start_ticks: Option<u64>) -> PidCheck {
    const ESRCH: i32 = 3;
    #[cfg(target_os = "linux")]
    if proc_root == Path::new("/proc") {
        return match open_recorded_process(pid, expected_start_ticks) {
            Ok(_) => PidCheck::Match,
            Err(check) => check,
        };
    }
    let Some(expected) = expected_start_ticks else {
        return PidCheck::Unverifiable;
    };
    let stat_line = match read_proc_stat(proc_root, pid) {
        Ok(stat_line) => stat_line,
        // Without procfs every PID looks absent.
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return if proc_root.join("self/stat").exists() {
                PidCheck::Dead
            } else {
                PidCheck::ProbeError(format!("no procfs at {}", proc_root.display()))
            };
        }
        // The process exited between open and read.
        Err(err) if err.raw_os_error() == Some(ESRCH) => return PidCheck::Dead,
        Err(err) => return PidCheck::ProbeError(err.to_string()),
    };
    match parse_proc_stat(&stat_line) {
        Some(("Z", threads, _)) if threads <= 1 => PidCheck::Dead,
        Some(("X" | "x", ..)) => PidCheck::Dead,
        Some((_, _, start_ticks)) if start_ticks == expected => PidCheck::Match,
        _ => PidCheck::Mismatch,
    }
}

/// Opens a pidfd for the running process that had `pid` when `expected_start_ticks` was recorded.
///
/// Fails with the [`PidCheck`] that explains why there is none, never [`PidCheck::Match`].
#[cfg(target_os = "linux")]
pub(crate) fn open_recorded_process(
    pid: u32,
    expected_start_ticks: Option<u64>,
) -> Result<OwnedFd, PidCheck> {
    use rustix::io::Errno;
    use rustix::process::{Pid, PidfdFlags, pidfd_open};

    let probe_error = |op, err: &dyn fmt::Display| PidCheck::ProbeError(format!("{op}: {err}"));
    let Some(raw_pid) = i32::try_from(pid).ok().and_then(Pid::from_raw) else {
        // The kernel never assigns such a PID.
        return Err(PidCheck::Dead);
    };
    let opened = match pidfd_open(raw_pid, PidfdFlags::empty()) {
        Err(Errno::SRCH) => return Err(PidCheck::Dead),
        opened => opened,
    };
    let stat_line = read_proc_stat(Path::new("/proc"), pid);
    // Poll after reading the stat line. A process that is still running had its PID all along, so
    // the line is its own.
    if let Ok(pidfd) = &opened
        && has_exited(pidfd).map_err(|err| probe_error("poll pidfd", &err))?
    {
        return Err(PidCheck::Dead);
    }
    let expected = expected_start_ticks.ok_or(PidCheck::Unverifiable)?;
    let stat_line = stat_line.map_err(|err| probe_error("read stat", &err))?;
    let start_ticks = parse_proc_stat_start_ticks(&stat_line)
        .ok_or_else(|| probe_error("malformed stat", &stat_line))?;
    // Compare before reporting a failed open: the PID may now be a thread of another process,
    // which has a stat file but no pidfd.
    if start_ticks != expected {
        return Err(PidCheck::Mismatch);
    }
    opened.map_err(|err| probe_error("pidfd_open", &err))
}

/// Returns `true` once every thread of the process has exited. The state in `/proc/<pid>/stat`
/// covers only the main thread, which can be a zombie while other threads still run.
#[cfg(target_os = "linux")]
pub(crate) fn has_exited(pidfd: &OwnedFd) -> rustix::io::Result<bool> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    let mut fds = [PollFd::new(pidfd, PollFlags::IN)];
    poll(&mut fds, Some(&Timespec::default()))?;
    Ok(fds[0].revents().contains(PollFlags::IN))
}

/// Returns `true` only if [`check_pid`] on `/proc` gives [`PidCheck::Match`].
pub fn pid_matches_live_process(pid: u32, expected_start_ticks: Option<u64>) -> bool {
    check_pid(Path::new("/proc"), pid, expected_start_ticks) == PidCheck::Match
}

/// Reads the start time of `pid`, in clock ticks since boot, from `/proc/<pid>/stat`.
///
/// Returns `None` if the process does not exist or cannot be read.
pub fn read_linux_pid_start_ticks(pid: u32) -> Option<u64> {
    parse_proc_stat_start_ticks(&read_proc_stat(Path::new("/proc"), pid).ok()?)
}

/// Parses `starttime` (field 22) from a `/proc/<pid>/stat` line.
pub fn parse_proc_stat_start_ticks(stat_line: &str) -> Option<u64> {
    parse_proc_stat(stat_line).map(|(_, _, start_ticks)| start_ticks)
}

fn read_proc_stat(proc_root: &Path, pid: u32) -> io::Result<String> {
    // A process name can hold any bytes, so do not require UTF-8.
    let raw = fs::read(proc_root.join(pid.to_string()).join("stat"))?;
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

/// Returns the main thread's state (field 3), the thread count (field 20) and the start time
/// (field 22).
fn parse_proc_stat(stat_line: &str) -> Option<(&str, u64, u64)> {
    // The process name in field 2 can contain spaces and parentheses. No later field can.
    let (_, after_name) = stat_line.rsplit_once(')')?;
    let mut fields = after_name.split_ascii_whitespace();
    let state = fields.next()?;
    let threads = fields.nth(16)?.parse().ok()?;
    let start_ticks = fields.nth(1)?.parse().ok()?;
    Some((state, threads, start_ticks))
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

fn create_private_dir_all(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

/// Removes a directory recursively if it exists. Fails if that cannot be told.
pub fn remove_dir_if_exists(path: &Path) -> Result<(), VmError> {
    match fs::remove_dir_all(path) {
        Err(source) if source.kind() != io::ErrorKind::NotFound => {
            Err(VmError::io("remove_dir_all", source))
        }
        _ => Ok(()),
    }
}
