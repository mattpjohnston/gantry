use std::fs::{self, OpenOptions};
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
}

impl LeaseRecord {
    /// Returns `true` if either the hard TTL or idle timer has expired at `now_epoch_s`.
    pub const fn is_expired_at(&self, now_epoch_s: u64) -> bool {
        if self.state.is_terminal() {
            return false;
        }
        now_epoch_s >= self.hard_deadline_epoch_s
            || now_epoch_s
                >= self
                    .last_active_epoch_s
                    .saturating_add(self.idle_timeout_secs)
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

/// Host-observed receipt separating authoritative host observations from untrusted guest claims.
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
    pub guest_exit_code: Option<i32>,
    pub effective_memory_mib: u32,
    pub effective_vcpus: u32,
    pub egress_mode: String,
    pub screenshots: Vec<PathBuf>,
    pub destroyed: bool,
    pub kept_until_epoch_s: Option<u64>,
}

impl GantryReceipt {
    /// Schema identifier for Gantry v1 receipts.
    pub const SCHEMA_V1: &'static str = "gantry.receipt/v1";

    /// Constructs a receipt from a lease record and observed outcome.
    pub fn from_lease(
        lease: &LeaseRecord,
        exit: GantryExitCode,
        egress_mode: impl Into<String>,
        guest_exit_code: Option<i32>,
        screenshots: Vec<PathBuf>,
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
            guest_exit_code,
            effective_memory_mib: lease.memory_mib,
            effective_vcpus: lease.vcpus,
            egress_mode: egress_mode.into(),
            screenshots,
            destroyed: lease.state == LeaseState::Released,
            kept_until_epoch_s: if lease.state == LeaseState::KeptForForensics {
                lease
                    .keep_on_fail_secs
                    .map(|s| lease.last_active_epoch_s.saturating_add(s))
            } else {
                None
            },
        }
    }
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
        let mut lease = self
            .get(lease_id)?
            .ok_or_else(|| VmError::InvalidSpec(format!("lease `{lease_id}` not found")))?;
        if lease.state.is_terminal() || lease.state == LeaseState::Destroying {
            return Err(VmError::InvalidSpec(format!(
                "lease `{lease_id}` cannot be renewed in state {:?}",
                lease.state
            )));
        }
        lease.last_active_epoch_s = now_epoch_s.min(lease.hard_deadline_epoch_s);
        self.save_unlocked(&lease)?;
        Ok(lease)
    }

    /// Returns all non-terminal leases whose hard TTL or idle timer has expired at `now_epoch_s`
    /// and transitions them to [`LeaseState::Destroying`] for host teardown.
    pub fn mark_expired_for_reconciliation(
        &self,
        now_epoch_s: u64,
    ) -> Result<Vec<LeaseRecord>, VmError> {
        let _guard = StoreLockGuard::acquire(&self.root_dir)?;
        let mut expired = Vec::new();
        for mut lease in self.list_unlocked(None)? {
            if lease.state != LeaseState::Destroying && lease.is_expired_at(now_epoch_s) {
                lease.state = LeaseState::Destroying;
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

struct StoreLockGuard {
    path: PathBuf,
}

impl StoreLockGuard {
    fn acquire(root_dir: &Path) -> Result<Self, VmError> {
        let path = root_dir.join(".leases.lock");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => return Ok(Self { path }),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    if let Ok(meta) = fs::metadata(&path)
                        && let Ok(modified) = meta.modified()
                        && modified
                            .elapsed()
                            .is_ok_and(|age| age > Duration::from_secs(60))
                    {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(VmError::ControlProtocol(format!(
                            "timed out acquiring lease store lock {}",
                            path.display()
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(source) => {
                    return Err(VmError::Io {
                        op: "acquire lease store lock",
                        source,
                    });
                }
            }
        }
    }
}

impl Drop for StoreLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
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
