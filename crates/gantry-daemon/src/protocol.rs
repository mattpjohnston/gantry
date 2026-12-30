//! `gantry.daemon/v1`: one JSON request and one JSON response per connection, each prefixed with its
//! length as a big-endian `u32`. After `TcpForwardReady` the connection carries raw bytes.

use std::collections::BTreeMap;
use std::io;
use std::num::{NonZeroU16, NonZeroU32};
use std::path::PathBuf;
use std::time::Duration;

use gantry_guest_protocol::{DesktopState, ExecSession, SecretEnv};
use gantry_policy::AdmissionMode;
use gantry_vm::{
    BootSpec, ClonePolicy, DisplaySpec, GantryExitCode, GantryReceipt, GuestOs, LeaseRecord,
    NetworkSpec, RunSpec, ScreenshotCaptureMode, ScreenshotEvidence, VmError, VmRuntimeState,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use crate::cede_pause::CedePauseStatus;
use crate::guest::ExecResult;
use crate::plan::{LeasePlanInput, RunPlan};

pub const SCHEMA_V1: &str = "gantry.daemon/v1";
pub const MAX_MESSAGE_BYTES: u32 = 64 << 20;
/// How long a peer may take to transfer one message.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(30);

/// One request. `Debug` prints only the keys of `secret_env`.
///
/// Host paths must be absolute, because the daemon has its own working directory. An operation that
/// has started runs to its end even if the caller disconnects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum DaemonRequest {
    Ping,
    /// Runs a spec in a VM, then destroys the VM. If `idempotency_key` names a lease that is still
    /// active, the steps run in that VM and it is left running.
    Run {
        spec: Box<RunSpec>,
    },
    PlanRun {
        spec: Box<RunSpec>,
    },
    PlanLease(Box<LeasePlanInput>),
    CreateLease {
        owner: String,
        idempotency_key: Option<String>,
        os: GuestOs,
        template: Option<String>,
        boot: Option<Box<BootSpec>>,
        vcpus: NonZeroU32,
        memory_mib: NonZeroU32,
        #[serde(default)]
        network: NetworkSpec,
        #[serde(default)]
        display: DisplaySpec,
        #[serde(default)]
        clone_policy: ClonePolicy,
        ttl_secs: u64,
        idle_timeout_secs: u64,
        keep_on_fail_secs: Option<u64>,
    },
    ListLeases {
        owner: Option<String>,
    },
    InspectLease {
        lease_id: String,
        owner: Option<String>,
    },
    SyncIn {
        lease_id: String,
        owner: String,
        host_dir: PathBuf,
        guest_dir: String,
    },
    SyncOut {
        lease_id: String,
        owner: String,
        guest_dir: String,
        /// Created if missing. Must be empty.
        host_dir: PathBuf,
    },
    Diff {
        lease_id: String,
        owner: String,
        baseline_dir: PathBuf,
        guest_dir: String,
        output_path: Option<PathBuf>,
    },
    Exec(ExecRequest),
    GuiLaunch {
        lease_id: String,
        owner: String,
        argv: Vec<String>,
        cwd: Option<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default)]
        secret_env: SecretEnv,
        #[serde(default)]
        wait_ms: u64,
    },
    Screenshot {
        lease_id: String,
        owner: String,
        name: String,
        #[serde(default)]
        source: ScreenshotCaptureMode,
        output_path: Option<PathBuf>,
    },
    DestroyLease {
        lease_id: String,
        owner: String,
        /// Interrupt the operation in progress instead of waiting for it. Also delete the disk of a
        /// failed VM that was to be kept, for example because it cannot be.
        #[serde(default)]
        force: bool,
    },
    /// Connects to `127.0.0.1:<guest_port>` in the guest.
    TcpForward {
        lease_id: String,
        owner: String,
        guest_port: NonZeroU16,
    },
    /// Reaps expired leases now and retries unfinished teardowns.
    Reconcile,
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecRequest {
    pub lease_id: String,
    pub owner: String,
    pub argv: Vec<String>,
    pub cwd: Option<String>,
    /// Not secret: `Debug` prints these values.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub secret_env: SecretEnv,
    pub timeout_secs: u64,
    #[serde(default = "headless")]
    pub session: ExecSession,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
}

const fn headless() -> ExecSession {
    ExecSession::Headless
}

pub(crate) const fn default_max_output_bytes() -> usize {
    1 << 20
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DaemonResponse {
    Pong {
        schema: String,
        version: String,
        admission: AdmissionMode,
    },
    /// The run ended with `ok`, `guest_nonzero` or `timed_out`. Every other outcome is an `Error`.
    RunFinished {
        receipt: Box<GantryReceipt>,
        /// Which step failed and why.
        message: Option<String>,
    },
    RunPlanned {
        plan: Box<RunPlan>,
    },
    LeaseCreated {
        lease: Box<LeaseRecord>,
        /// `false` if the idempotency key matched an active lease.
        created: bool,
    },
    Leases {
        leases: Vec<LeaseRecord>,
    },
    Lease {
        lease: Box<LeaseRecord>,
        /// `None` if the lease has no VM or its state could not be read.
        vm_state: Option<VmRuntimeState>,
        cede_pause: CedePauseStatus,
    },
    Synced {
        archive_bytes: usize,
    },
    DiffReady {
        diff_path: PathBuf,
        diff_bytes: usize,
    },
    /// The command was sent to the guest. `exit_code` tells what became of it.
    ExecFinished(ExecResult),
    GuiLaunched {
        pid: Option<u32>,
        desktop_state: DesktopState,
    },
    ScreenshotSaved {
        screenshot: ScreenshotEvidence,
    },
    LeaseDestroyed {
        lease: Box<LeaseRecord>,
    },
    TcpForwardReady,
    Reconciled {
        released: Vec<String>,
        /// Could not be torn down or checked. Leases whose teardown failed stay `destroying`. All
        /// are retried.
        pending: Vec<String>,
    },
    ShuttingDown,
    Error(DaemonError),
}

/// Why a request failed, with the exit code that a CLI should return.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[error("{outcome_kind}: {message}")]
pub struct DaemonError {
    pub exit_code: GantryExitCode,
    pub outcome_kind: String,
    pub message: String,
    pub retryable: bool,
    pub receipt: Option<Box<GantryReceipt>>,
}

impl DaemonError {
    pub fn new(exit_code: GantryExitCode, message: impl Into<String>) -> Self {
        Self {
            exit_code,
            outcome_kind: exit_code.outcome_kind().to_owned(),
            message: message.into(),
            // The same rule as `GantryReceipt::from_lease`.
            retryable: matches!(
                exit_code,
                GantryExitCode::Deferred | GantryExitCode::InfraFailed
            ),
            receipt: None,
        }
    }

    pub(crate) fn usage(message: impl Into<String>) -> Self {
        Self::new(GantryExitCode::Usage, message)
    }

    pub(crate) fn infra(message: impl Into<String>) -> Self {
        Self::new(GantryExitCode::InfraFailed, message)
    }

    pub(crate) fn undetermined(message: impl Into<String>) -> Self {
        Self::new(GantryExitCode::Undetermined, message)
    }

    pub(crate) fn context(mut self, context: &str) -> Self {
        self.message = format!("{context}: {}", self.message);
        self
    }
}

impl From<VmError> for DaemonError {
    fn from(err: VmError) -> Self {
        let exit_code = match err {
            VmError::InvalidSpec(_) => GantryExitCode::Usage,
            VmError::PermissionDenied(_) => GantryExitCode::PolicyDenied,
            VmError::BootTimedOut(_) => GantryExitCode::TimedOut,
            _ => GantryExitCode::InfraFailed,
        };
        Self::new(exit_code, err.to_string())
    }
}

impl From<io::Error> for DaemonError {
    fn from(err: io::Error) -> Self {
        Self::infra(err.to_string())
    }
}

/// Fails with `FileTooLarge` before writing anything if the message is over the limit.
pub async fn write_message(
    io: &mut (impl AsyncWrite + Unpin),
    message: &impl Serialize,
) -> io::Result<()> {
    let body = serde_json::to_vec(message)?;
    let len = u32::try_from(body.len())
        .ok()
        .filter(|len| *len <= MAX_MESSAGE_BYTES)
        .ok_or(io::ErrorKind::FileTooLarge)?;
    timeout(TRANSFER_TIMEOUT, async {
        io.write_all(&len.to_be_bytes()).await?;
        io.write_all(&body).await?;
        io.flush().await
    })
    .await?
}

/// Reads one message and nothing after it. `start` limits the wait for the message to begin.
pub async fn read_message<T: DeserializeOwned>(
    io: &mut (impl AsyncRead + Unpin),
    start: Option<Duration>,
) -> io::Result<T> {
    let first = match start {
        Some(limit) => timeout(limit, io.read_u8()).await??,
        None => io.read_u8().await?,
    };
    let body = timeout(TRANSFER_TIMEOUT, async {
        let mut header = [first, 0, 0, 0];
        io.read_exact(&mut header[1..]).await?;
        let len = u32::from_be_bytes(header);
        if len > MAX_MESSAGE_BYTES {
            return Err(io::Error::from(io::ErrorKind::FileTooLarge));
        }
        // Grow with the data that arrives, not with the length that the peer claims.
        let mut body = Vec::new();
        io.take(u64::from(len)).read_to_end(&mut body).await?;
        if body.len() != len as usize {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(body)
    })
    .await??;
    Ok(serde_json::from_slice(&body)?)
}
