//! Optional view of whether Cede has paused a VM. Without a Cede job nothing is queried.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::process::Command;
use tokio::time::timeout;

const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// `pause_total_ms` includes the pause in progress.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CedePauseStatus {
    pub paused: bool,
    pub pause_count: u64,
    pub pause_total_ms: u64,
}

/// Reads the output of `cede inspect --json`. Anything missing counts as not paused.
///
/// `guard.stopped` is not a pause: it means that Cede killed the job.
pub fn parse_pause_status(raw: &str) -> CedePauseStatus {
    let report: Value = serde_json::from_str(raw).unwrap_or_default();
    let view = report.get("view").unwrap_or(&report);
    let count = |name: &str| view["guard"][name].as_u64().unwrap_or(0);
    CedePauseStatus {
        // A stale view describes the past.
        paused: view["paused"] == true && view["stale"] != true,
        pause_count: count("pause_count"),
        pause_total_ms: count("pause_total_ms"),
    }
}

/// Asks Cede about the job of one VM, if it has one.
#[derive(Debug, Clone)]
pub struct PauseProbe(Option<(PathBuf, String)>);

impl PauseProbe {
    pub fn new(cede: &Path, job_id: Option<&str>) -> Self {
        Self(job_id.map(|id| (cede.to_owned(), id.to_owned())))
    }

    pub const fn has_job(&self) -> bool {
        self.0.is_some()
    }

    /// Reports "not paused" if there is no job or Cede cannot be asked.
    pub async fn status(&self) -> CedePauseStatus {
        let Some((cede, job_id)) = &self.0 else {
            return CedePauseStatus::default();
        };
        let output = Command::new(cede)
            .args(["inspect", job_id, "--json"])
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output();
        match timeout(QUERY_TIMEOUT, output).await {
            Ok(Ok(output)) if output.status.success() => {
                parse_pause_status(&String::from_utf8_lossy(&output.stdout))
            }
            _ => CedePauseStatus::default(),
        }
    }
}
