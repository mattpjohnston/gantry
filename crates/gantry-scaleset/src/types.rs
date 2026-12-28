use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Label assigned to a runner scale set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScaleSetLabel {
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
}

impl ScaleSetLabel {
    /// Creates a standard system label matching the scale set name.
    pub fn system(name: impl Into<String>) -> Self {
        Self {
            kind: "System".to_owned(),
            name: name.into(),
        }
    }
}

/// Runner configuration flags on a scale set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerSetting {
    #[serde(rename = "disableUpdate", default)]
    pub disable_update: bool,
}

/// GitHub Actions runner group metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerGroup {
    pub id: u64,
    pub name: String,
    #[serde(default)]
    pub size: u64,
    #[serde(rename = "isDefaultGroup", default)]
    pub is_default: bool,
    #[serde(rename = "isHosted", default)]
    pub is_hosted: bool,
}

/// Live statistics reported by GitHub for a runner scale set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerScaleSetStatistic {
    #[serde(rename = "totalAvailableJobs", default)]
    pub total_available_jobs: u64,
    #[serde(rename = "totalAcquiredJobs", default)]
    pub total_acquired_jobs: u64,
    #[serde(rename = "totalAssignedJobs", default)]
    pub total_assigned_jobs: u64,
    #[serde(rename = "totalRunningJobs", default)]
    pub total_running_jobs: u64,
    #[serde(rename = "totalRegisteredRunners", default)]
    pub total_registered_runners: u64,
    #[serde(rename = "totalBusyRunners", default)]
    pub total_busy_runners: u64,
    #[serde(rename = "totalIdleRunners", default)]
    pub total_idle_runners: u64,
}

/// GitHub Actions runner scale set resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerScaleSet {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub name: String,
    #[serde(
        rename = "runnerGroupId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub runner_group_id: Option<u64>,
    #[serde(
        rename = "runnerGroupName",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub runner_group_name: Option<String>,
    #[serde(default)]
    pub labels: Vec<ScaleSetLabel>,
    #[serde(rename = "RunnerSetting", default)]
    pub runner_setting: RunnerSetting,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statistics: Option<RunnerScaleSetStatistic>,
}

/// Active long-poll message session bound to a runner scale set.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct RunnerScaleSetSession {
    #[serde(rename = "sessionId")]
    pub session_id: Uuid,
    #[serde(rename = "ownerName", default)]
    pub owner_name: String,
    #[serde(rename = "runnerScaleSet")]
    pub runner_scale_set: Option<RunnerScaleSet>,
    #[serde(rename = "messageQueueUrl")]
    pub message_queue_url: String,
    #[serde(rename = "messageQueueAccessToken")]
    pub message_queue_access_token: String,
    #[serde(default)]
    pub statistics: Option<RunnerScaleSetStatistic>,
}

impl fmt::Debug for RunnerScaleSetSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunnerScaleSetSession")
            .field("session_id", &self.session_id)
            .field("owner_name", &self.owner_name)
            .field("runner_scale_set", &self.runner_scale_set)
            .field("message_queue_url", &"[REDACTED]")
            .field("message_queue_access_token", &"[REDACTED]")
            .field("statistics", &self.statistics)
            .finish()
    }
}

/// Common fields carried on every scale-set job lifecycle message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobMessageBase {
    #[serde(rename = "messageType", default)]
    pub message_type: String,
    #[serde(rename = "runnerRequestId")]
    pub runner_request_id: i64,
    #[serde(rename = "repositoryName", default)]
    pub repository_name: String,
    #[serde(rename = "ownerName", default)]
    pub owner_name: String,
    #[serde(rename = "jobId", default)]
    pub job_id: String,
    #[serde(rename = "jobWorkflowRef", default)]
    pub job_workflow_ref: String,
    #[serde(rename = "jobDisplayName", default)]
    pub job_display_name: String,
    #[serde(rename = "workflowRunId", default)]
    pub workflow_run_id: i64,
    #[serde(rename = "eventName", default)]
    pub event_name: String,
    #[serde(rename = "requestLabels", default)]
    pub request_labels: Vec<String>,
}

/// Job available for acquisition via [`crate::ScaleSetClient::acquire_jobs`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobAvailable {
    #[serde(rename = "acquireJobUrl", default)]
    pub acquire_job_url: String,
    #[serde(flatten)]
    pub base: JobMessageBase,
}

/// Job assigned to this scale set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobAssigned {
    #[serde(flatten)]
    pub base: JobMessageBase,
}

/// Job picked up by a specific runner instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobStarted {
    #[serde(rename = "runnerId", default)]
    pub runner_id: u64,
    #[serde(rename = "runnerName", default)]
    pub runner_name: String,
    #[serde(flatten)]
    pub base: JobMessageBase,
}

/// Job completed on a runner instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobCompleted {
    #[serde(default)]
    pub result: String,
    #[serde(rename = "runnerId", default)]
    pub runner_id: u64,
    #[serde(rename = "runnerName", default)]
    pub runner_name: String,
    #[serde(flatten)]
    pub base: JobMessageBase,
}

/// Decoded batch returned by a single `GetMessage` long poll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerScaleSetMessage {
    pub message_id: u64,
    pub statistics: Option<RunnerScaleSetStatistic>,
    pub jobs_available: Vec<JobAvailable>,
    pub jobs_assigned: Vec<JobAssigned>,
    pub jobs_started: Vec<JobStarted>,
    pub jobs_completed: Vec<JobCompleted>,
}

/// Runner metadata minted alongside a single-use JIT configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RunnerReference {
    pub id: u64,
    pub name: String,
    #[serde(rename = "runnerScaleSetId", default)]
    pub runner_scale_set_id: Option<u64>,
}

/// Single-use Just-In-Time runner configuration returned by GitHub.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct JitRunnerConfig {
    #[serde(default)]
    pub runner: Option<RunnerReference>,
    #[serde(rename = "encodedJITConfig")]
    pub encoded_jit_config: String,
}

impl fmt::Debug for JitRunnerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JitRunnerConfig")
            .field("runner", &self.runner)
            .field("encoded_jit_config", &"[REDACTED]")
            .finish()
    }
}
