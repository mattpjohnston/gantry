use serde::Serialize;

use crate::config::{RepoPoolConfig, TrustTier};

pub(crate) const PEER_DENIED_EVENTS: &[&str] = &["release", "deployment", "deployment_status"];
pub(crate) const PEER_DENIED_WORKFLOW_KEYWORDS: &[&str] = &["release", "deploy", "publish", "prod"];

/// Metadata extracted from a GitHub scale-set `JobAvailable` message prior to `AcquireJobs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobDescriptor {
    pub owner: String,
    pub repo: String,
    pub workflow_ref: String,
    pub job_display_name: String,
    pub event_name: String,
    pub labels: Vec<String>,
}

/// Pre-acquisition decision for whether this host may claim a job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum TrustDecision {
    Allow,
    Deny { reason: String },
}

/// Evaluates whether a job should be acquired by this host before calling `AcquireJobs`.
pub fn evaluate_job_trust(
    trust_tier: TrustTier,
    pool: &RepoPoolConfig,
    job: &JobDescriptor,
) -> TrustDecision {
    let expected_slug = format!("{}/{}", job.owner, job.repo);
    if !pool.repo.eq_ignore_ascii_case(&expected_slug) {
        return TrustDecision::Deny {
            reason: format!(
                "job repository `{expected_slug}` does not match configured pool `{}`",
                pool.repo
            ),
        };
    }

    let workflow_file = extract_workflow_filename(&job.workflow_ref);
    let event_lower = job.event_name.to_ascii_lowercase();

    if pool
        .deny_events
        .iter()
        .any(|denied| denied.eq_ignore_ascii_case(&event_lower))
    {
        return TrustDecision::Deny {
            reason: format!("event `{}` is denied by pool policy", job.event_name),
        };
    }

    if pool
        .deny_workflows
        .iter()
        .any(|denied| workflow_matches(workflow_file, denied))
    {
        return TrustDecision::Deny {
            reason: format!("workflow `{workflow_file}` is denied by pool policy"),
        };
    }

    if trust_tier == TrustTier::UnprivilegedPeer {
        if pool.allow_workflows.is_empty() {
            return TrustDecision::Deny {
                reason:
                    "unprivileged-peer pools require an explicit non-empty allow_workflows list"
                        .to_owned(),
            };
        }

        if PEER_DENIED_EVENTS.contains(&event_lower.as_str()) {
            return TrustDecision::Deny {
                reason: format!(
                    "event `{}` is blocked on unprivileged-peer hosts",
                    job.event_name
                ),
            };
        }

        let wf_lower = workflow_file.to_ascii_lowercase();
        if PEER_DENIED_WORKFLOW_KEYWORDS
            .iter()
            .any(|kw| wf_lower.contains(kw))
        {
            return TrustDecision::Deny {
                reason: format!(
                    "workflow `{workflow_file}` matches sensitive release/deploy pattern on unprivileged-peer host"
                ),
            };
        }
    }

    if !pool.allow_workflows.is_empty()
        && !pool
            .allow_workflows
            .iter()
            .any(|allowed| workflow_matches(workflow_file, allowed))
    {
        return TrustDecision::Deny {
            reason: format!("workflow `{workflow_file}` is not in pool allow_workflows"),
        };
    }

    TrustDecision::Allow
}

fn extract_workflow_filename(workflow_ref: &str) -> &str {
    let without_ref = workflow_ref.split('@').next().unwrap_or(workflow_ref);
    without_ref.rsplit('/').next().unwrap_or(without_ref)
}

fn workflow_matches(filename: &str, pattern: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        filename
            .to_ascii_lowercase()
            .starts_with(&prefix.to_ascii_lowercase())
    } else if let Some(suffix) = pattern.strip_prefix('*') {
        filename
            .to_ascii_lowercase()
            .ends_with(&suffix.to_ascii_lowercase())
    } else {
        filename.eq_ignore_ascii_case(pattern)
    }
}
