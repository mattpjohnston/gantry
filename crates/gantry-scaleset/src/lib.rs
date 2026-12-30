//! Pure-Rust client for the GitHub Actions Runner Scale Set APIs.
//!
//! Supports repository-scoped (including personal-account repositories),
//! organization-scoped, and enterprise-scoped scale sets over outbound-only
//! HTTPS long-polling with dynamic `X-ScaleSetMaxCapacity` modulation.

mod client;
mod config;
mod error;
mod listener;
mod types;

pub use client::{
    ActionsAdminConnection, ScaleSetAuth, ScaleSetClient, ScaleSetProbe, parse_scale_set_message,
};
pub use config::{GitHubConfigUrl, GitHubScope};
pub use error::ScaleSetError;
pub use listener::CapacityController;
pub use types::{
    JitRunnerConfig, JobAssigned, JobAvailable, JobCompleted, JobMessageBase, JobStarted,
    RunnerGroup, RunnerReference, RunnerScaleSet, RunnerScaleSetMessage, RunnerScaleSetSession,
    RunnerScaleSetStatistic, RunnerSetting, ScaleSetLabel,
};
