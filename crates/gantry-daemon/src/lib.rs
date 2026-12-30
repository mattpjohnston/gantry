//! `gantryd`, the unprivileged local daemon that owns Gantry VM leases.
//!
//! Callers speak `gantry.daemon/v1` over a private Unix socket. The daemon admits, boots, drives and
//! tears down VMs. A lease is released only once its backend proves that the VM has stopped.

mod cede_pause;
mod client;
mod guest;
mod manager;
mod ops;
mod plan;
mod protocol;
mod run;
mod server;
mod templates;

pub use cede_pause::{CedePauseStatus, PauseProbe, parse_pause_status};
pub use client::DaemonClient;
pub use guest::{ExecResult, GuestConnector, SocketConnector};
pub use manager::{Backends, DaemonConfig, LeaseManager};
pub use plan::{
    AdmissionSource, DAEMON_PLAN_SCHEMA_V1, DaemonPlan, DaemonServeInputs, LeasePlanInput,
    PlanKind, PlannedRunStep, PlannedVmmLaunch, RUN_PLAN_SCHEMA_V1, RunPlan, plan_lease,
    plan_lease_with_backends, plan_run, plan_run_with_backends, resolve_daemon_plan,
    resolve_daemon_target,
};
pub use protocol::{
    DaemonError, DaemonRequest, DaemonResponse, ExecRequest, MAX_MESSAGE_BYTES, SCHEMA_V1,
    read_message, write_message,
};
pub use server::DaemonServer;
pub use templates::{
    Template, TemplateFileVerification, TemplateVerification, load_template, verify_template,
};
