//! Configuration schema, Linux PSI / memory pressure admission policy,
//! and pre-acquisition workflow trust-tier guardrails.

mod config;
mod guard;
mod pressure;

pub use config::{
    AdmissionMode, ConfigError, GantryConfig, HostConfig, NormalizedHostPolicy, NormalizedRepoPool,
    POLICY_PLAN_SCHEMA_V1, PolicyPlan, PolitenessConfig, RepoPoolConfig, TrustTier,
};
pub use guard::{JobDescriptor, TrustDecision, evaluate_job_trust};
pub use pressure::{
    CapacityDecision, HoldReason, HostPressureSample, PsiMetric, evaluate_capacity,
    parse_meminfo_available_mib, parse_psi_file, sample_linux_pressure,
};
