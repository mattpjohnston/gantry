use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Security trust level of the machine running Gantry.
///
/// Defaults fail-closed to [`TrustTier::UnprivilegedPeer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TrustTier {
    /// Machine you own and administer directly (workstation, Mac, private server).
    Trusted,
    /// Borrowed / friend-owned machine: requires an explicit workflow allowlist and
    /// blocks sensitive release/deploy events.
    #[default]
    UnprivilegedPeer,
}

/// Host memory and pressure admission strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AdmissionMode {
    /// Delegate host memory/PSI admission and cgroup v2 enforcement to Cede (default).
    #[default]
    Cede,
    /// Local fallback PSI + committed-memory check when Cede is unavailable.
    FallbackHost,
}

/// Top-level `gantry.toml` configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GantryConfig {
    pub host: HostConfig,
    #[serde(default)]
    pub politeness: PolitenessConfig,
    pub repositories: Vec<RepoPoolConfig>,
}

/// Local host resource envelope and identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostConfig {
    pub name: String,
    pub max_slots: u32,
    pub vcpus_per_slot: u32,
    pub memory_mib_per_slot: u64,
    pub data_dir: PathBuf,
    #[serde(default = "default_cache_port")]
    pub cache_port: u16,
    #[serde(default)]
    pub trust_tier: TrustTier,
    #[serde(default)]
    pub admission_mode: AdmissionMode,
}

/// Linux PSI and memory headroom thresholds for polite guest-mode yielding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolitenessConfig {
    pub max_cpu_some_avg10: f64,
    pub max_io_some_avg10: f64,
    pub max_memory_some_avg10: f64,
    pub min_free_memory_mib: u64,
}

impl Default for PolitenessConfig {
    fn default() -> Self {
        Self {
            max_cpu_some_avg10: 25.0,
            max_io_some_avg10: 15.0,
            max_memory_some_avg10: 10.0,
            min_free_memory_mib: 4096,
        }
    }
}

/// Per-repository (or org) scale-set pool configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoPoolConfig {
    pub repo: String,
    pub label: String,
    #[serde(default)]
    pub allow_workflows: Vec<String>,
    #[serde(default)]
    pub deny_workflows: Vec<String>,
    #[serde(default)]
    pub deny_events: Vec<String>,
}

/// Configuration parse and validation errors.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to parse TOML configuration: {0}")]
    TomlParse(#[from] toml::de::Error),

    #[error("failed to serialize TOML configuration: {0}")]
    TomlSerialize(#[from] toml::ser::Error),

    #[error("invalid configuration: {0}")]
    Validation(String),
}

impl GantryConfig {
    /// Generates a safe starter configuration for the given `owner/repo` list.
    pub fn starter(
        host_name: impl Into<String>,
        trust_tier: TrustTier,
        repos: &[String],
    ) -> Result<Self, ConfigError> {
        let repositories = repos
            .iter()
            .map(|repo| RepoPoolConfig {
                repo: repo.clone(),
                label: "gantry-linux-x64".to_owned(),
                allow_workflows: if trust_tier == TrustTier::UnprivilegedPeer {
                    vec!["ci.yml".to_owned()]
                } else {
                    Vec::new()
                },
                deny_workflows: if trust_tier == TrustTier::UnprivilegedPeer {
                    vec![
                        "release.yml".to_owned(),
                        "deploy.yml".to_owned(),
                        "publish.yml".to_owned(),
                    ]
                } else {
                    Vec::new()
                },
                deny_events: if trust_tier == TrustTier::UnprivilegedPeer {
                    vec!["release".to_owned(), "deployment".to_owned()]
                } else {
                    Vec::new()
                },
            })
            .collect();

        let cfg = Self {
            host: HostConfig {
                name: host_name.into(),
                max_slots: 2,
                vcpus_per_slot: 4,
                memory_mib_per_slot: 4096,
                data_dir: PathBuf::from("/var/tmp/gantry"),
                cache_port: default_cache_port(),
                trust_tier,
                admission_mode: AdmissionMode::default(),
            },
            politeness: PolitenessConfig::default(),
            repositories,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parses and validates a `gantry.toml` document.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Serializes this configuration to pretty TOML.
    pub fn to_toml_string(&self) -> Result<String, ConfigError> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Validates all invariants before starting the daemon.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.host.name.trim().is_empty() {
            return Err(ConfigError::Validation(
                "host.name must not be empty".to_owned(),
            ));
        }
        if self.host.max_slots == 0 || self.host.max_slots > 64 {
            return Err(ConfigError::Validation(
                "host.max_slots must be between 1 and 64".to_owned(),
            ));
        }
        if self.host.vcpus_per_slot == 0 {
            return Err(ConfigError::Validation(
                "host.vcpus_per_slot must be at least 1".to_owned(),
            ));
        }
        if self.host.memory_mib_per_slot < 512 {
            return Err(ConfigError::Validation(
                "host.memory_mib_per_slot must be at least 512 MiB".to_owned(),
            ));
        }
        if self.host.cache_port == 0 {
            return Err(ConfigError::Validation(
                "host.cache_port must be non-zero".to_owned(),
            ));
        }
        validate_percent(
            "politeness.max_cpu_some_avg10",
            self.politeness.max_cpu_some_avg10,
        )?;
        validate_percent(
            "politeness.max_io_some_avg10",
            self.politeness.max_io_some_avg10,
        )?;
        validate_percent(
            "politeness.max_memory_some_avg10",
            self.politeness.max_memory_some_avg10,
        )?;
        if self.repositories.is_empty() {
            return Err(ConfigError::Validation(
                "at least one repository must be configured under [[repositories]]".to_owned(),
            ));
        }

        for pool in &self.repositories {
            validate_repo_slug(&pool.repo)?;
            if pool.label.trim().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "repositories[{}].label must not be empty",
                    pool.repo
                )));
            }
        }

        Ok(())
    }
}

fn validate_repo_slug(slug: &str) -> Result<(), ConfigError> {
    let parts: Vec<&str> = slug.split('/').collect();
    match parts.as_slice() {
        [owner, repo]
            if !owner.is_empty()
                && !repo.is_empty()
                && owner
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                && repo
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.') =>
        {
            Ok(())
        }
        _ => Err(ConfigError::Validation(format!(
            "invalid repository slug `{slug}` (expected `owner/repo`)"
        ))),
    }
}

const fn default_cache_port() -> u16 {
    3000
}

fn validate_percent(field: &str, value: f64) -> Result<(), ConfigError> {
    if !value.is_finite() || value <= 0.0 || value > 100.0 {
        return Err(ConfigError::Validation(format!(
            "{field} must be finite and in (0, 100]"
        )));
    }
    Ok(())
}
