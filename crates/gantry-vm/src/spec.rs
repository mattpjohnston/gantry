use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::NonZeroU32;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::backend::{BootSpec, ClonePolicy, DisplaySpec, GuestOs, NetworkSpec, VmError};

/// Declarative description of one disposable VM run (`gantry.run/v1`). Unknown fields are rejected so that a misspelled limit is not silently ignored.
///
/// Serde cannot reject extra fields beside `"mode": "none"` or a display of `"kind": "none"`. They
/// have no effect.
///
/// `Debug` prints only the keys of `secret_env`. Serializing includes the values, so do not write
/// a serialized spec to a lease, log, or receipt.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunSpec {
    pub schema: String,
    /// Logical run ID that owns the lease.
    pub owner: String,
    pub idempotency_key: Option<String>,
    pub os: GuestOs,
    /// Named VM template. Set exactly one of `template` and `boot`.
    pub template: Option<String>,
    /// Explicit boot images. Set exactly one of `template` and `boot`.
    pub boot: Option<BootSpec>,
    pub vcpus: NonZeroU32,
    pub memory_mib: NonZeroU32,
    #[serde(default)]
    pub network: NetworkSpec,
    #[serde(default)]
    pub display: DisplaySpec,
    #[serde(default)]
    pub clone_policy: ClonePolicy,
    #[serde(default = "default_ttl_secs")]
    pub ttl_secs: u64,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    pub keep_on_fail_secs: Option<u64>,
    /// Host directory copied into the guest before the first step.
    pub workspace_in: Option<PathBuf>,
    /// Host directory that receives the guest workspace after the last step.
    pub workspace_out: Option<PathBuf>,
    /// Compare `workspace_in` with `workspace_out` on the host. Requires both.
    #[serde(default)]
    pub compute_diff: bool,
    pub steps: Vec<RunStep>,
    /// Secret environment values for the guest.
    #[serde(default)]
    pub secret_env: BTreeMap<String, String>,
}

/// One step of a [`RunSpec`], run in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RunStep {
    /// Run a command and wait for it to exit.
    Exec {
        argv: Vec<String>,
        cwd: Option<PathBuf>,
        /// Not secret: `Debug` prints these values.
        #[serde(default)]
        env: BTreeMap<String, String>,
        timeout_secs: u64,
        /// Continue with the next step after a nonzero exit.
        #[serde(default)]
        allow_nonzero: bool,
    },
    /// Start a GUI program on the guest desktop and leave it running.
    GuiLaunch {
        argv: Vec<String>,
        cwd: Option<PathBuf>,
        /// Not secret: `Debug` prints these values.
        #[serde(default)]
        env: BTreeMap<String, String>,
        /// Milliseconds to wait after launch before the next step.
        #[serde(default)]
        wait_ms: u64,
    },
    /// Save a screenshot under `name`.
    Screenshot {
        name: String,
        #[serde(default)]
        source: ScreenshotCaptureMode,
    },
}

/// Which side captures a screenshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenshotCaptureMode {
    /// Let Gantry choose. The receipt records the source used.
    #[default]
    Auto,
    Guest,
    Host,
}

const fn default_ttl_secs() -> u64 {
    1800
}

const fn default_idle_timeout_secs() -> u64 {
    600
}

impl fmt::Debug for RunSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secret_env_keys: Vec<&str> = self.secret_env.keys().map(String::as_str).collect();
        f.debug_struct("RunSpec")
            .field("schema", &self.schema)
            .field("owner", &self.owner)
            .field("idempotency_key", &self.idempotency_key)
            .field("os", &self.os)
            .field("template", &self.template)
            .field("boot", &self.boot)
            .field("vcpus", &self.vcpus)
            .field("memory_mib", &self.memory_mib)
            .field("network", &self.network)
            .field("display", &self.display)
            .field("clone_policy", &self.clone_policy)
            .field("ttl_secs", &self.ttl_secs)
            .field("idle_timeout_secs", &self.idle_timeout_secs)
            .field("keep_on_fail_secs", &self.keep_on_fail_secs)
            .field("workspace_in", &self.workspace_in)
            .field("workspace_out", &self.workspace_out)
            .field("compute_diff", &self.compute_diff)
            .field("steps", &self.steps)
            .field("secret_env_keys", &secret_env_keys)
            .finish()
    }
}

impl RunSpec {
    /// Schema identifier for v1 run specs.
    pub const SCHEMA_V1: &'static str = "gantry.run/v1";

    /// Checks every rule that does not depend on host state. Returns the first failure.
    pub fn validate(&self) -> Result<(), VmError> {
        require(
            self.schema == Self::SCHEMA_V1,
            "schema must be `gantry.run/v1`",
        )?;
        require(!self.owner.trim().is_empty(), "owner must not be empty")?;
        require(
            !is_blank(self.idempotency_key.as_deref()),
            "idempotency_key must not be empty when set",
        )?;
        self.validate_image()?;
        require(self.ttl_secs > 0, "ttl_secs must be positive")?;
        require(
            self.idle_timeout_secs > 0,
            "idle_timeout_secs must be positive",
        )?;
        require(
            self.idle_timeout_secs <= self.ttl_secs,
            "idle_timeout_secs must not exceed ttl_secs",
        )?;
        require(
            self.keep_on_fail_secs != Some(0),
            "keep_on_fail_secs must be positive when set",
        )?;
        require(
            !self.compute_diff || (self.workspace_in.is_some() && self.workspace_out.is_some()),
            "compute_diff requires workspace_in and workspace_out",
        )?;
        match &self.network {
            NetworkSpec::None => {}
            // 0 to 2 are reserved, and u32::MAX is VMADDR_CID_ANY.
            NetworkSpec::Mediated { vsock_cid, .. } => require(
                (3..u32::MAX).contains(vsock_cid),
                "vsock_cid must be at least 3 and less than 4294967295",
            )?,
            // Drivers put this name in the VMM command line.
            NetworkSpec::Filtered(tap) => {
                require(
                    is_token(&tap.tap_device, 15),
                    "tap_device must be 1 to 15 ASCII letters, digits, `-`, or `_`",
                )?;
                require(
                    tap.cache_proxy_port != Some(0),
                    "cache_proxy_port must be non-zero when set",
                )?;
            }
        }
        self.validate_steps()
    }

    fn validate_image(&self) -> Result<(), VmError> {
        require(
            self.template.is_some() != self.boot.is_some(),
            "set exactly one of template and boot",
        )?;
        require(
            !is_blank(self.template.as_deref()),
            "template must not be empty",
        )?;
        let (kind, supported): (&str, &[GuestOs]) = match &self.boot {
            None => return Ok(()),
            Some(BootSpec::LinuxDirect { .. }) => ("linux-direct", &[GuestOs::Linux]),
            Some(BootSpec::QemuUefi { .. }) => ("qemu-uefi", &[GuestOs::Linux, GuestOs::Windows]),
            Some(BootSpec::MacOsVz { .. }) => ("mac-os-vz", &[GuestOs::MacOs]),
        };
        require(
            supported.contains(&self.os),
            &format!("boot kind `{kind}` does not support os {:?}", self.os),
        )
    }

    fn validate_steps(&self) -> Result<(), VmError> {
        require(!self.steps.is_empty(), "steps must not be empty")?;
        let mut screenshot_names = BTreeSet::new();
        for (index, step) in self.steps.iter().enumerate() {
            let problem = match step {
                RunStep::Exec { argv, .. } | RunStep::GuiLaunch { argv, .. }
                    if argv.first().is_none_or(String::is_empty) =>
                {
                    "argv must start with a program"
                }
                RunStep::Exec {
                    timeout_secs: 0, ..
                } => "timeout_secs must be positive",
                RunStep::Screenshot { name, .. } if !is_safe_file_name(name) => {
                    "name must be 1 to 64 ASCII letters, digits, `-`, `_`, or single `.`, and not start with `.`"
                }
                RunStep::Screenshot { name, .. } if !screenshot_names.insert(name) => {
                    "name is already used by an earlier screenshot"
                }
                _ => continue,
            };
            return Err(VmError::InvalidSpec(format!("steps[{index}]: {problem}")));
        }
        Ok(())
    }
}

fn require(ok: bool, message: &str) -> Result<(), VmError> {
    if ok {
        Ok(())
    } else {
        Err(VmError::InvalidSpec(message.to_owned()))
    }
}

fn is_blank(value: Option<&str>) -> bool {
    value.is_some_and(|v| v.trim().is_empty())
}

fn is_safe_file_name(name: &str) -> bool {
    !name.starts_with('.') && !name.contains("..") && is_token(&name.replace('.', "_"), 64)
}

fn is_token(value: &str, max_len: usize) -> bool {
    (1..=max_len).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
