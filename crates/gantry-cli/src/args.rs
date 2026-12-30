//! The command line.

use std::env;
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use gantry_guest_protocol::ExecSession;
use gantry_vm::{ClonePolicy, DisplaySpec, GuestOs, ScreenshotCaptureMode};
use serde::de::value::{Error as ValueError, StrDeserializer};
use serde::de::{DeserializeOwned, IntoDeserializer};

use crate::legacy::HostCommand;

const EXIT_CODES: &str = "\
Exit codes:
  0    ok
  1    the guest command failed
  2    invalid command line, spec or configuration
  3    undetermined: what happened is not known
  70   gantryd, the hypervisor or I/O failed
  75   deferred: the host has no room for the VM now
  77   denied by policy
  124  timed out";

#[derive(Debug, Parser)]
#[command(
    name = "gantry",
    version,
    about = "Agent-native multi-OS ephemeral VM platform (Linux, Windows 11, macOS) with Cede admission and GitHub Actions Scale Set CI",
    after_help = EXIT_CODES
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Commands {
    /// Run gantryd, the daemon that owns VM leases, or control the one that is running.
    Daemon {
        #[command(subcommand)]
        action: DaemonAction,
    },
    /// Manage the named `linux-vm` and `windows-vm` convenience leases (replaces `scripts/vm`).
    Vm {
        #[command(subcommand)]
        action: VmAction,
    },
    #[command(flatten)]
    Lease(LeaseCommand),
    #[command(flatten)]
    Host(HostCommand),
}

/// Named convenience VMs managed by `gantry vm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum VmName {
    #[value(name = "linux-vm", alias = "linux")]
    Linux,
    #[value(name = "windows-vm", alias = "windows")]
    Windows,
}

#[derive(Debug, Subcommand)]
pub(crate) enum VmAction {
    /// Show both named VMs.
    List(Connection),
    /// Start a named VM and wait until SSH answers.
    Start(VmStartArgs),
    /// Stop a named VM and discard its disposable disk (the next start boots the clean template).
    Stop(VmStopArgs),
    /// Discard every change on a named VM and return to its clean template.
    Reset(VmTargetArgs),
    /// Save a PNG screenshot of a running named VM.
    Screenshot(VmScreenshotArgs),
    /// Auto-start a named VM if off and forward stdio to its guest TCP port.
    Proxy(VmProxyArgs),
    /// Print a hardened OpenSSH client configuration stanza for the named VMs.
    SshConfig(VmSshConfigArgs),
}

#[derive(Debug, Args)]
pub(crate) struct VmTargetArgs {
    /// VM name (`linux-vm`/`linux` or `windows-vm`/`windows`).
    pub(crate) vm: VmName,
    #[command(flatten)]
    pub(crate) connection: Connection,
}

#[derive(Debug, Args)]
pub(crate) struct VmStartArgs {
    /// VM name (`linux-vm`/`linux` or `windows-vm`/`windows`).
    pub(crate) vm: VmName,
    /// Override vCPUs when creating a new VM lease.
    #[arg(long)]
    pub(crate) vcpus: Option<NonZeroU32>,
    /// Override guest memory in MiB when creating a new VM lease.
    #[arg(long)]
    pub(crate) memory_mib: Option<NonZeroU32>,
    /// Hard TTL for the VM lease in seconds.
    #[arg(long, default_value_t = 14_400)]
    pub(crate) ttl_secs: u64,
    /// Idle timeout for the VM lease in seconds (defaults to 1800, capped at `--ttl-secs`).
    #[arg(long)]
    pub(crate) idle_secs: Option<u64>,
    /// Guest TCP port checked for an SSH banner.
    #[arg(long, default_value = "22")]
    pub(crate) port: NonZeroU16,
    /// Maximum seconds to wait for an SSH banner.
    #[arg(long, default_value = "240")]
    pub(crate) ssh_timeout_secs: NonZeroU64,
    #[command(flatten)]
    pub(crate) connection: Connection,
}

#[derive(Debug, Args)]
pub(crate) struct VmStopArgs {
    /// VM name (`linux-vm`/`linux` or `windows-vm`/`windows`).
    pub(crate) vm: VmName,
    /// Interrupt any operation in progress and force-destroy the VM lease.
    #[arg(long)]
    pub(crate) force: bool,
    #[command(flatten)]
    pub(crate) connection: Connection,
}

#[derive(Debug, Args)]
pub(crate) struct VmScreenshotArgs {
    /// VM name (`linux-vm`/`linux` or `windows-vm`/`windows`).
    pub(crate) vm: VmName,
    /// Output PNG path.
    pub(crate) output: PathBuf,
    /// Who captures it. `auto` asks the guest first.
    #[arg(long, default_value = "auto", value_parser = parse_name::<ScreenshotCaptureMode>, value_name = "auto|guest|host")]
    pub(crate) source: ScreenshotCaptureMode,
    #[command(flatten)]
    pub(crate) connection: Connection,
}

#[derive(Debug, Args)]
pub(crate) struct VmProxyArgs {
    /// VM name (`linux-vm`/`linux` or `windows-vm`/`windows`).
    pub(crate) vm: VmName,
    /// Guest TCP port to tunnel over stdio.
    #[arg(long, default_value = "22")]
    pub(crate) port: NonZeroU16,
    /// Maximum seconds to wait for an SSH banner.
    #[arg(long, default_value = "240")]
    pub(crate) ssh_timeout_secs: NonZeroU64,
    /// Dedicated `known_hosts` file whose entry for this VM is cleared whenever the lease changes.
    #[arg(long)]
    pub(crate) known_hosts: Option<PathBuf>,
    #[command(flatten)]
    pub(crate) target: DaemonTarget,
}

#[derive(Debug, Args)]
pub(crate) struct VmSshConfigArgs {
    /// VM name (`linux-vm`/`linux` or `windows-vm`/`windows`). Omit to print both.
    pub(crate) vm: Option<VmName>,
    /// SSH login user inside the guest.
    #[arg(long)]
    pub(crate) user: Option<String>,
    /// Private key path authorized in the guest.
    #[arg(long)]
    pub(crate) identity_file: Option<PathBuf>,
    /// Dedicated `known_hosts` file for disposable VM host keys.
    #[arg(long, default_value = "~/.ssh/known_hosts.vms")]
    pub(crate) known_hosts: PathBuf,
    /// Path or command name of the `gantry` binary used in `ProxyCommand`.
    #[arg(long, default_value = "gantry")]
    pub(crate) proxy_bin: PathBuf,
    /// Explicit `--state-dir` forwarded into `ProxyCommand` (omit to follow `GANTRY_STATE_DIR`).
    #[arg(long)]
    pub(crate) state_dir: Option<PathBuf>,
    /// Explicit `--socket` forwarded into `ProxyCommand`.
    #[arg(long)]
    pub(crate) socket: Option<PathBuf>,
}

/// Where gantryd is.
#[derive(Debug, Args)]
pub(crate) struct DaemonTarget {
    /// Directory where gantryd keeps leases, VM disks and artifacts. Defaults to the environment
    /// variable `GANTRY_STATE_DIR`, or else to `/var/tmp/gantry`.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Socket of gantryd. Defaults to `gantryd.sock` in `--state-dir` if that is given, or else to
    /// the environment variable `GANTRY_SOCKET`, or else to `gantryd.sock` in the default state
    /// directory.
    #[arg(long)]
    socket: Option<PathBuf>,
}

// Clap's `env` would hide whether a value was typed or inherited, and only a typed `--state-dir` may
// win over `GANTRY_SOCKET`.
impl DaemonTarget {
    pub(crate) fn state_dir(&self) -> PathBuf {
        default_state_dir(self.state_dir.clone())
    }

    pub(crate) fn socket(&self) -> PathBuf {
        if let Some(socket) = &self.socket {
            return socket.clone();
        }
        let from_env = if self.state_dir.is_none() {
            inherited("GANTRY_SOCKET")
        } else {
            None
        };
        from_env.unwrap_or_else(|| self.state_dir().join("gantryd.sock"))
    }
}

pub(crate) fn default_state_dir(explicit: Option<PathBuf>) -> PathBuf {
    explicit
        .or_else(|| inherited("GANTRY_STATE_DIR"))
        .unwrap_or_else(|| PathBuf::from("/var/tmp/gantry"))
}

/// A path from the environment. An empty variable counts as unset.
fn inherited(variable: &str) -> Option<PathBuf> {
    env::var_os(variable)
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
}

#[derive(Debug, Args)]
pub(crate) struct Connection {
    #[command(flatten)]
    pub(crate) target: DaemonTarget,
    /// Print one JSON document to stdout, also for errors.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Subcommand)]
pub(crate) enum DaemonAction {
    /// Serve leases in the foreground until SIGINT, SIGTERM or `gantry daemon stop`.
    Serve(ServeArgs),
    /// Check that gantryd answers.
    Ping(Connection),
    /// Tear down expired leases now and retry unfinished teardowns.
    Reconcile(Connection),
    /// Shut gantryd down. Leases that are not in use keep their VMs.
    Stop(Connection),
}

#[derive(Debug, Args)]
pub(crate) struct ServeArgs {
    #[command(flatten)]
    pub(crate) target: DaemonTarget,
    /// Directory of VM templates. Defaults to `templates` in the state directory.
    #[arg(long)]
    pub(crate) templates_dir: Option<PathBuf>,
    /// `gantry.toml` to take the admission mode, slot limit and pressure limits from.
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    /// Who decides whether the host can afford a VM. Defaults to the config file, or else to Cede if
    /// it is installed.
    #[arg(long, value_enum)]
    pub(crate) admission: Option<Admission>,
    /// Name or path of the `cede` program.
    #[arg(long, default_value = "cede")]
    pub(crate) cede_bin: PathBuf,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum Admission {
    Cede,
    /// Start VMs directly, if Gantry finds enough free memory and low pressure. Also `direct`.
    #[value(alias = "direct")]
    FallbackHost,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliGuestOs {
    Linux,
    Windows,
    Macos,
}

impl From<CliGuestOs> for GuestOs {
    fn from(value: CliGuestOs) -> Self {
        match value {
            CliGuestOs::Linux => Self::Linux,
            CliGuestOs::Windows => Self::Windows,
            CliGuestOs::Macos => Self::MacOs,
        }
    }
}

/// Commands that gantryd carries out.
#[derive(Debug, Subcommand)]
pub(crate) enum LeaseCommand {
    /// Run a `gantry.run/v1` spec in a disposable VM and report a `gantry.receipt/v1`.
    Run(RunArgs),
    /// Boot a VM and keep it for further commands.
    Create(CreateArgs),
    /// Show a lease, its VM and whether Cede has paused it.
    Inspect(InspectArgs),
    /// Copy a directory into or out of the guest.
    Sync {
        #[command(subcommand)]
        action: SyncAction,
    },
    /// Run a command in the guest and wait for it.
    Exec(ExecArgs),
    /// Start a program on the guest desktop and leave it running.
    GuiLaunch(GuiLaunchArgs),
    /// Save a picture of the guest desktop.
    Screenshot(ScreenshotArgs),
    /// Compare a guest directory with a host directory.
    Diff(DiffArgs),
    /// Stop the VM of a lease and delete its disk.
    Destroy(DestroyArgs),
}

#[derive(Debug, Args)]
pub(crate) struct OnLease {
    /// Lease ID.
    #[arg(long)]
    pub(crate) lease: String,
    /// Owner that the lease was created for.
    #[arg(long)]
    pub(crate) owner: String,
    #[command(flatten)]
    pub(crate) connection: Connection,
}

#[derive(Debug, Args)]
pub(crate) struct RunArgs {
    /// JSON file with the run spec, or `-` for stdin. Relative host paths in it start from the
    /// current directory.
    #[arg(long)]
    pub(crate) spec: PathBuf,
    #[command(flatten)]
    pub(crate) connection: Connection,
}

#[derive(Debug, Args)]
pub(crate) struct CreateArgs {
    /// Logical run ID that owns the lease.
    #[arg(long)]
    pub(crate) owner: String,
    #[arg(long, value_enum)]
    pub(crate) os: CliGuestOs,
    /// Name of a VM template.
    #[arg(
        long,
        required_unless_present = "boot_json",
        conflicts_with = "boot_json"
    )]
    pub(crate) template: Option<String>,
    /// JSON file with the boot images, as in `boot` of a run spec, or `-` for stdin.
    #[arg(long)]
    pub(crate) boot_json: Option<PathBuf>,
    /// Idempotency key: returns the active lease with the same key instead of a new one.
    #[arg(long)]
    pub(crate) key: Option<String>,
    #[arg(long, default_value = "4")]
    pub(crate) vcpus: NonZeroU32,
    #[arg(long, default_value = "4096")]
    pub(crate) memory_mib: NonZeroU32,
    #[arg(long, value_enum, default_value_t = Network::None)]
    pub(crate) network: Network,
    /// Vsock address of the guest, at least 3. Required by `--network mediated`.
    #[arg(long)]
    pub(crate) vsock_cid: Option<u32>,
    /// `none`, or the size of the virtual display, such as `1920x1080`.
    #[arg(long, default_value = "none", value_parser = parse_display, value_name = "none|WIDTHxHEIGHT")]
    pub(crate) display: DisplaySpec,
    /// Whether to copy the whole disk image if the file system cannot clone it.
    #[arg(long, default_value = "reflink-only", value_parser = parse_name::<ClonePolicy>, value_name = "reflink-only|allow-full-copy")]
    pub(crate) clone_policy: ClonePolicy,
    /// Destroy the VM after this time, whatever it is doing.
    #[arg(long, default_value_t = 1800)]
    pub(crate) ttl_secs: u64,
    /// Destroy the VM after this time without a command. Defaults to 600, or the TTL if shorter.
    #[arg(long)]
    pub(crate) idle_secs: Option<u64>,
    /// Keep the disk of a failed VM for this time.
    #[arg(long)]
    pub(crate) keep_on_fail_secs: Option<u64>,
    #[command(flatten)]
    pub(crate) connection: Connection,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum Network {
    /// No guest NIC.
    None,
    /// No guest NIC. Configures host-mediated broker mode (brokers planned for Milestone 3).
    Mediated,
}

#[derive(Debug, Args)]
pub(crate) struct InspectArgs {
    /// Lease ID.
    #[arg(long)]
    pub(crate) lease: String,
    /// Fail unless the lease has this owner.
    #[arg(long)]
    pub(crate) owner: Option<String>,
    #[command(flatten)]
    pub(crate) connection: Connection,
}

#[derive(Debug, Subcommand)]
pub(crate) enum SyncAction {
    /// Copy a host directory into the guest.
    In(SyncArgs),
    /// Copy a guest directory to a host directory, which must be empty or missing.
    Out(SyncArgs),
}

#[derive(Debug, Args)]
pub(crate) struct SyncArgs {
    #[command(flatten)]
    pub(crate) on: OnLease,
    /// Directory to copy.
    #[arg(long)]
    pub(crate) from: String,
    /// Directory that receives its contents.
    #[arg(long)]
    pub(crate) to: String,
}

#[derive(Debug, Args)]
pub(crate) struct GuestCommand {
    /// Working directory in the guest.
    #[arg(long)]
    pub(crate) cwd: Option<String>,
    /// Environment variable for the command. Not for secrets: other processes can read it here.
    #[arg(long, value_parser = parse_env, value_name = "K=V")]
    pub(crate) env: Vec<(String, String)>,
    /// Pass on this variable of the current environment and redact its value from the output.
    #[arg(long, value_name = "VAR")]
    pub(crate) secret_env_from_env: Vec<String>,
    /// Program and arguments.
    #[arg(last = true, required = true)]
    pub(crate) argv: Vec<String>,
}

#[derive(Debug, Args)]
pub(crate) struct ExecArgs {
    #[command(flatten)]
    pub(crate) on: OnLease,
    #[command(flatten)]
    pub(crate) command: GuestCommand,
    /// Stop the command after this time.
    #[arg(long, default_value = "600")]
    pub(crate) timeout_secs: NonZeroU64,
    #[arg(long, default_value = "headless", value_parser = parse_name::<ExecSession>, value_name = "headless|interactive")]
    pub(crate) session: ExecSession,
    /// Drop output beyond this size.
    #[arg(long, default_value_t = 1 << 20)]
    pub(crate) max_output_bytes: usize,
}

#[derive(Debug, Args)]
pub(crate) struct GuiLaunchArgs {
    #[command(flatten)]
    pub(crate) on: OnLease,
    #[command(flatten)]
    pub(crate) command: GuestCommand,
    /// Milliseconds to wait after the launch, to see whether the program fails.
    #[arg(long, default_value_t = 0)]
    pub(crate) wait_ms: u64,
}

#[derive(Debug, Args)]
pub(crate) struct ScreenshotArgs {
    #[command(flatten)]
    pub(crate) on: OnLease,
    /// File name without extension.
    #[arg(long)]
    pub(crate) name: String,
    /// Who captures it. `auto` asks the guest first.
    #[arg(long, default_value = "auto", value_parser = parse_name::<ScreenshotCaptureMode>, value_name = "auto|guest|host")]
    pub(crate) source: ScreenshotCaptureMode,
    /// Host file to write. Defaults to the artifact directory of the lease.
    #[arg(long)]
    pub(crate) output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct DiffArgs {
    #[command(flatten)]
    pub(crate) on: OnLease,
    /// Host directory to compare with.
    #[arg(long)]
    pub(crate) baseline: PathBuf,
    /// Guest directory.
    #[arg(long)]
    pub(crate) guest_dir: String,
    /// Host file to write. Defaults to the artifact directory of the lease.
    #[arg(long)]
    pub(crate) output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct DestroyArgs {
    #[command(flatten)]
    pub(crate) on: OnLease,
    /// Interrupt the command in progress, and delete a disk that was to be kept.
    #[arg(long)]
    pub(crate) force: bool,
}

/// Parses a value by the name it has in `gantry.daemon/v1`.
fn parse_name<T: DeserializeOwned>(raw: &str) -> Result<T, ValueError> {
    let name: StrDeserializer<'_, ValueError> = raw.into_deserializer();
    T::deserialize(name)
}

fn parse_display(raw: &str) -> Result<DisplaySpec, String> {
    if raw == "none" {
        return Ok(DisplaySpec::None);
    }
    let side = |text: &str| text.parse::<NonZeroU32>().ok().map(NonZeroU32::get);
    raw.split_once('x')
        .and_then(|(width, height)| Some((side(width)?, side(height)?)))
        .map(|(width, height)| DisplaySpec::VirtualConsole { width, height })
        .ok_or_else(|| "expected `none` or a size such as `1920x1080`".to_owned())
}

fn parse_env(raw: &str) -> Result<(String, String), String> {
    raw.split_once('=')
        .filter(|(key, _)| !key.is_empty())
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .ok_or_else(|| "expected K=V".to_owned())
}
