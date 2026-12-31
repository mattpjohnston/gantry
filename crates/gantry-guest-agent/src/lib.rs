//! Guest side of the Gantry RPC protocol.
//!
//! Behaviour a host cannot infer from the wire types:
//!
//! - **Copy in** is all or nothing. The archive is spooled and checked first. A
//!   failed or cancelled copy removes everything it created and leaves existing
//!   entries alone. It accepts files and directories, never replaces an entry,
//!   and does not restore modification times or directory modes. It creates at
//!   most 10,000 entries, counting parent directories the archive only implies
//!   and any missing part of the destination path.
//! - **Copy out** contains regular files and directories with their permission
//!   bits and modification times in whole seconds. Symlinks, sockets, FIFOs and
//!   devices are left out without an error. Owners are not recorded.
//! - **Exec** reports the exit of the program it started after both output pipes
//!   close. A timeout or cancel before then reports `truncated`. On Windows each
//!   exec has its own job. Closing it on completion, timeout, cancellation or
//!   host disconnect terminates all remaining descendants. On Linux a child
//!   that redirects its output can outlive the exec. A child that leaves the
//!   process group with `setsid` can also survive timeout, cancel or disconnect.
//! - **Interactive exec** needs a graphical session on Linux. With a desktop
//!   broker, the Windows service rejects `ExecSession::Interactive` even at
//!   `DesktopReady`. Use `GuiLaunch` to start a visible program.
//! - **GUI launch** replies after `wait_ms`, or sooner if the program fails.
//!   Linux GUI programs can outlive the host session. Windows GUI programs run
//!   in the desktop helper's job and terminate on host disconnect or the next
//!   session's initial `Ping` (request ID 1).
//! - **TCP forward** closes both directions together. If the guest service closes
//!   first, the stream stays open until the host closes or sends nothing for
//!   half a second. If that service also accepts no bytes for half a second
//!   while some are waiting, the stream ends with an error.

#![forbid(unsafe_code)]

mod archive;
mod exec;
mod resync;
mod server;

pub use resync::PARTIAL_FRAME_TIMEOUT;
pub use server::{AgentServer, ShutdownHook};

pub mod session_broker;
pub mod windows_command;
#[cfg(windows)]
pub mod windows_desktop;
#[cfg(windows)]
pub mod windows_service;
