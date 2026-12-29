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
//! - **Exec** reports the exit of the program it started. A child that redirects
//!   its output can outlive it, and a child that calls `setsid` also survives a
//!   timeout, cancel or disconnect. Only disposing of the VM ends those. A
//!   timeout or cancel that comes before both output pipes close reports
//!   `truncated`.
//! - **Interactive exec** needs a graphical session and is otherwise unsupported.
//! - **GUI launch** replies after `wait_ms`, or sooner if the program fails.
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
#[cfg(windows)]
pub mod windows_desktop;
#[cfg(windows)]
pub mod windows_service;
