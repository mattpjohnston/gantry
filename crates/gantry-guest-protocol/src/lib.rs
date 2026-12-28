//! Gantry guest RPC v1. Control frames use stream zero and JSON RPC envelopes.
//! A start reply assigns a unique nonzero stream ID for the connection. The
//! agent sends subsequent `ExecExit` or `CopyDone` envelopes with the original
//! request ID. `StreamClose` from the host ends input. From the guest it
//! terminates a screenshot or TCP stream. For any active stream (exec, copy,
//! screenshot or TCP forward), `ErrorReply` on the original request ID is a
//! terminal reply and the host can cancel with `ExecCancel { stream_id }`.
#![forbid(unsafe_code)]

pub mod client;
pub mod frame;
pub mod messages;
pub mod transport;

pub use client::*;
pub use frame::*;
pub use messages::*;
pub use transport::*;
