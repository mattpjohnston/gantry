#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
//! Drives the real server, client, lease store and guest agent. Only the VMM is a stand-in.

mod leases;
mod plan;
mod recovery;
mod runs;
mod socket;
mod support;
mod templates;
