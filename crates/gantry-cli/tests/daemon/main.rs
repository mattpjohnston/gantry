#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
//! Drives the real `gantry` program against a real daemon and guest agent. Only the VMM is a
//! stand-in.

mod leases;
mod plan;
mod runs;
mod serve;
mod support;
mod vm;
