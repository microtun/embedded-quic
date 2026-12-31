//! Board-independent half of the benchmark firmware: the
//! `embedded-quic-perf/1` protocol, the server's benchmark state machine and
//! the DHCP responder build for the host, so `cargo test` checks them without
//! a board. The Embassy tasks and defmt reporting on top build only for
//! bare-metal targets.
//!
//! Nothing here depends on a board's build-time settings: the firmware
//! crates pass them in.

#![no_std]

pub mod config;
pub mod datagram;
pub mod dhcp;
pub mod protocol;
pub mod session;

#[cfg(target_os = "none")]
pub mod dhcp_task;
#[cfg(target_os = "none")]
pub mod report;
#[cfg(target_os = "none")]
pub mod server;
