//! This board's build-time settings and the QUIC capacities that follow from
//! them. Target-independent, so it also builds for the host. The protocol and
//! server are in `embedded-quic-perf-common`.

#![no_std]

use embedded_quic::Connection;
use embedded_quic_perf_common::config::stream_slots;

pub use settings::{DATAGRAM_BUFFER, MAX_PARALLEL, PACKETS, UDP_RX, UDP_TX, WINDOW};

/// Compile-time settings, from `EQP_*` environment variables at build time.
pub mod settings {
    include!(concat!(env!("OUT_DIR"), "/settings.rs"));
}

/// Stream slots for `MAX_PARALLEL` data streams.
pub const SLOTS: usize = stream_slots(MAX_PARALLEL);

/// The QUIC connection, at this build's capacities.
pub type Conn<'a> = Connection<'a, SLOTS, WINDOW, PACKETS, DATAGRAM_BUFFER>;
