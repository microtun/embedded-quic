//! This board's build-time settings and the QUIC capacities that follow from
//! them. Target-independent, so `cargo test --lib --target <host triple>`
//! checks it without a board. The protocol and server are in
//! `embedded-quic-perf-common`.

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

/// Additional ordinary SRAM reserved in the shared esp-alloc heap for QUIC.
/// Every stream slot and the datagram queue have send and receive buffers.
/// Allow 160 bytes per recovery slot
/// for the sent-packet record, ACK history and scratch, plus the boxed
/// connection itself. CRYPTO buffers, bounded-vector growth, ML-KEM and
/// allocator overhead also use the shared heap and need spare headroom.
/// This is a sizing estimate, not a runtime high-water measurement.
pub const QUIC_HEAP_SIZE: usize = 2 * SLOTS * WINDOW
    + 2 * DATAGRAM_BUFFER
    + 160 * PACKETS
    + core::mem::size_of::<Conn<'static>>();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_buffers_are_heap_backed() {
        // This size must be independent of the stream and recovery capacities
        // when the firmware is built with embedded-quic/alloc.
        type Larger = embedded_quic::Connection<'static, SLOTS, { WINDOW * 2 }, { PACKETS * 2 }, { DATAGRAM_BUFFER * 2 }>;
        let conn = Conn::new_boxed();
        assert_eq!(
            core::mem::size_of_val(&*conn),
            core::mem::size_of::<Larger>()
        );
    }
}
