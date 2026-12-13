//! Static QUIC socket buffers and board-specific entropy/memory reporting.

use embassy_net::udp::PacketMetadata;
use embedded_quic_perf_common::config::DATAGRAM;
use embedded_quic_perf_common::server;
use embedded_quic_perf_esp32::{UDP_RX, UDP_TX};
use esp_hal::rng::Rng;
use static_cell::ConstStaticCell;

static UDP_RX_META: ConstStaticCell<[PacketMetadata; UDP_RX]> =
    ConstStaticCell::new([PacketMetadata::EMPTY; UDP_RX]);
static UDP_RX_BUF: ConstStaticCell<[u8; UDP_RX * DATAGRAM]> =
    ConstStaticCell::new([0; UDP_RX * DATAGRAM]);
static UDP_TX_META: ConstStaticCell<[PacketMetadata; UDP_TX]> =
    ConstStaticCell::new([PacketMetadata::EMPTY; UDP_TX]);
static UDP_TX_BUF: ConstStaticCell<[u8; UDP_TX * DATAGRAM]> =
    ConstStaticCell::new([0; UDP_TX * DATAGRAM]);

pub struct Buffers {
    pub rx_meta: &'static mut [PacketMetadata],
    pub rx: &'static mut [u8],
    pub tx_meta: &'static mut [PacketMetadata],
    pub tx: &'static mut [u8],
}

pub fn buffers() -> Buffers {
    Buffers {
        rx_meta: UDP_RX_META.take(),
        rx: UDP_RX_BUF.take(),
        tx_meta: UDP_TX_META.take(),
        tx: UDP_TX_BUF.take(),
    }
}

// The same linker symbols used by the build-time stack-room assertion.
unsafe extern "C" {
    static _stack_start_cpu0: u8;
    static _stack_end_cpu0: u8;
}

/// What the shared QUIC server uses of this board.
pub struct Board {
    rng: Rng,
}

impl Board {
    pub fn new() -> Self {
        Self { rng: Rng::new() }
    }
}

impl server::Board for Board {
    /// The RF subsystem must remain enabled before and while entropy is read.
    fn fill_random(&mut self, bytes: &mut [u8]) {
        self.rng.read(bytes);
    }

    fn report_memory(&self) {
        let stack_bytes =
            (&raw const _stack_start_cpu0 as usize) - (&raw const _stack_end_cpu0 as usize);
        defmt::info!(
            "memory: heap used {} KiB, free {} KiB, main stack reserved {} KiB (high-water not measured)",
            esp_alloc::HEAP.used() / 1024,
            esp_alloc::HEAP.free() / 1024,
            stack_bytes / 1024
        );
    }
}

/// The RTOS schedules Wi-Fi threads as well as the Embassy executor. Time
/// outside the executor is not necessarily idle, so don't invent CPU stats.
pub fn busy_us() -> Option<u64> {
    None
}
