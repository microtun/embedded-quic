//! Buffers, the instruction cache and stack accounting.
//!
//! The memory map is embassy-stm32's (`memory-x` feature): everything lives
//! in the 512 KiB of AXI SRAM, with the stack at the top. The D-cache stays
//! off, as in embassy's own H7 examples: the Ethernet DMA does no cache
//! maintenance, and the debugger reads defmt's RTT buffer behind the cache.

use core::sync::atomic::{AtomicBool, Ordering};

use cortex_m::peripheral::SCB;
use embassy_net::udp::PacketMetadata;
use embassy_stm32::eth::PacketQueue;
use embassy_stm32::peripherals::RNG;
use embassy_stm32::rng::Rng;
use embedded_quic_perf_common::config::DATAGRAM;
use embedded_quic_perf_common::server;
use embedded_quic_perf_stm32::{UDP_RX, UDP_TX};
use static_cell::ConstStaticCell;

/// Ethernet descriptor rings. Each buffer is a full frame.
pub const ETH_TX: usize = 6;
pub const ETH_RX: usize = 14;
static ETH_QUEUE: ConstStaticCell<PacketQueue<ETH_TX, ETH_RX>> =
    ConstStaticCell::new(PacketQueue::new());
static UDP_RX_META: ConstStaticCell<[PacketMetadata; UDP_RX]> =
    ConstStaticCell::new([PacketMetadata::EMPTY; UDP_RX]);
static UDP_RX_BUF: ConstStaticCell<[u8; UDP_RX * DATAGRAM]> =
    ConstStaticCell::new([0; UDP_RX * DATAGRAM]);
static UDP_TX_META: ConstStaticCell<[PacketMetadata; UDP_TX]> =
    ConstStaticCell::new([PacketMetadata::EMPTY; UDP_TX]);
static UDP_TX_BUF: ConstStaticCell<[u8; UDP_TX * DATAGRAM]> =
    ConstStaticCell::new([0; UDP_TX * DATAGRAM]);

// Symbols from cortex-m-rt's link.x: with the `paint-stack` feature it fills
// [_stack_end, _stack_start), all RAM above .uninit, at reset.
unsafe extern "C" {
    static _stack_start: u32;
    static _stack_end: u32;
}

/// The buffers the network side needs, each handed out once.
pub struct Buffers {
    pub eth: &'static mut PacketQueue<ETH_TX, ETH_RX>,
    pub udp_rx_meta: &'static mut [PacketMetadata],
    pub udp_rx: &'static mut [u8],
    pub udp_tx_meta: &'static mut [PacketMetadata],
    pub udp_tx: &'static mut [u8],
}

/// Turns on the instruction cache and hands out the buffers. Call once,
/// first thing in `main`.
pub fn init(scb: &mut SCB) -> Buffers {
    static DONE: AtomicBool = AtomicBool::new(false);
    assert!(
        !DONE.swap(true, Ordering::Relaxed),
        "board::init called twice"
    );
    // Code runs from flash, which the Ethernet DMA and the debugger never
    // write, so the I-cache needs no care.
    scb.enable_icache();
    Buffers {
        eth: ETH_QUEUE.take(),
        udp_rx_meta: UDP_RX_META.take(),
        udp_rx: UDP_RX_BUF.take(),
        udp_tx_meta: UDP_TX_META.take(),
        udp_tx: UDP_TX_BUF.take(),
    }
}

/// Deepest the stack has reached since reset, and the room it has.
pub fn stack_usage() -> (usize, usize) {
    let bottom = &raw const _stack_end as usize;
    let top = &raw const _stack_start as usize;
    let mut at = bottom;
    // SAFETY: the whole range is RAM the linker left free for the stack,
    // mapped and word-aligned.
    while at < top
        && unsafe { core::ptr::read_volatile(at as *const u32) } == cortex_m_rt::STACK_PAINT_VALUE
    {
        at += 4;
    }
    (top - at, top - bottom)
}

/// What the shared QUIC server uses of this board.
pub struct Board {
    rng: Rng<'static, RNG>,
}

impl Board {
    pub fn new(rng: Rng<'static, RNG>) -> Self {
        Self { rng }
    }
}

impl server::Board for Board {
    fn fill_random(&mut self, bytes: &mut [u8]) {
        self.rng.fill_bytes(bytes);
    }

    fn report_memory(&self) {
        let (used, size) = stack_usage();
        defmt::info!(
            "memory: stack high-water {} of {} KiB",
            used / 1024,
            size / 1024
        );
    }
}
