//! ESP32-C3 benchmark firmware: SoftAP, DHCP, and the shared QUIC perf server.

#![no_std]
#![no_main]

extern crate alloc;

mod board;
mod net;

use alloc::boxed::Box;
use defmt::{info, unwrap};
use embassy_executor::Spawner;
use embassy_net::udp::UdpSocket;
use embedded_quic::{Config, Identity};
use embedded_quic_perf_common::config::{DATAGRAM, server_config};
use embedded_quic_perf_common::protocol::{PATTERN_TABLE_LEN, Pattern, pattern_table};
use embedded_quic_perf_common::report;
use embedded_quic_perf_common::server::{Board as _, Server};
use embedded_quic_perf_common::session::Session;
use embedded_quic_perf_esp32::{
    Conn, DATAGRAM_BUFFER, MAX_PARALLEL, PACKETS, QUIC_HEAP_SIZE, SLOTS, UDP_RX, UDP_TX, WINDOW, settings,
};
use esp_backtrace as _;
use esp_hal::clock::CpuClock;
use esp_hal::interrupt::software::SoftwareInterruptControl;
use esp_hal::ram;
use esp_hal::timer::timg::TimerGroup;
use esp_println as _;
use static_cell::StaticCell;

use crate::board::Board;

esp_bootloader_esp_idf::esp_app_desc!();

/// Immutable, memory-mapped flash instead of ~68 KiB of scarce SRAM.
static PATTERN: [u8; PATTERN_TABLE_LEN] = pattern_table();

#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    let cpu_clock = if settings::CPU_MHZ == 80 {
        CpuClock::_80MHz
    } else {
        CpuClock::max()
    };
    let p = esp_hal::init(esp_hal::Config::default().with_cpu_clock(cpu_clock));

    // Wi-Fi, RTOS and QUIC share the same allocator. Reserve ordinary SRAM
    // for the configured QUIC capacities as well as radio/handshake headroom.
    // Socket buffers stay static.
    esp_alloc::heap_allocator!(#[ram(reclaimed)] size: 64 * 1024);
    esp_alloc::heap_allocator!(size: settings::WIFI_HEAP_SIZE + QUIC_HEAP_SIZE);
    let timg0 = TimerGroup::new(p.TIMG0);
    let sw_interrupt = SoftwareInterruptControl::new(p.SW_INTERRUPT);
    esp_rtos::start(timg0.timer0, sw_interrupt.software_interrupt0);

    info!(
        "embedded-quic perf server | ESP32-C3 @ {} MHz | {=str} | S={} B={} P={} D={} | max {} stream(s)",
        settings::CPU_MHZ,
        if settings::CUBIC { "Cubic" } else { "NewReno" },
        SLOTS,
        WINDOW,
        PACKETS,
        DATAGRAM_BUFFER,
        MAX_PARALLEL
    );
    info!(
        "UDP queues: RX={} TX={} datagrams | max payload={} B | boxed connection={} B (excluding buffers)",
        UDP_RX,
        UDP_TX,
        DATAGRAM,
        core::mem::size_of::<Conn<'static>>()
    );

    // The AP controller must be alive and the RF subsystem enabled before
    // reading the hardware RNG for key material.
    let (_controller, device) = net::start_ap(p.WIFI);
    let mut board = Board::new();
    let mut seed = [0; 8];
    board.fill_random(&mut seed);
    let stack = net::start_stack(spawner, device, u64::from_le_bytes(seed)).await;

    static IDENTITY: StaticCell<Identity> = StaticCell::new();
    static CONFIG: StaticCell<Config<'static>> = StaticCell::new();
    let identity = match settings::IDENTITY_KEY {
        Some(secret) => Identity::from_p384_secret(&secret)
            .unwrap_or_else(|| defmt::panic!("EQP_IDENTITY_KEY is not a valid P-384 private key")),
        None => loop {
            let mut secret = [0; 48];
            board.fill_random(&mut secret);
            if let Some(identity) = Identity::from_p384_secret(&secret) {
                break identity;
            }
        },
    };
    let identity: &'static Identity = IDENTITY.init(identity);
    let config = CONFIG.init(server_config(identity, MAX_PARALLEL, settings::CUBIC));
    let pin = identity.spki_sha256();

    // The task runs forever and the shared server takes a static mutable
    // reference. Allocate the connection once; accept() allocates its large
    // bounded buffers on demand and reuses them for subsequent clients.
    let conn = Box::leak(Conn::new_boxed());

    let buffers = board::buffers();
    let mut socket = UdpSocket::new(
        stack,
        buffers.rx_meta,
        buffers.rx,
        buffers.tx_meta,
        buffers.tx,
    );
    unwrap!(socket.bind(settings::PORT));

    let address = unwrap!(stack.config_v4()).address.address();
    info!(
        "listening on {}:{} ({=str} identity)",
        address,
        settings::PORT,
        if settings::IDENTITY_KEY.is_some() {
            "fixed"
        } else {
            "per-boot"
        }
    );
    info!("Server pin: {}", report::Hex(&pin));
    info!(
        "run (repo root): cargo run --locked --release --manifest-path perf/Cargo.toml -- client {}:{} --pin {}",
        address,
        settings::PORT,
        report::Hex(&pin)
    );
    info!(
        "heap reservations: reclaimed={} KiB, ordinary={} KiB (QUIC sizing estimate={} KiB)",
        64,
        (settings::WIFI_HEAP_SIZE + QUIC_HEAP_SIZE) / 1024,
        QUIC_HEAP_SIZE / 1024
    );
    board.report_memory();

    let server = Server {
        board,
        socket,
        conn,
        config,
        session: Session::new(Pattern::from_table(&PATTERN), MAX_PARALLEL, board::busy_us),
        interval_us: settings::INTERVAL_MS * 1000,
        rx: [0; DATAGRAM],
        tx: [0; DATAGRAM],
    };
    spawner.spawn(unwrap!(server_task(server)));
    // Never drop the controller; the network and benchmark tasks run forever.
    core::future::pending::<()>().await;
    unreachable!()
}

/// The benchmark server, with this board's capacities filled in.
#[embassy_executor::task]
async fn server_task(mut server: Server<Board, SLOTS, WINDOW, PACKETS, DATAGRAM_BUFFER>) -> ! {
    server.run().await
}
