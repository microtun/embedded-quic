//! embedded-quic-perf server for the NUCLEO-H753ZI.
//!
//! Brings up the clocks, caches and Ethernet, then serves the host
//! `embedded-quic-perf client` one test at a time on UDP port 5201.

#![no_std]
#![no_main]

mod board;
mod cpu;
mod net;

use defmt::{info, unwrap};
use defmt_rtt as _;
use embassy_executor::Spawner;
use embassy_net::udp::UdpSocket;
use embassy_stm32::rng::Rng;
use embedded_quic::{Config, Identity};
use embedded_quic_perf_common::config::{DATAGRAM, server_config};
use embedded_quic_perf_common::protocol::{PATTERN_TABLE_LEN, Pattern, pattern_table};
use embedded_quic_perf_common::report;
use embedded_quic_perf_common::server::Server;
use embedded_quic_perf_common::session::Session;
use embedded_quic_perf_stm32::{
    Conn, DATAGRAM_BUFFER, MAX_PARALLEL, PACKETS, SLOTS, UDP_RX, UDP_TX, WINDOW, settings,
};
use panic_probe as _;
use static_cell::{ConstStaticCell, StaticCell};

use crate::board::{Board, Buffers};
use crate::net::{EthPins, Irqs};

/// The connection, reused for every test. Without `alloc` its stream
/// buffers are inline, so it is large; it lives in `.data`, not the stack.
static CONN: ConstStaticCell<Conn<'static>> = ConstStaticCell::new(Conn::new());
/// Same immutable flash-backed benchmark pattern as the ESP32-C3.
static PATTERN: [u8; PATTERN_TABLE_LEN] = pattern_table();

fn clocks() -> embassy_stm32::Config {
    use embassy_stm32::rcc::*;
    let mut config = embassy_stm32::Config::default();
    // HSI is always present; the Ethernet clock comes from the PHY anyway.
    config.rcc.hsi = Some(HSIPrescaler::DIV1); // 64 MHz
    config.rcc.csi = true;
    config.rcc.hsi48 = Some(Hsi48Config {
        sync_from_usb: false,
    });
    config.rcc.mux.rngsel = mux::Rngsel::HSI48; // RNG kernel clock
    config.rcc.pll1 = Some(Pll {
        source: PllSource::HSI,
        prediv: PllPreDiv::DIV4, // 16 MHz
        mul: if settings::CPU_MHZ == 480 {
            PllMul::MUL60
        } else {
            PllMul::MUL50
        },
        divp: Some(PllDiv::DIV2), // 480 or 400 MHz
        divq: None,
        divr: None,
    });
    config.rcc.sys = Sysclk::PLL1_P;
    config.rcc.ahb_pre = AHBPrescaler::DIV2;
    config.rcc.apb1_pre = APBPrescaler::DIV2;
    config.rcc.apb2_pre = APBPrescaler::DIV2;
    config.rcc.apb3_pre = APBPrescaler::DIV2;
    config.rcc.apb4_pre = APBPrescaler::DIV2;
    config.rcc.voltage_scale = if settings::CPU_MHZ == 480 {
        VoltageScale::Scale0
    } else {
        VoltageScale::Scale1
    };
    config
}

#[cortex_m_rt::entry]
fn main() -> ! {
    let mut cp = unwrap!(cortex_m::Peripherals::take());
    let buffers = board::init(&mut cp.SCB);
    let p = embassy_stm32::init(clocks());
    info!(
        "embedded-quic perf server | NUCLEO-H753ZI @ {} MHz | {=str} | S={} B={} P={} D={} | max {} stream(s)",
        settings::CPU_MHZ,
        if settings::CUBIC { "Cubic" } else { "NewReno" },
        SLOTS,
        WINDOW,
        PACKETS,
        DATAGRAM_BUFFER,
        MAX_PARALLEL
    );
    info!(
        "UDP queues: RX={} TX={} datagrams | max payload={} B | connection={} B",
        UDP_RX,
        UDP_TX,
        DATAGRAM,
        core::mem::size_of::<Conn<'static>>()
    );

    let rng = Rng::new(p.RNG, Irqs);
    let pins = EthPins {
        eth: p.ETH,
        sma: p.ETH_SMA,
        ref_clk: p.PA1,
        mdio: p.PA2,
        crs_dv: p.PA7,
        mdc: p.PC1,
        rxd0: p.PC4,
        rxd1: p.PC5,
        tx_en: p.PG11,
        txd0: p.PG13,
        txd1: p.PB13,
    };
    cpu::run(move |spawner| spawner.spawn(unwrap!(start(spawner, pins, rng, buffers))))
}

#[embassy_executor::task]
async fn start(
    spawner: Spawner,
    pins: EthPins,
    mut rng: Rng<'static, embassy_stm32::peripherals::RNG>,
    buffers: Buffers,
) {
    let Buffers {
        eth,
        udp_rx_meta,
        udp_rx,
        udp_tx_meta,
        udp_tx,
    } = buffers;

    // The server's key: ECDSA P-384, embedded-quic's default and what the
    // host tool accepts with its default features.
    static IDENTITY: StaticCell<Identity> = StaticCell::new();
    static CONFIG: StaticCell<Config<'static>> = StaticCell::new();
    let identity = match settings::IDENTITY_KEY {
        Some(secret) => Identity::from_p384_secret(&secret)
            .unwrap_or_else(|| defmt::panic!("EQP_IDENTITY_KEY is not a valid P-384 private key")),
        // Retry the negligible chance of a scalar outside 1..n.
        None => loop {
            let mut secret = [0; 48];
            rng.fill_bytes(&mut secret);
            if let Some(identity) = Identity::from_p384_secret(&secret) {
                break identity;
            }
        },
    };
    let identity: &'static Identity = IDENTITY.init(identity);
    let config = CONFIG.init(server_config(identity, MAX_PARALLEL, settings::CUBIC));
    let pin = identity.spki_sha256();

    let mut net_seed = [0; 8];
    rng.fill_bytes(&mut net_seed);
    let stack = net::start(spawner, pins, eth, u64::from_le_bytes(net_seed)).await;

    let mut socket = UdpSocket::new(stack, udp_rx_meta, udp_rx, udp_tx_meta, udp_tx);
    unwrap!(socket.bind(settings::PORT));
    let address = stack.config_v4().map(|c| c.address.address());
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
    if let Some(ip) = address {
        info!(
            "run (repo root): cargo run --locked --release --manifest-path perf/Cargo.toml -- client {}:{} --pin {}",
            ip,
            settings::PORT,
            report::Hex(&pin)
        );
    }

    let server = Server {
        board: Board::new(rng),
        socket,
        conn: CONN.take(),
        config,
        session: Session::new(Pattern::from_table(&PATTERN), MAX_PARALLEL, cpu::busy_us),
        interval_us: settings::INTERVAL_MS * 1000,
        rx: [0; DATAGRAM],
        tx: [0; DATAGRAM],
    };
    spawner.spawn(unwrap!(server_task(server)));
}

/// The benchmark server, with this board's capacities filled in.
#[embassy_executor::task]
async fn server_task(mut server: Server<Board, SLOTS, WINDOW, PACKETS, DATAGRAM_BUFFER>) -> ! {
    server.run().await
}
