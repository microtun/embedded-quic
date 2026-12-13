//! RMII Ethernet on the NUCLEO-H753ZI's LAN8742A, and the embassy-net stack.

use defmt::{info, unwrap};
use embassy_executor::Spawner;
use embassy_net::{Ipv4Address, Ipv4Cidr, Stack, StackResources, StaticConfigV4};
use embassy_stm32::eth::{Ethernet, GenericPhy, PacketQueue, Sma};
use embassy_stm32::peripherals::{ETH, ETH_SMA};
use embassy_stm32::{Peri, bind_interrupts, eth, peripherals, rng};
use embedded_quic_perf_common::dhcp_task::dhcp_server_task;
use embedded_quic_perf_common::{dhcp, report};
use embedded_quic_perf_stm32::settings;
use static_cell::StaticCell;

use crate::board::{ETH_RX, ETH_TX};

bind_interrupts!(pub struct Irqs {
    ETH => eth::InterruptHandler;
    HASH_RNG => rng::InterruptHandler<peripherals::RNG>;
});

type Device = Ethernet<'static, ETH, GenericPhy<Sma<'static, ETH_SMA>>>;

/// The Ethernet pins of the NUCLEO-H753ZI (MB1364), per UM2407.
pub struct EthPins {
    pub eth: Peri<'static, ETH>,
    pub sma: Peri<'static, ETH_SMA>,
    pub ref_clk: Peri<'static, peripherals::PA1>,
    pub mdio: Peri<'static, peripherals::PA2>,
    pub crs_dv: Peri<'static, peripherals::PA7>,
    pub mdc: Peri<'static, peripherals::PC1>,
    pub rxd0: Peri<'static, peripherals::PC4>,
    pub rxd1: Peri<'static, peripherals::PC5>,
    pub tx_en: Peri<'static, peripherals::PG11>,
    pub txd0: Peri<'static, peripherals::PG13>,
    pub txd1: Peri<'static, peripherals::PB13>,
}

#[embassy_executor::task]
async fn net_task(mut runner: embassy_net::Runner<'static, Device>) -> ! {
    runner.run().await
}

/// A locally administered unicast MAC address derived from the chip's
/// unique ID, so different boards have different MAC addresses.
pub fn mac_address() -> [u8; 6] {
    if let Some(mac) = settings::MAC {
        return mac;
    }
    // FNV-1a over the 96-bit UID.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in embassy_stm32::uid::uid() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    let b = h.to_be_bytes();
    [0x02, b[0], b[1], b[2], b[3], b[4]]
}

/// Starts the Ethernet driver and network stack, and waits for an address.
pub async fn start(
    spawner: Spawner,
    pins: EthPins,
    queue: &'static mut PacketQueue<ETH_TX, ETH_RX>,
    seed: u64,
) -> Stack<'static> {
    let mac = mac_address();
    let device = Ethernet::new(
        queue,
        pins.eth,
        Irqs,
        pins.ref_clk,
        pins.crs_dv,
        pins.rxd0,
        pins.rxd1,
        pins.txd0,
        pins.txd1,
        pins.tx_en,
        mac,
        pins.sma,
        pins.mdio,
        pins.mdc,
    );

    let [a, b, c, d] = dhcp::SERVER_IP;
    let config = embassy_net::Config::ipv4_static(StaticConfigV4 {
        address: Ipv4Cidr::new(Ipv4Address::new(a, b, c, d), dhcp::PREFIX),
        gateway: None,
        dns_servers: Default::default(),
    });

    // Room for the DHCP server and benchmark UDP sockets, plus one spare.
    static RESOURCES: StaticCell<StackResources<3>> = StaticCell::new();
    let (stack, runner) =
        embassy_net::new(device, config, RESOURCES.init(StackResources::new()), seed);
    spawner.spawn(unwrap!(net_task(runner)));

    info!("MAC {}, waiting for link", report::Hex(&mac));
    stack.wait_link_up().await;
    info!("link up");
    stack.wait_config_up().await;
    if let Some(cfg) = stack.config_v4() {
        info!("address {}", cfg.address);
    }
    spawner.spawn(unwrap!(dhcp_server_task(stack)));
    stack
}
