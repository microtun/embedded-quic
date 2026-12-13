//! SoftAP on the C3's internal 2.4 GHz radio, and the Embassy IPv4 stack.

use defmt::{info, unwrap};
use embassy_executor::Spawner;
use embassy_net::{Ipv4Address, Ipv4Cidr, Stack, StackResources, StaticConfigV4};
use embedded_quic_perf_common::dhcp;
use embedded_quic_perf_common::dhcp_task::dhcp_server_task;
use embedded_quic_perf_esp32::settings;
use esp_hal::peripherals::WIFI;
use esp_radio::wifi::ap::AccessPointConfig;
use esp_radio::wifi::{
    self, AuthenticationMethod, Config, ControllerConfig, Interface, WifiController,
};
use static_cell::StaticCell;

type Device = Interface<'static>;

#[embassy_executor::task]
async fn net_task(mut runner: embassy_net::Runner<'static, Device>) -> ! {
    runner.run().await
}

/// Keep the controller alive for the entire life of the server; dropping it
/// stops the radio. Starting in AP mode (not AP+STA) enables the RF entropy
/// source, and allows exactly one associated station for our single lease.
pub fn start_ap(wifi: WIFI<'static>) -> (WifiController<'static>, Device) {
    let ap = AccessPointConfig::default()
        .with_ssid(settings::AP_SSID)
        .with_channel(settings::AP_CHANNEL)
        .with_max_connections(1)
        .with_auth_method(AuthenticationMethod::None);
    let config = ControllerConfig::default().with_initial_config(Config::AccessPoint(ap));
    let (controller, interfaces) = unwrap!(wifi::new(wifi, config));
    info!(
        "SoftAP '{=str}', channel {}, open, max one station",
        settings::AP_SSID,
        settings::AP_CHANNEL
    );
    (controller, interfaces.access_point)
}

pub async fn start_stack(spawner: Spawner, device: Device, seed: u64) -> Stack<'static> {
    let [a, b, c, d] = dhcp::SERVER_IP;
    let config = embassy_net::Config::ipv4_static(StaticConfigV4 {
        address: Ipv4Cidr::new(Ipv4Address::new(a, b, c, d), dhcp::PREFIX),
        gateway: None,
        dns_servers: Default::default(),
    });
    static RESOURCES: StaticCell<StackResources<3>> = StaticCell::new();
    let (stack, runner) =
        embassy_net::new(device, config, RESOURCES.init(StackResources::new()), seed);
    spawner.spawn(unwrap!(net_task(runner)));
    // DHCP and QUIC have independent UDP sockets. Bind the DHCP listener
    // before waiting for any client to associate.
    spawner.spawn(unwrap!(dhcp_server_task(stack)));
    stack.wait_link_up().await;
    stack.wait_config_up().await;
    stack
}
