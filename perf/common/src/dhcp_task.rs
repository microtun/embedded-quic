//! A minimal DHCP server over Embassy UDP, shared by the two boards.

use crate::dhcp;
use defmt::{info, unwrap};
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net::{IpEndpoint, Ipv4Address, Stack};
use static_cell::ConstStaticCell;

/// A dedicated UDP socket; independent of the QUIC test and its buffers.
#[embassy_executor::task]
pub async fn dhcp_server_task(stack: Stack<'static>) {
    static RX_META: ConstStaticCell<[PacketMetadata; 2]> =
        ConstStaticCell::new([PacketMetadata::EMPTY; 2]);
    static TX_META: ConstStaticCell<[PacketMetadata; 1]> =
        ConstStaticCell::new([PacketMetadata::EMPTY; 1]);
    static RX: ConstStaticCell<[u8; 1500]> = ConstStaticCell::new([0; 1500]);
    static TX: ConstStaticCell<[u8; dhcp::REPLY_CAPACITY]> =
        ConstStaticCell::new([0; dhcp::REPLY_CAPACITY]);
    let mut socket = UdpSocket::new(stack, RX_META.take(), RX.take(), TX_META.take(), TX.take());
    unwrap!(socket.bind(67));
    let mut response = [0; dhcp::REPLY_CAPACITY];
    let [a, b, c, d] = dhcp::CLIENT_IP;
    info!(
        "DHCP server listening on UDP 67; client address {}",
        Ipv4Address::new(a, b, c, d)
    );
    loop {
        // Parse directly from the socket's receive buffer to save RAM.
        let reply = socket
            .recv_from_with(|request, meta| {
                if meta.endpoint.port == 68 {
                    dhcp::respond(request, &mut response)
                } else {
                    None
                }
            })
            .await;
        let Some(reply) = reply else {
            continue;
        };
        let [a, b, c, d] = reply.destination;
        let destination = IpEndpoint::new(Ipv4Address::new(a, b, c, d).into(), 68);
        if socket
            .send_to(&response[..reply.len], destination)
            .await
            .is_ok()
        {
            match reply.kind {
                dhcp::Kind::Offer => info!("DHCP OFFER"),
                dhcp::Kind::Ack => info!("DHCP ACK"),
                dhcp::Kind::Nak => info!("DHCP NAK"),
            }
        }
    }
}
