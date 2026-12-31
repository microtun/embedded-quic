//! Address discovery (draft-ietf-quic-address-discovery-01).

mod common;
use common::*;
use embedded_quic::*;
use std::net::SocketAddr;

type Server = Endpoint<'static, SocketAddr, ArrayStore<'static, SocketAddr, 1, 4, 2048>, 4, 2048>;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

struct Net {
    client: Box<Conn>,
    server: Box<Server>,
    now: Instant,
    /// The client's address as the server sees it.
    source: SocketAddr,
    drop: Box<dyn FnMut(bool) -> bool>,
    events: Vec<Event>,
    server_events: Vec<Event>,
}

const SERVER: &str = "198.51.100.1:443";

impl Net {
    fn new(client: AddressDiscovery, server: AddressDiscovery) -> Self {
        let alpn: &'static [&'static [u8]] = leak([b"observe".as_slice()]);
        let mut client_cfg = Config::new(alpn);
        client_cfg.peer_auth = PeerAuth::InsecureAcceptAnyServer;
        client_cfg.address_discovery = client;
        let mut server_cfg = Config::new(alpn);
        server_cfg.identity = Some(identity());
        server_cfg.address_discovery = server;
        let now = Instant::from_millis(1000);
        let mut client = Box::new(Conn::new());
        client.connect(leak(client_cfg), now, rng).unwrap();
        let mut server = Box::new(Server::new(leak(server_cfg), ArrayStore::new()));
        server.observe_addresses(|a| Some(*a));
        Self {
            client,
            server,
            now,
            source: addr("192.0.2.1:1000"),
            drop: Box::new(|_| false),
            events: Vec::new(),
            server_events: Vec::new(),
        }
    }

    fn run(&mut self, ms: u64) {
        let mut buf = [0; 1500];
        for _ in 0..ms.div_ceil(10) {
            loop {
                let mut moved = false;
                while let Some((_, n)) = self.client.poll_transmit(self.now, &mut buf) {
                    moved = true;
                    if !(self.drop)(true) {
                        let data = &mut buf[..n];
                        self.server.handle_datagram(
                            self.now,
                            self.source,
                            data,
                            &mut [0; 1500],
                            rng,
                        );
                    }
                }
                while let Some((to, n)) = self.server.poll_transmit(self.now, &mut buf) {
                    moved = true;
                    if to == self.source && !(self.drop)(false) {
                        let path = self.client.active_path();
                        self.client.handle_datagram_from(
                            self.now,
                            path,
                            addr(SERVER),
                            &mut buf[..n],
                        );
                    }
                }
                if !moved {
                    break;
                }
            }
            self.now = self.now.add_us(10_000);
            self.client.handle_timeout(self.now);
            self.server.handle_timeout(self.now);
            self.events
                .extend(std::iter::from_fn(|| self.client.poll_event()));
            self.server_events
                .extend(std::iter::from_fn(|| self.server.poll_event()).map(|(_, e)| e));
        }
        assert_eq!(self.client.close_reason(), None);
    }

    fn observed(events: &mut Vec<Event>) -> Vec<(PathId, SocketAddr)> {
        std::mem::take(events)
            .into_iter()
            .filter_map(|e| match e {
                Event::ObservedAddress { path, address } => Some((path, address)),
                _ => None,
            })
            .collect()
    }
}

#[test]
fn only_provided_when_offered_and_requested() {
    use AddressDiscovery::{Both, Disabled, Provide, Receive};
    for client in [Disabled, Provide, Receive, Both] {
        for server in [Disabled, Provide, Receive, Both] {
            let mut net = Net::new(client, server);
            net.run(500);
            let gives = |a| matches!(a, Provide | Both);
            let wants = |a| matches!(a, Receive | Both);
            let source = (PathId::INITIAL, net.source);
            let expect = |yes: bool, a| if yes { vec![a] } else { vec![] };
            assert_eq!(
                Net::observed(&mut net.events),
                expect(wants(client) && gives(server), source),
                "{client:?} {server:?}"
            );
            // A server learns its own address the same way.
            assert_eq!(
                Net::observed(&mut net.server_events),
                expect(
                    wants(server) && gives(client),
                    (PathId::INITIAL, addr(SERVER))
                ),
                "{client:?} {server:?}"
            );
        }
    }
}

#[test]
fn lost_reports_are_repeated() {
    let mut net = Net::new(AddressDiscovery::Receive, AddressDiscovery::Provide);
    let mut n = 0;
    net.drop = Box::new(move |_| {
        n += 1;
        n % 2 == 0
    });
    net.run(9000);
    assert!(net.client.is_handshake_confirmed());
    let expected = [(PathId::INITIAL, net.source)];
    assert_eq!(Net::observed(&mut net.events), expected);
}

#[test]
fn nat_rebinding_and_migration() {
    let mut net = Net::new(AddressDiscovery::Receive, AddressDiscovery::Provide);
    net.run(500);
    Net::observed(&mut net.events);

    // The NAT forgets its binding. As usual the server only notices once it
    // hears from the client. A dual-stack socket reports this address.
    net.source = addr("[::ffff:192.0.2.1]:2000");
    let id = net.client.open_bidi().unwrap();
    net.client.stream_write(id, b"x", false).unwrap();
    net.run(5000);
    let seen = addr("192.0.2.1:2000");
    assert_eq!(
        Net::observed(&mut net.events),
        [(PathId::INITIAL, seen)],
        "one event for reports on the probe and after it"
    );
    assert_eq!(net.client.observed_address(PathId::INITIAL), Some(seen));

    net.client.migrate(net.now, PathId(5)).unwrap();
    net.source = addr("[2001:db8::5]:3000");
    net.run(5000);
    assert_eq!(
        Net::observed(&mut net.events),
        [(PathId(5), addr("[2001:db8::5]:3000"))]
    );
}

/// Without an [`Endpoint`], a caller with only one `PathId` in use can still
/// say when the address changes.
#[test]
fn changed_address_on_the_same_path() {
    let alpn: &'static [&'static [u8]] = leak([b"observe".as_slice()]);
    let mut client_cfg = Config::new(alpn);
    client_cfg.peer_auth = PeerAuth::InsecureAcceptAnyServer;
    client_cfg.address_discovery = AddressDiscovery::Receive;
    let mut server_cfg = Config::new(alpn);
    server_cfg.identity = Some(identity());
    server_cfg.address_discovery = AddressDiscovery::Provide;
    let mut pair = Pair::new(leak(client_cfg), leak(server_cfg));
    pair.run_until(5000, |p| {
        p.client.is_handshake_confirmed() && p.server.is_handshake_confirmed()
    });
    // `handle_datagram` gives no address, so there is nothing to report.
    pair.run_until(5000, |p| !p.step());
    assert_eq!(pair.client.observed_address(PathId::INITIAL), None);

    let id = pair.client.open_uni();
    assert!(id.is_err(), "no uni streams by default");
    let id = pair.client.open_bidi().unwrap();
    let mut old = None;
    for port in [1, 2] {
        let from = SocketAddr::new(addr("192.0.2.1:1").ip(), port);
        // Let pacing credit build up.
        pair.now = pair.now.add_us(1_000_000);
        pair.client.handle_timeout(pair.now);
        pair.server.handle_timeout(pair.now);
        pair.client.stream_write(id, b"x", false).unwrap();
        let mut buf = [0; 1500];
        let (path, n) = pair.client.poll_transmit(pair.now, &mut buf).unwrap();
        let copy = buf;
        pair.server
            .handle_datagram_from(pair.now, path, from, &mut buf[..n]);
        if let Some((mut old, n)) = old.replace((copy, n)) {
            // A replay from elsewhere changes nothing.
            let spoofed = addr("203.0.113.1:1");
            pair.server
                .handle_datagram_from(pair.now, path, spoofed, &mut old[..n]);
        }
        pair.run_until(5000, |p| {
            p.client.observed_address(PathId::INITIAL) == Some(from)
        });
    }
}
