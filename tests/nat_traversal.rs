//! NAT traversal (draft-seemann-quic-nat-traversal-04) over a simulated
//! network: a relay that always works, and NATs that let a datagram in only
//! from an address that something was sent to before.

mod common;
use common::*;
use embedded_quic::*;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

/// Server's local socket and the client address it talks to.
type Peer = (u32, SocketAddr);
type Client<const M: usize, const H: usize> = Connection<'static, 4, 2048, 48, 0, M, H>;
type Server<const M: usize, const H: usize> = Endpoint<
    'static,
    Peer,
    ArrayStore<'static, Peer, 1, 4, 2048, 48, 0, M, H>,
    4,
    2048,
    48,
    0,
    M,
    H,
>;

const RELAY_DELAY: u64 = 30_000;
const DIRECT_DELAY: u64 = 10_000;
/// The server's socket for the relay, and the one behind its NAT.
const RELAY_BASE: u32 = 0;
const DIRECT_BASE: u32 = 1;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn relay() -> SocketAddr {
    addr("203.0.113.9:9")
}
fn client_public() -> SocketAddr {
    addr("192.0.2.1:1000")
}
fn server_public() -> SocketAddr {
    addr("198.51.100.1:2000")
}

struct Flying {
    to_server: bool,
    from: SocketAddr,
    to: SocketAddr,
    data: Vec<u8>,
}

struct Net<const M: usize, const HC: usize, const HS: usize> {
    client: Box<Client<M, HC>>,
    server: Box<Server<M, HS>>,
    handle: Option<ConnHandle>,
    now: Instant,
    flying: BTreeMap<(Instant, u64), Flying>,
    seq: u64,
    /// The client's network paths other than the relay, by server address.
    client_paths: Vec<SocketAddr>,
    /// (inside, outside) pairs that may come in.
    holes: BTreeSet<(SocketAddr, SocketAddr)>,
    /// The address that the server's direct datagrams come from.
    server_source: SocketAddr,
    direct_up: bool,
    /// Percentage of datagrams lost on either path, and the state of the
    /// generator that picks them.
    loss: u64,
    random: u64,
    /// Sizes of the server's direct datagrams, by destination.
    probes: BTreeMap<SocketAddr, Vec<usize>>,
    accept: bool,
    client_events: Vec<Event>,
    server_events: Vec<Event>,
}

impl<const M: usize, const HC: usize, const HS: usize> Net<M, HC, HS> {
    fn new(tweak: impl Fn(&mut Config<'static>)) -> Self {
        let alpn: &'static [&'static [u8]] = leak([b"punch".as_slice()]);
        let mut client_cfg = Config::new(alpn);
        client_cfg.peer_auth = PeerAuth::InsecureAcceptAnyServer;
        let mut server_cfg = Config::new(alpn);
        server_cfg.identity = Some(identity());
        tweak(&mut client_cfg);
        tweak(&mut server_cfg);
        let now = Instant::from_millis(1000);
        let mut client = Box::new(Client::new());
        client.connect(leak(client_cfg), now, rng).unwrap();
        let mut net = Self {
            client,
            server: Box::new(Endpoint::new(leak(server_cfg), ArrayStore::new())),
            handle: None,
            now,
            flying: BTreeMap::new(),
            seq: 0,
            client_paths: Vec::new(),
            holes: BTreeSet::new(),
            server_source: server_public(),
            direct_up: true,
            loss: 0,
            random: 1,
            probes: BTreeMap::new(),
            accept: true,
            client_events: Vec::new(),
            server_events: Vec::new(),
        };
        net.run_until("handshake", |n| {
            n.client.is_handshake_confirmed() && n.handle.is_some()
        });
        net.run_for(300);
        net
    }

    fn conn(&mut self) -> &mut Client<M, HS> {
        self.server.connection(self.handle.unwrap()).unwrap()
    }

    /// The client's path to `server`, which is path 0 for the relay.
    fn client_path(&mut self, server: SocketAddr) -> PathId {
        if server == relay() {
            return PathId::INITIAL;
        }
        let known = self.client_paths.iter().position(|a| *a == server);
        PathId(
            1 + known.unwrap_or_else(|| {
                self.client_paths.push(server);
                self.client_paths.len() - 1
            }) as u64,
        )
    }

    fn launch(&mut self, to_server: bool, from: SocketAddr, to: SocketAddr, data: &[u8]) {
        let relayed = from == relay() || to == relay();
        if !relayed {
            self.holes.insert((from, to));
        }
        self.seq += 1;
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        if self.random % 100 < self.loss {
            return;
        }
        let delay = if relayed { RELAY_DELAY } else { DIRECT_DELAY };
        let data = data.to_vec();
        self.flying.insert(
            (self.now.add_us(delay), self.seq),
            Flying {
                to_server,
                from,
                to,
                data,
            },
        );
    }

    fn step(&mut self, limit: Instant) {
        let mut buf = [0; 1500];
        while let Some(e) = self.client.poll_event() {
            self.client_events.push(e);
        }
        while let Some((h, e)) = self.server.poll_event() {
            if let Event::PunchRequested {
                id, client, base, ..
            } = e
                && self.accept
            {
                self.server
                    .accept_punch(self.now, h, id, (base, client))
                    .unwrap();
            }
            self.server_events.push(e);
        }
        while let Some((path, n)) = self.client.poll_transmit(self.now, &mut buf) {
            if path == PathId::INITIAL {
                self.launch(true, relay(), relay(), &buf[..n]);
            } else {
                let to = self.client_paths[path.0 as usize - 1];
                self.launch(true, client_public(), to, &buf[..n]);
            }
        }
        while let Some(((base, to), n)) = self.server.poll_transmit(self.now, &mut buf) {
            if base == RELAY_BASE {
                assert_eq!(to, relay());
                self.launch(false, relay(), relay(), &buf[..n]);
            } else {
                assert_ne!(to, relay());
                self.probes.entry(to).or_default().push(n);
                self.launch(false, self.server_source, to, &buf[..n]);
            }
        }
        let next = [
            self.flying.keys().next().map(|k| k.0),
            self.client.poll_timeout(),
            self.server.poll_timeout(),
        ];
        let next = next.into_iter().flatten().min().unwrap_or(limit).min(limit);
        assert!(next >= self.now || self.flying.is_empty(), "stale timer");
        self.now = next.max(self.now.add_us(1));
        while let Some(e) = self.flying.first_entry().filter(|e| e.key().0 <= self.now) {
            let mut f = e.remove();
            let relayed = f.from == relay();
            if !relayed && !(self.direct_up && self.holes.contains(&(f.to, f.from))) {
                continue;
            }
            if f.to_server {
                let base = if relayed { RELAY_BASE } else { DIRECT_BASE };
                let mut reply = [0; 1500];
                let r = self.server.handle_datagram(
                    self.now,
                    (base, f.from),
                    &mut f.data,
                    &mut reply,
                    rng,
                );
                if let Handled::Accepted(h) = r {
                    self.handle = Some(h);
                }
            } else {
                let path = self.client_path(f.from);
                self.client.handle_datagram(self.now, path, &mut f.data);
            }
        }
        self.client.handle_timeout(self.now);
        self.server.handle_timeout(self.now);
    }

    fn run_for(&mut self, ms: u64) {
        let end = self.now.add_us(ms * 1000);
        while self.now < end {
            self.step(end);
        }
    }

    fn run_until(&mut self, what: &str, mut done: impl FnMut(&mut Self) -> bool) -> u64 {
        let start = self.now;
        while !done(self) {
            assert!(
                self.now.since(start) < 20_000_000,
                "{what}: timed out\nclient {:?} {:?}\nserver {:?}",
                self.client.close_reason(),
                self.client_events,
                self.server_events
            );
            self.step(self.now.add_us(1_000_000));
        }
        self.now.since(start) / 1000
    }

    fn assert_alive(&mut self) {
        assert_eq!(self.client.close_reason(), None);
        assert_eq!(self.conn().close_reason(), None);
    }

    fn advertise(&mut self, addresses: &[SocketAddr]) {
        let list: Vec<_> = addresses.iter().map(|&a| entry(a, DIRECT_BASE)).collect();
        self.conn().advertise_addresses(&list, &[]).unwrap();
        self.run_until("advertisement", |n| {
            n.client
                .server_addresses()
                .map(|a| a.address)
                .eq(addresses.iter().copied())
        });
    }

    fn punch(&mut self, local: SocketAddr) -> u64 {
        let server = self.client.server_addresses().next().unwrap();
        let path = self.client_path(server.address);
        self.client.punch(self.now, path, local, &server).unwrap()
    }

    fn client_got(&self, e: Event) -> bool {
        self.client_events.contains(&e)
    }
    fn server_got(&self, e: Event) -> bool {
        self.server_events.contains(&e)
    }

    /// Both sides report these results of attempt `id`, once each.
    fn results(&mut self, id: u64, client: PunchStatus, server: PunchStatus) -> u64 {
        let took = self.run_until("results", |n| {
            n.client_got(Event::PunchDone { id, status: client })
                && n.client_got(Event::PunchPeerDone { id, status: server })
                && n.server_got(Event::PunchPeerDone { id, status: client })
        });
        for events in [&self.client_events, &self.server_events] {
            let own = |e: &&Event| matches!(e, Event::PunchDone { id: i, .. } if *i == id);
            let peer = |e: &&Event| matches!(e, Event::PunchPeerDone { id: i, .. } if *i == id);
            assert!(events.iter().filter(own).count() <= 1);
            assert_eq!(events.iter().filter(peer).count(), 1);
        }
        self.assert_alive();
        took
    }

    /// A stream's data arrives both ways.
    fn echo(&mut self) {
        let id = self.client.open_bidi().unwrap();
        self.client.stream_write(id, b"ping", true).unwrap();
        let mut buf = [0; 16];
        self.run_until("request", |n| {
            n.conn().stream_read(id, &mut buf) == Ok((4, true))
        });
        self.conn().stream_write(id, b"pong", true).unwrap();
        self.run_until("response", |n| {
            n.client.stream_read(id, &mut buf) == Ok((4, true))
        });
        assert_eq!(&buf[..4], b"pong");
        self.run_for(500);
        self.assert_alive();
    }
}

fn entry(address: SocketAddr, base: u32) -> AlternativeAddress {
    AlternativeAddress {
        address,
        priority: 0,
        base,
    }
}

use PunchStatus::{Failed, Rejected, StaleAdvertisement, Succeeded};

#[test]
fn punches_through_two_nats_and_migrates() {
    let mut net = Net::<0, 4, 4>::new(|_| {});
    assert!(net.client.is_nat_traversal() && net.conn().is_nat_traversal());
    assert!(net.client_got(Event::PunchAvailable));
    assert_eq!(net.client.available_punches(), 4);
    net.advertise(&[server_public()]);
    net.run_for(1);
    assert!(net.client_got(Event::ServerAddresses));

    let id = net.punch(client_public());
    // The client's first probe finds the server's NAT closed. The server's
    // gets through and prompts another, so nobody waits for a second round.
    let took = net.results(id, Succeeded, Succeeded);
    assert!(took < 200, "{took} ms");
    assert!(net.server_got(Event::PunchRequested {
        id,
        client: client_public(),
        server: server_public(),
        base: DIRECT_BASE,
    }));
    // Nothing moves until the client says so.
    let h = net.handle.unwrap();
    assert_eq!(net.server.peer(h), Some((RELAY_BASE, relay())));
    net.echo();

    let path = net.client_path(server_public());
    net.client.migrate(net.now, path).unwrap();
    net.echo();
    assert_eq!(net.server.peer(h), Some((DIRECT_BASE, client_public())));
    assert_eq!(net.client.active_path(), path);
    // The relay is no longer needed.
    let relayed = net.seq;
    net.echo();
    assert!(net.seq > relayed);
    assert!(net.flying.values().all(|f| f.from != relay()));
}

#[test]
fn opens_an_additional_path_with_multipath() {
    let mut net = Net::<1, 4, 4>::new(|_| {});
    assert!(net.client.is_multipath());
    net.advertise(&[server_public()]);
    for _ in 0..3 {
        let id = net.punch(client_public());
        net.results(id, Succeeded, Succeeded);
        net.run_for(200);
    }
    let path = net.client_path(server_public());
    let id = net.client.open_path(net.now, path).unwrap();
    net.run_until("path", |n| {
        n.client_got(Event::PathOpened(id)) && n.server_got(Event::PathOpened(id))
    });
    net.echo();
    net.client
        .abandon_path(MultipathId(0), code::APPLICATION_ABANDON_PATH)
        .unwrap();
    net.echo();
    assert_eq!(net.client.active_path(), path);
    // The connection now lives on the other path, and can still punch.
    let id = net.punch(client_public());
    net.results(id, Succeeded, Succeeded);
}

/// Key updates change the keys of the reserved packet number space too.
#[test]
fn key_updates_with_multipath() {
    let mut net = Net::<1, 4, 4>::new(|_| {});
    net.advertise(&[server_public()]);
    for round in 0..6 {
        if round % 2 == 0 {
            net.client.initiate_key_update().unwrap();
        } else {
            net.conn().initiate_key_update().unwrap();
        }
        // Now with probes in the first packets after the update, now with
        // stream data.
        if round >= 3 {
            net.echo();
        }
        let id = net.punch(client_public());
        net.results(id, Succeeded, Succeeded);
        net.echo();
        net.run_for(5000);
    }
    assert!(net.client.stats().key_updates >= 6);
    assert_eq!(net.client.stats().dropped.decryption_failed, 0);
    assert_eq!(net.conn().stats().dropped.decryption_failed, 0);
}

#[test]
fn survives_loss() {
    let mut succeeded = 0;
    for seed in 1..=60 {
        let mut net = Net::<0, 2, 3>::new(|c| c.initial_rtt_ms = 100);
        net.advertise(&[server_public()]);
        net.random = seed * 0x9e37_79b9;
        net.loss = 5 + seed % 5 * 5;
        for _ in 0..4 {
            net.run_until("grant", |n| n.client.available_punches() > 0);
            let id = net.punch(client_public());
            // Probes are not repeated often enough to always succeed, but
            // both sides learn both results.
            net.run_until("results", |n| {
                let done = |events: &[Event]| {
                    events
                        .iter()
                        .filter(|e| {
                            matches!(e, Event::PunchDone { id: i, .. }
                                | Event::PunchPeerDone { id: i, .. } if *i == id)
                        })
                        .count()
                        == 2
                };
                done(&n.client_events) && done(&n.server_events)
            });
            succeeded += net.client_got(Event::PunchDone {
                id,
                status: Succeeded,
            }) as u32;
        }
        net.loss = 0;
        net.echo();
    }
    assert!(succeeded > 200, "{succeeded} of 240");
}

#[test]
fn failure_is_bounded_and_harmless() {
    let mut net = Net::<0, 4, 4>::new(|_| {});
    net.advertise(&[server_public()]);
    // An attacker names somebody else's address.
    let victim = addr("192.0.2.66:53");
    let id = net.punch(victim);
    net.results(id, Failed, Failed);
    net.run_for(5000);
    assert_eq!(net.probes[&victim], [1200; 3]);
    net.echo();
}

#[test]
fn grants_are_replenished_up_to_the_configured_total() {
    let mut net = Net::<0, 2, 4>::new(|c| c.max_punch_attempts = 7);
    net.advertise(&[server_public()]);
    for expected in 0..7 {
        net.run_until("grant", |n| n.client.available_punches() > 0);
        assert!(net.client.available_punches() <= 2);
        assert_eq!(net.punch(client_public()), expected);
        net.results(expected, Succeeded, Succeeded);
    }
    net.run_for(5000);
    assert_eq!(net.client.available_punches(), 0);
    let server = net.client.server_addresses().next().unwrap();
    assert_eq!(
        net.client
            .punch(net.now, PathId(1), client_public(), &server),
        Err(Error::WouldBlock)
    );
    net.echo();
}

#[test]
fn concurrent_attempts() {
    let mut net = Net::<0, 4, 4>::new(|_| {});
    net.advertise(&[server_public()]);
    let ids: Vec<_> = (0..4)
        .map(|port| net.punch(SocketAddr::new(client_public().ip(), 1000 + port % 2)))
        .collect();
    assert_eq!(ids, [0, 1, 2, 3]);
    for id in ids {
        // Port 1001 is not where this client is; its probes come from 1000,
        // which is where they are answered.
        let server = if id % 2 == 0 { Succeeded } else { Failed };
        net.results(id, Succeeded, server);
    }
}

#[test]
fn server_declines() {
    let mut net = Net::<0, 4, 4>::new(|_| {});
    net.accept = false;
    net.advertise(&[server_public()]);
    // By decision of the application.
    let id = net.punch(client_public());
    net.run_until("request", |n| {
        n.server_events
            .iter()
            .any(|e| matches!(e, Event::PunchRequested { .. }))
    });
    net.conn().reject_punch(id).unwrap();
    assert_eq!(net.conn().reject_punch(id), Err(Error::InvalidState));
    net.run_until("rejection", |n| {
        n.client_got(Event::PunchPeerDone {
            id,
            status: Rejected,
        })
    });
    // For lack of one.
    let id = net.punch(client_public());
    net.results(id, Failed, Rejected);
    let (now, h) = (net.now, net.handle.unwrap());
    assert_eq!(
        net.server
            .accept_punch(now, h, id, (DIRECT_BASE, client_public())),
        Err(Error::InvalidState)
    );
    // Because nobody can have that address: the application is not asked.
    let asked = net.server_events.len();
    let id = net.punch(addr("0.0.0.0:1000"));
    net.run_until("rejection", |n| {
        n.client_got(Event::PunchPeerDone {
            id,
            status: Rejected,
        })
    });
    assert_eq!(net.server_events.len(), asked);
    assert!(net.probes.is_empty());
    net.echo();
}

#[test]
fn stale_advertisement() {
    let mut net = Net::<0, 4, 4>::new(|_| {});
    net.advertise(&[server_public()]);
    let old = net.client.server_addresses().next().unwrap();
    let id = net.punch(client_public());
    // The request crosses with this on the way.
    let other = addr("198.51.100.2:2000");
    net.conn()
        .advertise_addresses(&[entry(other, 1), entry(server_public(), 1)], &[])
        .unwrap();
    net.results(id, Failed, StaleAdvertisement);
    assert!(net.probes.is_empty());
    assert_eq!(
        net.client.punch(net.now, PathId(1), client_public(), &old),
        Err(Error::InvalidState)
    );
    let new: Vec<_> = net.client.server_addresses().collect();
    assert_eq!(new.len(), 2);
    let path = net.client_path(new[1].address);
    let id = net
        .client
        .punch(net.now, path, client_public(), &new[1])
        .unwrap();
    net.results(id, Succeeded, Succeeded);
}

/// The server's NAT uses another port for each destination, so its probes
/// come from an address that was never advertised.
#[test]
fn server_behind_symmetric_nat() {
    let mut net = Net::<0, 4, 4>::new(|_| {});
    net.server_source = addr("198.51.100.1:7777");
    // And the client's lets everything in.
    net.holes.insert((client_public(), net.server_source));
    net.advertise(&[server_public()]);
    let id = net.punch(client_public());
    net.results(id, Failed, Succeeded);
    // Two of the client's paths were involved: the one it probed, and the one
    // it answered on, which works.
    assert_eq!(net.client_paths, [server_public(), net.server_source]);
    let path = net.client_path(net.server_source);
    net.client.migrate(net.now, path).unwrap();
    net.echo();
}

#[test]
fn needs_support_on_both_sides() {
    let mut net = Net::<0, 0, 4>::new(|_| {});
    assert!(!net.client.is_nat_traversal() && !net.conn().is_nat_traversal());
    let list = [entry(server_public(), 1)];
    assert_eq!(
        net.conn().advertise_addresses(&list, &[]),
        Err(Error::InvalidState)
    );
    net.echo();

    let mut net = Net::<0, 4, 0>::new(|_| {});
    assert!(!net.client.is_nat_traversal() && !net.conn().is_nat_traversal());
    net.echo();

    // Addresses alone work without it.
    let mut net = Net::<0, 4, 4>::new(|c| c.max_punch_attempts = 0);
    assert!(!net.client.is_nat_traversal());
    net.advertise(&[server_public()]);
    assert_eq!(net.client.available_punches(), 0);
    net.echo();
}

#[test]
fn advertisements() {
    let mut net = Net::<0, 2, 4>::new(|_| {});
    let at = |port, priority, base| AlternativeAddress {
        address: SocketAddr::new(server_public().ip(), port),
        priority,
        base,
    };
    let mut set = |preferred: &[_], backup: &[_]| net.conn().advertise_addresses(preferred, backup);
    let bad = |r| assert!(matches!(r, Err(Error::InvalidConfig(_))), "{r:?}");
    bad(set(&[at(1, 0, 0); 5], &[]));
    bad(set(&[at(1, 1, 0), at(2, 0, 0)], &[]));
    set(&[at(1, 5, 0)], &[at(2, 1, 0), at(3, 1, 0)]).unwrap();
    // An address keeps its bases, in order, while it is advertised.
    bad(set(&[at(1, 5, 1)], &[]));
    bad(set(&[at(1, 5, 1), at(1, 5, 0)], &[]));
    set(&[at(1, 5, 0), at(1, 5, 1)], &[at(2, 1, 0)]).unwrap();
    bad(set(&[at(1, 5, 0)], &[]));
    // Dual-stack sockets show IPv4 addresses this way.
    let mapped = AlternativeAddress {
        address: addr("[::ffff:198.51.100.7]:7"),
        priority: 9,
        base: 3,
    };
    set(&[at(1, 5, 0), at(1, 5, 1), mapped], &[at(2, 1, 0)]).unwrap();
    net.run_for(200);
    // The client has room for two.
    let got: Vec<_> = net
        .client
        .server_addresses()
        .map(|a| (a.address.port(), a.priority, a.preferred))
        .collect();
    assert_eq!(got, [(1, 5, true), (1, 5, true)]);
    net.conn().advertise_addresses(&[], &[mapped]).unwrap();
    net.run_for(200);
    let got: Vec<_> = net.client.server_addresses().collect();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].address, addr("198.51.100.7:7"));
    assert!(!got[0].preferred);
    let v6 = addr("[2001:db8::1]:1");
    assert!(matches!(
        net.client.punch(net.now, PathId(1), v6, &got[0]),
        Err(Error::InvalidConfig(_))
    ));
    net.conn().advertise_addresses(&[], &[]).unwrap();
    net.run_for(200);
    assert_eq!(net.client.server_addresses().count(), 0);
    net.echo();
}
