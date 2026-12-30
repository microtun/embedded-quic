//! Multiple simultaneous paths (RFC 10069) over a simulated network. Each
//! client network path has a link with its own delay, loss and source address.

mod common;
use common::*;
use embedded_quic::*;
use std::collections::BTreeMap;

const S: usize = 4;
const B: usize = 128 * 1024;
const P: usize = 256;
type Client<const M: usize> = Connection<'static, S, B, P, 0, M>;
type Server<const M: usize> =
    Endpoint<'static, u8, ArrayStore<'static, u8, 1, S, B, P, 0, M>, S, B, P, 0, M>;

#[derive(Clone, Copy)]
struct Link {
    /// Source address the server sees.
    addr: u8,
    delay_us: u64,
    /// Bottleneck, in bytes per second (0: unlimited), with a tail-drop
    /// queue of 50 ms, and when it is free again in each direction.
    rate: u64,
    busy_until: [Instant; 2],
    /// Drop every n-th datagram in each direction (0: none).
    lose_every: u64,
    up: bool,
    /// Datagrams and bytes offered to the link, by direction.
    sent: [u64; 2],
    bytes: [u64; 2],
}

impl Link {
    fn new(addr: u8, delay_ms: u64) -> Self {
        Self {
            addr,
            delay_us: delay_ms * 1000,
            rate: 0,
            busy_until: [Instant(0); 2],
            lose_every: 0,
            up: true,
            sent: [0; 2],
            bytes: [0; 2],
        }
    }
}

/// On its way: by arrival time and a tie breaker in [`Net::flying`].
struct Datagram {
    to_server: bool,
    /// The client's network path.
    path: u64,
    /// The client's address at the time.
    addr: u8,
    data: Vec<u8>,
}

struct Net<const MC: usize, const MS: usize> {
    client: Box<Client<MC>>,
    server: Box<Server<MS>>,
    handle: Option<ConnHandle>,
    now: Instant,
    /// By client network path.
    links: BTreeMap<u64, Link>,
    flying: BTreeMap<(Instant, u64), Datagram>,
    seq: u64,
    client_events: Vec<Event>,
    server_events: Vec<Event>,
}

fn configs(
    tweak: impl Fn(&mut Config<'static>),
) -> (&'static Config<'static>, &'static Config<'static>) {
    let alpn: &'static [&'static [u8]] = leak([b"multipath".as_slice()]);
    let mut client = Config::new(alpn);
    client.peer_auth = PeerAuth::InsecureAcceptAnyServer;
    client.initial_rtt_ms = 50;
    let mut server = Config::new(alpn);
    server.identity = Some(identity());
    server.initial_rtt_ms = 50;
    tweak(&mut client);
    tweak(&mut server);
    (leak(client), leak(server))
}

impl<const MC: usize, const MS: usize> Net<MC, MS> {
    fn new(links: &[(u64, Link)]) -> Self {
        Self::with(links, |_| {})
    }

    fn with(links: &[(u64, Link)], tweak: impl Fn(&mut Config<'static>)) -> Self {
        let (client_cfg, server_cfg) = configs(tweak);
        let now = Instant::from_millis(1000);
        let mut client = Box::new(Client::new());
        client.connect(client_cfg, now, rng).unwrap();
        let mut net = Self {
            client,
            server: Box::new(Endpoint::new(server_cfg, ArrayStore::new())),
            handle: None,
            now,
            links: links.iter().copied().collect(),
            flying: BTreeMap::new(),
            seq: 0,
            client_events: Vec::new(),
            server_events: Vec::new(),
        };
        net.run_until("handshake", |n| {
            n.client.is_handshake_confirmed()
                && n.handle.is_some()
                && n.conn().is_handshake_confirmed()
        });
        // Let connection IDs for further paths arrive.
        net.run_for(300);
        net.assert_alive();
        net
    }

    fn conn(&mut self) -> &mut Client<MS> {
        self.server.connection(self.handle.unwrap()).unwrap()
    }

    fn launch(&mut self, to_server: bool, path: u64, data: &[u8]) {
        let link = self.links.get_mut(&path).expect("known link");
        let dir = !to_server as usize;
        link.sent[dir] += 1;
        link.bytes[dir] += data.len() as u64;
        if !link.up || (link.lose_every != 0 && link.sent[dir].is_multiple_of(link.lose_every)) {
            return;
        }
        let mut at = self.now;
        if let Some(serialize_us) = (data.len() as u64 * 1_000_000).checked_div(link.rate) {
            at = at.max(link.busy_until[dir]);
            if at.since(self.now) > 50_000 {
                return;
            }
            at = at.add_us(serialize_us);
            link.busy_until[dir] = at;
        }
        self.seq += 1;
        let at = at.add_us(link.delay_us);
        let entry = Datagram {
            to_server,
            path,
            addr: link.addr,
            data: data.to_vec(),
        };
        self.flying.insert((at, self.seq), entry);
    }

    /// Send all that is due now, then advance to the next arrival or timer.
    fn step(&mut self, limit: Instant) {
        let mut buf = [0; 1500];
        while let Some((path, n)) = self.client.poll_transmit(self.now, &mut buf) {
            assert!(n <= 1200);
            self.launch(true, path.0, &buf[..n]);
        }
        while let Some((to, n)) = self.server.poll_transmit(self.now, &mut buf) {
            // A stale address goes nowhere, like a closed NAT binding.
            if let Some(path) = self
                .links
                .iter()
                .find(|(_, l)| l.addr == to)
                .map(|(p, _)| *p)
            {
                self.launch(false, path, &buf[..n]);
            }
        }
        while let Some(e) = self.client.poll_event() {
            self.client_events.push(e);
        }
        while let Some((_, e)) = self.server.poll_event() {
            self.server_events.push(e);
        }
        let arrival = self.flying.keys().next().map(|k| k.0);
        let next = [
            arrival,
            self.client.poll_timeout(),
            self.server.poll_timeout(),
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(limit)
        .min(limit);
        // A timer in the past that handle_timeout does not clear would spin.
        self.now = next.max(self.now.add_us(1));
        while let Some(e) = self.flying.first_entry().filter(|e| e.key().0 <= self.now) {
            let Datagram {
                to_server,
                path,
                addr,
                mut data,
            } = e.remove();
            if to_server {
                let mut reply = [0; 1500];
                match self
                    .server
                    .handle_datagram(self.now, addr, &mut data, &mut reply, rng)
                {
                    Handled::Accepted(h) => self.handle = Some(h),
                    Handled::Delivered(_) | Handled::Dropped => {}
                    Handled::Reply(_) => panic!("unexpected reply"),
                }
            } else {
                self.client
                    .handle_datagram(self.now, PathId(path), &mut data);
            }
        }
        self.client.handle_timeout(self.now);
        self.server.handle_timeout(self.now);
    }

    fn assert_alive(&mut self) {
        assert_eq!(self.client.close_reason(), None);
        if self.handle.is_some() {
            assert!(
                self.server.connection(self.handle.unwrap()).is_some(),
                "{:?}",
                self.server_events
            );
            assert_eq!(self.conn().close_reason(), None);
        }
    }

    fn run_until(&mut self, what: &str, mut done: impl FnMut(&mut Self) -> bool) {
        let limit = self.now.add_us(120_000_000);
        for _ in 0..200_000 {
            if done(self) {
                return;
            }
            assert!(self.now < limit, "timed out: {what}");
            self.step(limit);
            self.assert_alive();
        }
        panic!("spinning: {what}");
    }

    fn run_for(&mut self, ms: u64) {
        let limit = self.now.add_us(ms * 1000);
        for _ in 0..200_000 {
            if self.now >= limit {
                return;
            }
            self.step(limit);
        }
        panic!("spinning");
    }

    fn open(&mut self, path: u64) -> MultipathId {
        let id = self.client.open_path(self.now, PathId(path)).unwrap();
        self.run_until("path opens", |n| {
            n.client.path_stats(id).is_some_and(|s| s.validated)
                && n.conn().path_stats(id).is_some_and(|s| s.validated)
        });
        self.run_for(1);
        id
    }

    /// Send `len` bytes on a new stream in the given direction and check
    /// that they arrive intact. `mid` runs once a third has arrived.
    fn transfer(&mut self, to_server: bool, len: usize, mut mid: impl FnMut(&mut Self)) -> u64 {
        // Stream credit can take a while to arrive if packets get lost.
        let mut id = Err(Error::StreamLimit);
        self.run_until("stream credit", |n| {
            id = n.client.open_bidi();
            id.is_ok()
        });
        let id = id.unwrap();
        self.client.stream_write(id, b"?", !to_server).unwrap();
        let start = self.now;
        let (mut written, mut read) = (0, 0);
        let mut mid_done = false;
        let byte = |i: usize| (i as u32).wrapping_mul(2_654_435_761).to_be_bytes()[0];
        let mut skip = 1;
        self.run_until("transfer", |n| {
            let ready = to_server || n.conn().stream_read(id, &mut [0; 1]).is_ok() || written > 0;
            if ready && written < len {
                let chunk: Vec<u8> = (written..len.min(written + 8192)).map(byte).collect();
                let fin = written + chunk.len() == len;
                let tx = if to_server {
                    n.client.stream_write(id, &chunk, fin)
                } else {
                    n.conn().stream_write(id, &chunk, fin)
                };
                written += tx.unwrap_or(0);
            }
            let mut buf = [0; 4096];
            let mut fin = false;
            loop {
                let rx = if to_server {
                    n.conn().stream_read(id, &mut buf)
                } else {
                    n.client.stream_read(id, &mut buf)
                };
                let Ok((got, f)) = rx else { break };
                let mut data = &buf[..got];
                if to_server && skip > 0 && !data.is_empty() {
                    assert_eq!(data[0], b'?');
                    data = &data[1..];
                    skip = 0;
                }
                for &b in data {
                    assert_eq!(b, byte(read), "corrupt at {read}");
                    read += 1;
                }
                fin |= f;
                if f || got == 0 {
                    break;
                }
            }
            if !mid_done && read > len / 3 {
                mid_done = true;
                mid(n);
            }
            if fin {
                assert_eq!(read, len);
            }
            fin
        });
        let took = self.now.since(start);
        // Finish the other direction too, which frees the stream.
        if to_server {
            self.conn().stream_write(id, b"", true).unwrap();
        }
        self.run_until("stream finishes", |n| {
            let mut buf = [0; 8];
            let rx = if to_server {
                n.client.stream_read(id, &mut buf)
            } else {
                n.conn().stream_read(id, &mut buf)
            };
            matches!(rx, Ok((_, true)) | Err(Error::UnknownStream))
        });
        self.run_for(400);
        took
    }

    /// Both ends consider the same paths open and working.
    fn ends_agree(&mut self) -> bool {
        fn open<const M: usize>(c: &Client<M>) -> Vec<(MultipathId, bool)> {
            let works = |id| {
                c.path_stats(id)
                    .is_some_and(|s| s.validated && s.responding)
            };
            c.paths().map(|id| (id, works(id))).collect()
        }
        let mut client = open(&self.client);
        let mut server = open(self.conn());
        client.sort();
        server.sort();
        client == server && client.iter().all(|p| p.1)
    }

    fn bytes(&self, path: u64) -> [u64; 2] {
        self.links[&path].bytes
    }
}

#[test]
fn negotiation_needs_both_sides() {
    let mut net = Net::<1, 0>::new(&[(0, Link::new(1, 10))]);
    assert!(!net.client.is_multipath() && !net.conn().is_multipath());
    assert_eq!(
        net.client.open_path(net.now, PathId(1)),
        Err(Error::InvalidState)
    );
    net.transfer(true, 50_000, |_| {});
    let mut net = Net::<0, 1>::new(&[(0, Link::new(1, 10))]);
    assert!(!net.client.is_multipath() && !net.conn().is_multipath());
    net.transfer(false, 50_000, |_| {});
    let net = Net::<1, 1>::new(&[(0, Link::new(1, 10))]);
    assert!(net.client.is_multipath() && net.client.can_open_path());
    assert_eq!(net.client.paths().collect::<Vec<_>>(), [MultipathId(0)]);
}

#[test]
fn server_policy_forbids_new_paths() {
    let mut net = Net::<1, 1>::with(&[(0, Link::new(1, 10))], |c| {
        c.allow_active_migration = false
    });
    assert!(net.client.is_multipath() && !net.client.can_open_path());
    assert_eq!(
        net.client.open_path(net.now, PathId(1)),
        Err(Error::InvalidState)
    );
}

#[test]
fn two_paths_carry_data_at_once() {
    let mut links = [(0, Link::new(1, 20)), (7, Link::new(2, 25))];
    for (_, link) in &mut links {
        link.rate = 250_000; // 2 Mbit/s
    }
    let mut single = Net::<1, 1>::new(&links);
    let alone = [true, false].map(|dir| single.transfer(dir, 2_000_000, |_| {}));

    let mut net = Net::<1, 1>::new(&links);
    let id = net.open(7);
    assert_eq!(id, MultipathId(1));
    assert!(net.client_events.contains(&Event::PathOpened(id)));
    assert!(net.server_events.contains(&Event::PathOpened(id)));
    assert_eq!(net.client.paths().count(), 2);
    let s = net.client.path_stats(id).unwrap();
    assert_eq!(s.network_path, PathId(7));
    // The PATH_CHALLENGE round trip, not the initial guess.
    assert!((50_000..65_000).contains(&s.smoothed_rtt_us), "{s:?}");
    // The peer's main address did not move.
    assert_eq!(net.server.peer(net.handle.unwrap()), Some(1));

    let before = [net.bytes(0), net.bytes(7)];
    let both = [true, false].map(|dir| net.transfer(dir, 2_000_000, |_| {}));
    for dir in 0..2 {
        for (path, b) in [(0, before[0]), (7, before[1])] {
            let sent = net.bytes(path)[dir] - b[dir];
            assert!(sent > 700_000, "path {path} dir {dir}: {sent} bytes");
        }
        // Two equal links: close to twice as fast.
        assert!(both[dir] * 10 < alone[dir] * 7, "{both:?} vs {alone:?}");
    }
}

#[test]
fn lossy_asymmetric_paths_deliver_everything() {
    let mut fast = Link::new(1, 5);
    fast.lose_every = 23;
    let mut slow = Link::new(2, 90);
    slow.lose_every = 17;
    let mut net = Net::<1, 1>::new(&[(0, fast), (1, slow)]);
    net.open(1);
    for _ in 0..3 {
        net.transfer(true, 300_000, |_| {});
        net.transfer(false, 300_000, |_| {});
    }
}

#[test]
fn traffic_moves_off_a_dead_path_and_returns() {
    for dead in [0, 1] {
        let mut links = [(0, Link::new(1, 20)), (1, Link::new(2, 30))];
        links[0].1.rate = 500_000;
        links[1].1.rate = 500_000;
        let mut net = Net::<1, 1>::new(&links);
        net.open(1);
        for dir in [true, false] {
            let took = net.transfer(dir, 400_000, |n| n.links.get_mut(&dead).unwrap().up = false);
            assert!(took < 8_000_000, "{took}");
        }
        let id = MultipathId(dead as u32);
        assert!(!net.client.path_stats(id).unwrap().responding);
        // Dormant paths are probed ever more rarely, not hammered.
        let before = net.bytes(dead);
        net.run_for(5_000);
        assert!(net.bytes(dead)[0] - before[0] < 1_000);
        // Traffic resumes once a probe gets through.
        net.links.get_mut(&dead).unwrap().up = true;
        net.run_until("recovery", |n| {
            n.client.path_stats(id).unwrap().responding
                && n.conn().path_stats(id).unwrap().responding
        });
        let before = net.bytes(dead);
        net.transfer(true, 800_000, |_| {});
        assert!(net.bytes(dead)[0] - before[0] > 100_000);
    }
}

#[test]
fn backup_path_is_used_only_for_failover() {
    let mut net = Net::<1, 1>::new(&[(0, Link::new(1, 40)), (1, Link::new(2, 10))]);
    let id = net.open(1);
    // Only the client knows it is expensive; the server must follow.
    net.client.set_path_status(id, PathStatus::Backup).unwrap();
    net.run_until("status", |n| {
        n.conn().path_stats(id).unwrap().peer_status == Some(PathStatus::Backup)
    });
    let before = net.bytes(1);
    net.transfer(true, 200_000, |_| {});
    net.transfer(false, 200_000, |_| {});
    let used = net.bytes(1);
    assert!(
        used[0] - before[0] < 500 && used[1] - before[1] < 500,
        "{used:?} {before:?}"
    );
    // Failover, both ways.
    net.transfer(false, 200_000, |n| n.links.get_mut(&0).unwrap().up = false);
    net.transfer(true, 200_000, |_| {});
    let failed_over = net.bytes(1);
    assert!(failed_over[0] - used[0] > 150_000 && failed_over[1] - used[1] > 100_000);
    // Back to normal use.
    net.links.get_mut(&0).unwrap().up = true;
    net.client
        .set_path_status(id, PathStatus::Available)
        .unwrap();
    net.client.set_path_status(id, PathStatus::Backup).unwrap();
    net.client
        .set_path_status(id, PathStatus::Available)
        .unwrap();
    net.run_until("status", |n| {
        n.conn().path_stats(id).unwrap().peer_status == Some(PathStatus::Available)
    });
}

#[test]
fn initial_path_can_be_abandoned_mid_transfer() {
    for by_server in [false, true] {
        let mut net = Net::<1, 1>::new(&[(0, Link::new(1, 20)), (1, Link::new(2, 30))]);
        let id = net.open(1);
        net.transfer(true, 300_000, |n| {
            let conn = if by_server { n.conn() } else { &mut *n.client };
            conn.abandon_path(MultipathId(0), code::APPLICATION_ABANDON_PATH)
                .unwrap();
        });
        net.run_for(500);
        let closed = Event::PathClosed {
            id: MultipathId(0),
            code: code::APPLICATION_ABANDON_PATH,
        };
        assert!(net.client_events.contains(&closed));
        assert!(net.server_events.contains(&closed));
        assert_eq!(net.client.paths().collect::<Vec<_>>(), [id]);
        // Single-path queries follow, and nothing goes to the old address.
        assert_eq!(net.client.active_path(), PathId(1));
        assert_eq!(net.server.peer(net.handle.unwrap()), Some(2));
        let before = net.bytes(0);
        net.transfer(false, 100_000, |_| {});
        assert_eq!(net.bytes(0), before);
        // The only path left cannot be abandoned.
        assert_eq!(net.client.abandon_path(id, 0), Err(Error::InvalidState));
    }
}

#[test]
fn slots_are_reused_but_path_ids_are_not() {
    let mut net = Net::<1, 1>::new(&[(0, Link::new(1, 10)), (1, Link::new(2, 10))]);
    // Alternate between two interfaces, make before break.
    for round in 1..=12u32 {
        let network = (round % 2) as u64;
        net.run_until("next path id", |n| n.client.can_open_path());
        let id = net.open(network);
        assert_eq!(id, MultipathId(round));
        net.client.abandon_path(MultipathId(round - 1), 0).unwrap();
        // No free path yet: both slots are occupied until the drain is over.
        assert_eq!(
            net.client.open_path(net.now, PathId(9)),
            Err(Error::WouldBlock)
        );
        net.transfer(round % 3 == 0, 20_000, |_| {});
        assert_eq!(net.client.paths().collect::<Vec<_>>(), [id]);
    }
    assert_eq!(net.client.stats().dropped.decryption_failed, 0);
    assert_eq!(net.conn().stats().dropped.decryption_failed, 0);
}

#[test]
fn unreachable_path_is_closed_and_the_rest_unaffected() {
    let mut dead = Link::new(2, 10);
    dead.up = false;
    let mut net = Net::<2, 2>::new(&[(0, Link::new(1, 10)), (1, dead), (2, Link::new(3, 10))]);
    let id = net.client.open_path(net.now, PathId(1)).unwrap();
    assert!(!net.client.path_stats(id).unwrap().validated);
    net.transfer(true, 100_000, |_| {});
    net.run_until("validation fails", |n| {
        n.client_events.contains(&Event::PathClosed {
            id,
            code: code::PATH_UNSTABLE_OR_POOR,
        })
    });
    // At most three padded probes were spent on it.
    assert!(net.bytes(1)[0] <= 3 * 1200);
    // The server never saw it used, but still retires the path ID.
    assert_eq!(net.open(2), MultipathId(2));
    net.run_for(1_000);
    net.links.get_mut(&1).unwrap().up = true;
    assert_eq!(net.open(1).0, 3, "slot returned with a new ID");
}

#[test]
fn one_way_path_fails_at_the_server_too() {
    // The client's packets arrive; the server's do not.
    let mut net = Net::<1, 1>::new(&[(0, Link::new(1, 10)), (1, Link::new(2, 10))]);
    let id = net.client.open_path(net.now, PathId(1)).unwrap();
    // One datagram to the server, then cut the link.
    let mut buf = [0; 1500];
    let (path, n) = net.client.poll_transmit(net.now, &mut buf).unwrap();
    assert_eq!((path, n), (PathId(1), 1200));
    net.launch(true, 1, &buf[..n]);
    net.links.get_mut(&1).unwrap().up = false;
    net.run_until("both give up", |n| {
        n.client.path_stats(id).is_none() && n.conn().path_stats(id).is_none()
    });
    // Anti-amplification: at most three times what the address sent.
    assert!(net.bytes(1)[1] <= 3 * 1200, "{:?}", net.bytes(1));
    net.transfer(false, 50_000, |_| {});
    assert_eq!(net.server.peer(net.handle.unwrap()), Some(1));
}

#[test]
fn additional_path_survives_nat_rebinding() {
    let mut net = Net::<1, 1>::new(&[(0, Link::new(1, 40)), (1, Link::new(2, 10))]);
    let id = net.open(1);
    let old = net.conn().path_stats(id).unwrap().network_path;
    net.transfer(true, 200_000, |n| n.links.get_mut(&1).unwrap().addr = 3);
    net.run_until("server follows", |n| {
        n.conn().path_stats(id).unwrap().network_path != old
    });
    let before = net.bytes(1);
    net.transfer(false, 200_000, |_| {});
    assert!(
        net.bytes(1)[1] - before[1] > 50_000,
        "same path ID, new address"
    );
    assert_eq!(net.client.paths().count(), 2);
    assert_eq!(net.server.peer(net.handle.unwrap()), Some(1));
}

/// The client's window is full when its address changes, and the server sends
/// ACKs to the new one only after validating it. PATH_RESPONSE must get out.
#[test]
fn rebinding_with_a_full_window_does_not_stall() {
    for i in 1..=40 {
        let mut link = Link::new(1, 20 + i);
        link.lose_every = 9 + i % 5;
        let mut net = Net::<0, 0>::new(&[(0, link)]);
        net.transfer(true, 60_000 + 1000 * i as usize, |n| {
            n.links.get_mut(&0).unwrap().addr = 9
        });
    }
}

#[test]
fn paths_may_share_addresses() {
    let mut net = Net::<2, 2>::new(&[(0, Link::new(1, 20))]);
    let a = net.open(0);
    let b = net.open(0);
    assert_eq!((a, b), (MultipathId(1), MultipathId(2)));
    net.transfer(true, 200_000, |_| {});
    net.transfer(false, 200_000, |_| {});
    net.client.abandon_path(MultipathId(0), 0).unwrap();
    net.client.abandon_path(a, 0).unwrap();
    net.transfer(true, 100_000, |_| {});
    assert_eq!(net.server.peer(net.handle.unwrap()), Some(1));
}

#[test]
fn key_updates_with_paths_of_very_different_delay() {
    let mut net = Net::<1, 1>::new(&[(0, Link::new(1, 5)), (1, Link::new(2, 150))]);
    net.open(1);
    let mut updates = 0;
    for round in 0..12 {
        net.transfer(round % 2 == 0, 150_000, |n| {
            let conn = if round % 3 == 0 {
                n.conn()
            } else {
                &mut *n.client
            };
            if conn.initiate_key_update().is_ok() {
                // Not again before packets of the old phase have drained.
                assert_eq!(conn.initiate_key_update(), Err(Error::InvalidState));
                updates += 1;
            }
        });
        net.run_for(700);
    }
    assert!(updates >= 6, "{updates}");
    let (c, s) = (net.client.stats(), net.conn().stats());
    assert_eq!(c.key_updates, updates);
    assert_eq!(s.key_updates, updates);
    assert_eq!(
        (c.dropped.decryption_failed, s.dropped.decryption_failed),
        (0, 0)
    );
    assert_eq!((c.packets_lost, s.packets_lost), (0, 0));
}

#[test]
fn all_eight_paths() {
    let links: Vec<_> = (0..8)
        .map(|i| (i, Link::new(i as u8 + 1, 10 + 3 * i)))
        .collect();
    let mut net = Net::<7, 7>::new(&links);
    net.run_for(1_000);
    for i in 1..8 {
        assert_eq!(net.open(i).0 as u64, i);
    }
    let mut buf = [0; 1500];
    assert_eq!(
        net.client.open_path(net.now, PathId(8)),
        Err(Error::WouldBlock)
    );
    assert!(net.client.poll_transmit(net.now, &mut buf).is_none());
    net.transfer(true, 500_000, |_| {});
    net.transfer(false, 500_000, |_| {});
    // Seven of them die. The last one carries on, with room to track packets.
    net.transfer(true, 300_000, |n| {
        for i in 0..7 {
            n.links.get_mut(&i).unwrap().up = false;
        }
    });
}

#[test]
fn mismatched_limits_use_the_smaller() {
    let links = [
        (0, Link::new(1, 10)),
        (1, Link::new(2, 10)),
        (2, Link::new(3, 10)),
    ];
    let mut net = Net::<3, 1>::new(&links);
    net.open(1);
    // PATHS_BLOCKED is informational and must not upset the server.
    assert_eq!(
        net.client.open_path(net.now, PathId(2)),
        Err(Error::WouldBlock)
    );
    net.run_for(500);
    net.assert_alive();
    // Room for path 2 appears once the server's slot is free again.
    net.client.abandon_path(MultipathId(1), 0).unwrap();
    net.run_until("limit rises", |n| n.client.can_open_path());
    assert_eq!(net.open(2), MultipathId(2));
}

#[test]
fn idle_connection_with_paths_sleeps_and_keeps_alive_on_request() {
    let mut net = Net::<1, 1>::with(&[(0, Link::new(1, 10)), (1, Link::new(2, 10))], |c| {
        c.idle_timeout_ms = 10_000
    });
    let id = net.open(1);
    net.run_for(1_000);
    let quiet = [net.links[&0].sent, net.links[&1].sent];
    net.run_for(3_000);
    assert_eq!([net.links[&0].sent, net.links[&1].sent], quiet);
    net.client.ping_path(id).unwrap();
    net.run_for(500);
    assert_eq!(net.links[&0].sent, quiet[0]);
    let [ping, ack] = net.links[&1].sent;
    assert_eq!([ping, ack], [quiet[1][0] + 1, quiet[1][1] + 1]);
    // Traffic on any path resets the connection's idle timer.
    net.run_for(8_000);
    net.assert_alive();
    net.run_for(6_000);
    assert_eq!(net.client.close_reason(), Some(CloseReason::IdleTimeout));
}

#[test]
fn close_reaches_the_peer_on_any_open_path() {
    let mut net = Net::<1, 1>::new(&[(0, Link::new(1, 10)), (1, Link::new(2, 10))]);
    net.open(1);
    net.client.abandon_path(MultipathId(0), 0).unwrap();
    net.run_for(20);
    net.client.close(net.now, 5, "bye");
    net.run_for(100);
    assert!(
        net.server_events
            .contains(&Event::Closed(CloseReason::Peer { app: true, code: 5 }))
    );
}

#[test]
fn initial_path_can_still_migrate() {
    let links = [
        (0, Link::new(1, 10)),
        (1, Link::new(2, 30)),
        (2, Link::new(3, 10)),
    ];
    let mut net = Net::<1, 1>::new(&links);
    let id = net.open(1);
    net.transfer(true, 200_000, |n| {
        n.client.migrate(n.now, PathId(2)).unwrap()
    });
    net.run_for(500);
    assert_eq!(net.client.active_path(), PathId(2));
    assert_eq!(net.server.peer(net.handle.unwrap()), Some(3));
    let ids = [MultipathId(0), id];
    assert_eq!(net.client.paths().collect::<Vec<_>>(), ids);
    let before = net.bytes(0);
    net.transfer(false, 200_000, |_| {});
    assert_eq!(net.bytes(0), before);
}

/// Everything at once, at random. Whatever happens to the paths, the data
/// must arrive intact and neither side may see a protocol error.
#[test]
fn chaos() {
    for seed in 1..=chaos_seeds() {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut rand = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 16) % n
        };
        let links: Vec<_> = (0..4)
            .map(|i| {
                let mut l = Link::new(i as u8 + 1, 5 + rand(80));
                l.rate = [0, 100_000, 400_000][rand(3) as usize];
                l.lose_every = [0, 0, 11, 40][rand(4) as usize];
                (i, l)
            })
            .collect();
        let cc = [CongestionControl::NewReno, CongestionControl::Cubic][seed as usize % 2];
        let mut net = Net::<3, 2>::with(&links, |c| c.congestion_control = cc);
        let mut next_addr = 10;
        for _ in 0..6 {
            let (to_server, len) = (rand(2) == 0, 20_000 + rand(150_000) as usize);
            for _ in 0..rand(6) {
                let (ours, action, arg) = (rand(2) == 0, rand(8), rand(1_000));
                let network = arg % 4;
                match action {
                    0..3 => drop(net.client.open_path(net.now, PathId(network))),
                    3 => {
                        next_addr += 1;
                        net.links.get_mut(&network).unwrap().addr = next_addr;
                    }
                    4 => {
                        // An outage shorter than the idle timeout.
                        net.links.get_mut(&network).unwrap().up = false;
                        net.run_for(rand(2_000));
                        net.links.get_mut(&network).unwrap().up = true;
                    }
                    // Both ends must agree on the paths, or each may abandon
                    // the one that the other relies on.
                    7 if !net.ends_agree() => {}
                    _ if ours => meddle(&mut net.client, action, arg),
                    _ => meddle(net.conn(), action, arg),
                }
                net.run_for(rand(300));
            }
            net.assert_alive();
            net.transfer(to_server, len, |_| {});
        }
        let (c, s) = (net.client.stats(), net.conn().stats());
        assert_eq!(
            (c.dropped.malformed, s.dropped.malformed),
            (0, 0),
            "seed {seed}"
        );
    }
}

fn meddle<const M: usize>(conn: &mut Client<M>, action: u64, arg: u64) {
    let paths: Vec<_> = conn.paths().collect();
    let id = paths[arg as usize % paths.len()];
    // The outcome depends on the state the connection happens to be in.
    let _ = match action {
        5 if arg.is_multiple_of(2) => conn.set_path_status(id, PathStatus::Available),
        5 => conn.set_path_status(id, PathStatus::Backup),
        6 => conn.initiate_key_update(),
        // Leave a path that works, or the peer may be cut off.
        _ if paths.iter().any(|&p| {
            let s = conn.path_stats(p).unwrap();
            p != id && s.validated && s.responding
        }) =>
        {
            conn.abandon_path(id, arg)
        }
        _ => conn.ping_path(id),
    };
}

/// `CHAOS_SEEDS=1000 cargo test --test multipath chaos` digs deeper.
fn chaos_seeds() -> u64 {
    std::env::var("CHAOS_SEEDS").map_or(12, |n| n.parse().unwrap())
}
