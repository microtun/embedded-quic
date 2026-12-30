//! RFC 9368 version negotiation between QUIC v1 and v2 (RFC 9369 §4), both
//! compatible (no extra round trip) and incompatible (Version Negotiation
//! packets).

mod common;
use common::*;
use embedded_quic::Version::{V1, V2};
use embedded_quic::*;

type Versions = &'static [Version];
const V1_ONLY: Versions = &[V1];
const V2_ONLY: Versions = &[V2];
const PREFER_V1: Versions = &[V1, V2];
const PREFER_V2: Versions = &[V2, V1];

const VERSION_NEGOTIATION_ERROR: u64 = 0x11;

/// A client that starts with `version` and offers `offer`, and a server that
/// prefers `server`.
fn configs(
    version: Version,
    offer: Versions,
    server: Versions,
) -> (&'static Config<'static>, &'static Config<'static>) {
    let id = identity();
    let alpn: &'static [&'static [u8]] = leak([b"test".as_slice()]);
    let mut c = Config::new(alpn);
    c.version = version;
    c.versions = offer;
    c.peer_auth = PeerAuth::Pinned(leak([id.spki_sha256()]));
    let mut s = Config::new(alpn);
    s.versions = server;
    s.identity = Some(id);
    (leak(c), leak(s))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Packet {
    Initial(Version),
    Handshake(Version),
    Short,
}

/// The packets coalesced in a datagram, from their unprotected header fields.
fn packets(mut d: &[u8]) -> Vec<Packet> {
    fn varint(d: &[u8]) -> (usize, usize) {
        let n = 1 << (d[0] >> 6);
        let v = d[1..n]
            .iter()
            .fold((d[0] & 0x3f) as usize, |v, &b| v << 8 | b as usize);
        (v, n)
    }
    let mut out = vec![];
    while !d.is_empty() {
        if d[0] & 0x80 == 0 {
            out.push(Packet::Short);
            break;
        }
        let version = match u32::from_be_bytes(d[1..5].try_into().unwrap()) {
            1 => V1,
            0x6b33_43cf => V2,
            v => panic!("unexpected version {v:#x}"),
        };
        let mut at = 5;
        at += 1 + d[at] as usize;
        at += 1 + d[at] as usize;
        let ty = (d[0] >> 4 & 3) + 4 - u8::from(version == V2);
        out.push(match ty % 4 {
            0 => {
                let (token, n) = varint(&d[at..]);
                at += n + token;
                Packet::Initial(version)
            }
            2 => Packet::Handshake(version),
            t => panic!("unexpected long header type {t}"),
        });
        let (len, n) = varint(&d[at..]);
        d = &d[at + n + len..];
    }
    out
}

fn confirmed(p: &mut Pair) -> bool {
    p.client.is_handshake_confirmed() && p.server.is_handshake_confirmed()
}

/// Send `data` from the client over a new stream and check that it arrives.
fn exchange(p: &mut Pair, data: &[u8]) {
    let id = p.client.open_bidi().unwrap();
    let (mut sent, mut got) = (0, vec![]);
    p.run_until(60_000, |p| {
        while p.server.poll_event().is_some() {}
        if sent < data.len() {
            sent += p.client.stream_write(id, &data[sent..], true).unwrap_or(0);
        }
        let mut b = [0u8; 1024];
        while let Ok((n, fin)) = p.server.stream_read(id, &mut b) {
            got.extend_from_slice(&b[..n]);
            if fin {
                return true;
            }
        }
        false
    });
    assert_eq!(got, data);
}

/// Deterministic pseudo-random numbers for loss patterns.
fn xorshift(mut x: u64) -> impl FnMut() -> u64 {
    move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    }
}

#[test]
fn default_configurations_negotiate_v2() {
    let alpn: &'static [&'static [u8]] = &[b"test"];
    let c = Config::new(alpn);
    assert_eq!((c.version, c.versions), (V1, PREFER_V2));
}

#[test]
fn server_preference_decides_among_the_clients_offer() {
    for (version, offer, server, expected) in [
        // Upgrade and downgrade follow the server's order, not the client's.
        (V1, PREFER_V1, PREFER_V2, V2),
        (V1, PREFER_V2, PREFER_V2, V2),
        (V2, PREFER_V1, PREFER_V1, V1),
        (V2, PREFER_V2, PREFER_V1, V1),
        // The first flight already uses the server's favorite.
        (V1, PREFER_V2, PREFER_V1, V1),
        (V2, PREFER_V2, PREFER_V2, V2),
        // Either side can rule out the other version.
        (V1, V1_ONLY, PREFER_V2, V1),
        (V2, V2_ONLY, PREFER_V1, V2),
        (V1, PREFER_V2, V1_ONLY, V1),
        (V2, PREFER_V1, V2_ONLY, V2),
    ] {
        let (c, s) = configs(version, offer, server);
        let mut p = Pair::new(c, s);
        assert_eq!(p.client.version(), version);
        p.run_until(2000, confirmed);
        assert_eq!(p.client.version(), expected, "{version:?} {offer:?}");
        assert_eq!(p.server.version(), expected);
        exchange(&mut p, &[0x5a; 20_000]);
        // Both directions rotate keys with the negotiated version's label.
        p.run_until(2000, |p| p.client.initiate_key_update().is_ok());
        exchange(&mut p, b"after the key update");
        assert!(p.server.stats().key_updates > 0);
    }
}

/// The switch costs no datagrams, and each packet uses the version RFC 9369 §4
/// prescribes.
#[test]
fn compatible_switch_on_the_wire() {
    /// Datagrams of a lossless handshake: (from the client, its packets).
    fn handshake(offer: Versions) -> Vec<(bool, Vec<Packet>)> {
        let (c, s) = configs(V1, offer, PREFER_V2);
        let mut client = Box::new(Conn::new());
        let mut server = Box::new(Conn::new());
        let mut now = Instant::from_millis(1000);
        client.connect(c, now, rng).unwrap();
        let mut log = vec![];
        let mut buf = [0u8; 1500];
        let mut accepted = false;
        while !(client.is_handshake_confirmed() && server.is_handshake_confirmed()) {
            while let Some((_, n)) = client.poll_transmit(now, &mut buf) {
                log.push((true, packets(&buf[..n])));
                if accepted {
                    server.handle_datagram(now, PathId::INITIAL, &mut buf[..n]);
                } else {
                    server.accept(s, now, &mut buf[..n], None, rng).unwrap();
                    accepted = true;
                }
            }
            while let Some((_, n)) = server.poll_transmit(now, &mut buf) {
                log.push((false, packets(&buf[..n])));
                client.handle_datagram(now, PathId::INITIAL, &mut buf[..n]);
            }
            now = now.add_us(100);
            assert!(now < Instant::from_millis(1300), "handshake stalled");
        }
        assert_eq!(client.stats().dropped.total(), 0);
        assert_eq!(server.stats().dropped.total(), 0);
        log
    }

    let log = handshake(PREFER_V2);
    assert_eq!(log.len(), handshake(V1_ONLY).len());
    assert_eq!(log[0], (true, vec![Packet::Initial(V1)]));
    let mut client_switched = false;
    let mut server_switched = false;
    for (from_client, packets) in log {
        let switched = if from_client {
            &mut client_switched
        } else {
            &mut server_switched
        };
        for packet in packets {
            match packet {
                // Each side moves to v2 once and for all.
                Packet::Initial(V1) => assert!(!*switched),
                Packet::Initial(V2) => *switched = true,
                Packet::Handshake(v) => assert_eq!(v, V2),
                Packet::Short => {}
            }
        }
    }
    assert!(client_switched && server_switched);
}

#[test]
fn compatible_switch_survives_loss() {
    for seed in 1..=60u64 {
        let version = if seed % 2 == 0 { V1 } else { V2 };
        let server = if seed % 2 == 0 { PREFER_V2 } else { PREFER_V1 };
        let (c, s) = configs(version, PREFER_V2, server);
        let mut c = Config { ..*c };
        c.handshake_timeout_ms = 60_000;
        let mut s = Config { ..*s };
        s.handshake_timeout_ms = 60_000;
        let mut p = Pair::new(leak(c), leak(s));
        let mut random = xorshift(seed * 0x9e37_79b9);
        p.drop = Box::new(move |_, i| i > 1 && random().is_multiple_of(3));
        p.run_until(60_000, confirmed);
        assert_eq!(p.client.version(), server[0], "seed {seed}");
        assert_eq!(p.server.version(), server[0], "seed {seed}");
        exchange(&mut p, &[seed as u8; 3000]);
    }
}

/// A ClientHello split over several datagrams: until it is complete, the server
/// can only acknowledge it in the original version, which settles nothing.
#[test]
fn acknowledgment_in_the_original_version_does_not_settle_it() {
    let (c, s) = configs(V1, PREFER_V2, PREFER_V2);
    let mut p = Pair::new(c, s);
    let mut buf = [0u8; 1500];
    let (_, n) = p.client.poll_transmit(p.now, &mut buf).unwrap();
    p.server.accept(s, p.now, &mut buf[..n], None, rng).unwrap();
    p.accepted = true;
    if p.server.version() == V2 {
        return; // This build's ClientHello fits one datagram.
    }
    let (_, n) = p.server.poll_transmit(p.now, &mut buf).unwrap();
    assert_eq!(packets(&buf[..n]), [Packet::Initial(V1)]);
    p.client
        .handle_datagram(p.now, PathId::INITIAL, &mut buf[..n]);
    assert_eq!(p.client.stats().packets_received, 1);
    p.run_until(2000, confirmed);
    assert_eq!(p.client.version(), V2);
    assert_eq!(p.server.version(), V2);
}

/// Deliver every datagram of each burst in reverse order, and every datagram
/// twice, so both sides see packets from before and after the switch mixed.
#[test]
fn compatible_switch_survives_reordering_and_duplication() {
    let (c, s) = configs(V1, PREFER_V2, PREFER_V2);
    let mut client = Box::new(Conn::new());
    let mut server = Box::new(Conn::new());
    let mut now = Instant::from_millis(1000);
    client.connect(c, now, rng).unwrap();
    let mut accepted = false;
    let mut history: Vec<(bool, Vec<u8>)> = vec![];
    while !(client.is_handshake_confirmed() && server.is_handshake_confirmed()) {
        let mut buf = [0u8; 1500];
        let mut burst = vec![];
        while let Some((_, n)) = client.poll_transmit(now, &mut buf) {
            burst.push((true, buf[..n].to_vec()));
        }
        while accepted && let Some((_, n)) = server.poll_transmit(now, &mut buf) {
            burst.push((false, buf[..n].to_vec()));
        }
        history.extend(burst.iter().cloned());
        // Replay everything sent so far, newest first.
        for (from_client, d) in history.iter().rev() {
            let mut d = d.clone();
            if !*from_client {
                client.handle_datagram(now, PathId::INITIAL, &mut d);
            } else if accepted {
                server.handle_datagram(now, PathId::INITIAL, &mut d);
            } else {
                server.accept(s, now, &mut d, None, rng).unwrap();
                accepted = true;
            }
        }
        now = now.add_us(5000);
        client.handle_timeout(now);
        server.handle_timeout(now);
        assert!(now < Instant::from_millis(9000), "handshake stalled");
    }
    assert_eq!(client.version(), V2);
    assert_eq!(server.version(), V2);
}

/// The server goes on reading Initials in the original version, which a client
/// that missed the server's flight still sends, until it has processed a
/// Handshake packet (RFC 9369 §4.1).
#[test]
fn server_reads_original_version_initials_until_the_first_handshake_packet() {
    let (c, s) = configs(V1, PREFER_V2, PREFER_V2);
    let mut p = Pair::new(c, s);
    p.drop = Box::new(|from_client, _| !from_client);
    p.step();
    assert_eq!(p.server.version(), V2);
    assert_eq!(p.client.version(), V1);
    let received = p.server.stats().packets_received;
    // The client's loss timer sends a probe, still in v1.
    p.now = p.client.poll_timeout().unwrap();
    p.client.handle_timeout(p.now);
    let mut buf = [0u8; 1500];
    let (_, n) = p.client.poll_transmit(p.now, &mut buf).unwrap();
    assert_eq!(packets(&buf[..n]), [Packet::Initial(V1)]);
    let probe = buf[..n].to_vec();
    p.server
        .handle_datagram(p.now, PathId::INITIAL, &mut buf[..n]);
    assert_eq!(p.server.stats().packets_received, received + 1);
    assert_eq!(p.server.stats().dropped.total(), 0);

    p.drop = Box::new(|_, _| false);
    p.run_until(5000, confirmed);
    p.server
        .handle_datagram(p.now, PathId::INITIAL, &mut probe.clone());
    assert_eq!(p.server.stats().dropped.unsupported_packet, 1);
}

/// An undecryptable v2 Initial for the client that sent the Initial `d`.
fn forged_v2_initial(d: &[u8]) -> Vec<u8> {
    let mut forged = vec![0xd3];
    forged.extend(0x6b33_43cfu32.to_be_bytes());
    forged.push(8);
    forged.extend(&d[15..23]);
    forged.push(8);
    forged.extend(&d[6..14]);
    forged.extend([0, 0x44, 0x00]);
    forged.resize(forged.len() + 0x400, 0xa5);
    forged
}

/// CRYPTO data in the original version means that the server kept it, so the
/// client no longer even tries another one (RFC 9369 §4).
#[test]
fn crypto_in_the_original_version_settles_it() {
    let (c, s) = configs(V1, PREFER_V2, V1_ONLY);
    let mut p = Pair::new(c, s);
    let mut buf = [0u8; 1500];
    let mut forged = vec![];
    while let Some((_, n)) = p.client.poll_transmit(p.now, &mut buf) {
        if p.accepted {
            p.server
                .handle_datagram(p.now, PathId::INITIAL, &mut buf[..n]);
        } else {
            forged = forged_v2_initial(&buf[..n]);
            p.server.accept(s, p.now, &mut buf[..n], None, rng).unwrap();
            p.accepted = true;
        }
        p.now = p.now.add_us(200_000); // past the client's pacing delay
    }
    let (_, n) = p.server.poll_transmit(p.now, &mut buf).unwrap();
    assert_eq!(packets(&buf[..n])[0], Packet::Initial(V1));
    p.client
        .handle_datagram(p.now, PathId::INITIAL, &mut buf[..n]);
    p.client
        .handle_datagram(p.now, PathId::INITIAL, &mut forged);
    let dropped = p.client.stats().dropped;
    assert_eq!(dropped.unsupported_packet, 1);
    assert_eq!(dropped.decryption_failed, 0);
    p.run_until(5000, confirmed);
}

/// A packet that merely claims another version changes nothing: the client
/// switches only once one authenticates.
#[test]
fn forged_packets_do_not_switch_the_client() {
    let (c, s) = configs(V1, PREFER_V2, V1_ONLY);
    let mut p = Pair::new(c, s);
    let mut buf = [0u8; 1500];
    let (_, n) = p.client.poll_transmit(p.now, &mut buf).unwrap();
    let mut forged = forged_v2_initial(&buf[..n]);
    p.client
        .handle_datagram(p.now, PathId::INITIAL, &mut forged);
    assert_eq!(p.client.stats().dropped.decryption_failed, 1);
    assert_eq!(p.client.version(), V1);
    p.server.accept(s, p.now, &mut buf[..n], None, rng).unwrap();
    p.accepted = true;
    // The v1 Initial keys still work.
    p.run_until(2000, confirmed);
    assert_eq!(p.client.version(), V1);
}

#[test]
fn server_refuses_unlisted_versions() {
    let (c, s) = configs(V2, V2_ONLY, V1_ONLY);
    let mut p = Pair::new(c, s);
    let mut buf = [0u8; 1500];
    let (_, n) = p.client.poll_transmit(p.now, &mut buf).unwrap();
    assert_eq!(
        p.server.accept(s, p.now, &mut buf[..n], None, rng),
        Err(Error::InvalidState)
    );
}

#[test]
fn invalid_version_lists_are_rejected() {
    let now = Instant::from_millis(1);
    for (version, offer) in [(V1, V2_ONLY), (V2, V1_ONLY), (V1, &[][..])] {
        let (c, _) = configs(version, offer, V1_ONLY);
        assert!(matches!(
            Conn::new().connect(c, now, rng),
            Err(Error::InvalidConfig(_))
        ));
    }
}

// --- Version Negotiation packets ---

type Server = Endpoint<'static, u8, ArrayStore<'static, u8, 4, 4, 2048>, 4, 2048>;

struct Net {
    client: Box<Conn>,
    server: Box<Server>,
    now: Instant,
    /// Version Negotiation packets the server sent.
    refusals: u32,
}

impl Net {
    fn new(c: &'static Config<'static>, s: &'static Config<'static>) -> Self {
        let mut client = Box::new(Conn::new());
        let now = Instant::from_millis(1000);
        client.connect(c, now, rng).unwrap();
        Self {
            client,
            server: Box::new(Endpoint::new(s, ArrayStore::new())),
            now,
            refusals: 0,
        }
    }

    /// Run until the client is confirmed or closing.
    fn run(&mut self) {
        let mut buf = [0u8; 1500];
        let mut reply = [0u8; 529];
        while !self.client.is_handshake_confirmed() && self.client.close_reason().is_none() {
            while let Some((_, n)) = self.client.poll_transmit(self.now, &mut buf) {
                let d = &mut buf[..n];
                if let Handled::Reply(n) =
                    self.server.handle_datagram(self.now, 1, d, &mut reply, rng)
                {
                    self.refusals += 1;
                    self.client
                        .handle_datagram(self.now, PathId::INITIAL, &mut reply[..n]);
                }
            }
            while let Some((_, n)) = self.server.poll_transmit(self.now, &mut buf) {
                self.client
                    .handle_datagram(self.now, PathId::INITIAL, &mut buf[..n]);
            }
            self.now = self.now.add_us(1000);
            self.client.handle_timeout(self.now);
            self.server.handle_timeout(self.now);
            assert!(self.now < Instant::from_millis(20_000), "stalled");
        }
    }
}

/// A Version Negotiation packet answering `d`, from anyone who saw it.
fn version_negotiation(d: &[u8], versions: &[u32]) -> Vec<u8> {
    let mut v = vec![0xc0, 0, 0, 0, 0, 8];
    v.extend(&d[15..23]); // the client's source connection ID
    v.push(8);
    v.extend(&d[6..14]);
    v.extend(versions.iter().flat_map(|v| v.to_be_bytes()));
    v
}

#[test]
fn client_starts_over_with_a_version_the_server_supports() {
    for (version, server) in [(V2, V1_ONLY), (V1, V2_ONLY)] {
        let (c, s) = configs(version, PREFER_V2, server);
        let mut net = Net::new(c, s);
        net.run();
        assert_eq!(net.client.close_reason(), None);
        assert_eq!(net.client.version(), server[0]);
        assert!(net.refusals > 0);
        // The refused flight left no state behind.
        assert_eq!(net.server.handles().count(), 1);
        let h = net.server.handles().next().unwrap();
        assert_eq!(net.server.connection(h).unwrap().version(), server[0]);
    }
}

#[test]
fn client_gives_up_without_a_common_version() {
    let (c, s) = configs(V2, V2_ONLY, V1_ONLY);
    let mut net = Net::new(c, s);
    net.run();
    assert_eq!(
        net.client.close_reason(),
        Some(CloseReason::VersionMismatch)
    );
    assert_eq!(
        net.client.poll_event(),
        Some(Event::Closed(CloseReason::VersionMismatch))
    );
    assert!(net.client.is_closed());
    assert_eq!(net.server.handles().count(), 0);
}

#[test]
fn restarted_flight_is_fresh_and_keeps_the_deadline() {
    let (c, _) = configs(V2, PREFER_V2, V1_ONLY);
    let start = Instant::from_millis(1000);
    let mut client = Box::new(Conn::new());
    client.connect(c, start, rng).unwrap();
    let mut first = [0u8; 1500];
    let (_, n) = client.poll_transmit(start, &mut first).unwrap();
    let refusal = version_negotiation(&first[..n], &[1, 0x1a2a_3a4a]);

    // Lists our version, or answers someone else: ignored.
    for mut bad in [
        version_negotiation(&first[..n], &[1, 0x6b33_43cf]),
        version_negotiation(&[0; 23], &[1]),
        version_negotiation(&first[..n], &[]),
    ] {
        client.handle_datagram(start, PathId::INITIAL, &mut bad);
        assert_eq!(client.version(), V2);
    }

    let later = start.add_us(6_000_000);
    client.handle_datagram(later, PathId::INITIAL, &mut refusal.clone());
    assert_eq!(client.version(), V1);
    let mut second = [0u8; 1500];
    let (_, n) = client.poll_transmit(later, &mut second).unwrap();
    assert_eq!(packets(&second[..n]), [Packet::Initial(V1)]);
    assert_ne!(first[6..14], second[6..14], "new original DCID");
    assert_ne!(first[15..23], second[15..23], "new source connection ID");

    // RFC 9368 §4: act on one Version Negotiation packet only, even if a
    // second one matches the new flight.
    let ignored = client.stats().dropped.ignored;
    let mut again = version_negotiation(&second[..n], &[0x6b33_43cf]);
    client.handle_datagram(later, PathId::INITIAL, &mut again);
    client.handle_datagram(later, PathId::INITIAL, &mut refusal.clone());
    assert_eq!(client.version(), V1);
    assert_eq!(client.stats().dropped.ignored, ignored + 2);

    // The handshake timeout still counts from `connect`.
    client.handle_timeout(start.add_us(c.handshake_timeout_ms * 1000 - 1));
    assert_eq!(client.close_reason(), None);
    client.handle_timeout(start.add_us(c.handshake_timeout_ms * 1000));
    assert!(client.close_reason().is_some());
}

/// An attacker makes a v2 client start over in v1 with a server that supports
/// v2. The server's authenticated Available Versions give it away.
#[test]
fn forged_version_negotiation_cannot_downgrade() {
    let (c, s) = configs(V2, PREFER_V2, PREFER_V1);
    let mut net = Net::new(c, s);
    let mut buf = [0u8; 1500];
    let (_, n) = net.client.poll_transmit(net.now, &mut buf).unwrap();
    let mut forged = version_negotiation(&buf[..n], &[1]);
    net.client
        .handle_datagram(net.now, PathId::INITIAL, &mut forged);
    assert_eq!(net.client.version(), V1);
    net.run();
    assert!(!net.client.is_established());
    let Some(CloseReason::LocalError(e)) = net.client.close_reason() else {
        panic!("downgrade accepted: {:?}", net.client.close_reason());
    };
    assert_eq!(e.code, VERSION_NEGOTIATION_ERROR);
    // The server learns why.
    let (_, n) = net.client.poll_transmit(net.now, &mut buf).unwrap();
    let h = net.server.handles().next().unwrap();
    net.server
        .handle_datagram(net.now, 1, &mut buf[..n], &mut [0; 529], rng);
    assert_eq!(
        net.server.connection(h).unwrap().close_reason(),
        Some(CloseReason::Peer {
            app: false,
            code: VERSION_NEGOTIATION_ERROR
        })
    );
}

/// The same attack on a server that prefers v2: it moves the restarted client
/// back up, so the attacker gained nothing and the handshake may complete.
#[test]
fn compatible_upgrade_undoes_a_forged_version_negotiation() {
    let (c, s) = configs(V2, PREFER_V2, PREFER_V2);
    let mut net = Net::new(c, s);
    let mut buf = [0u8; 1500];
    let (_, n) = net.client.poll_transmit(net.now, &mut buf).unwrap();
    let mut forged = version_negotiation(&buf[..n], &[1]);
    net.client
        .handle_datagram(net.now, PathId::INITIAL, &mut forged);
    net.run();
    assert_eq!(net.client.close_reason(), None);
    assert_eq!(net.client.version(), V2);
}
