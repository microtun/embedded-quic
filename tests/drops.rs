//! Dropped packets are counted by reason, per connection and per endpoint.

mod common;
use common::*;
use embedded_quic::*;

fn cfgs() -> (&'static Config<'static>, &'static Config<'static>) {
    let sid = identity();
    let alpn: &'static [&'static [u8]] = leak([b"t".as_slice()]);
    let mut c = Config::new(alpn);
    c.peer_auth = PeerAuth::Pinned(leak([sid.spki_sha256()]));
    let mut s = Config::new(alpn);
    s.identity = Some(sid);
    (leak(c), leak(s))
}

/// Feed `datagram` to the server and return how its drop counts changed.
fn server_drops(p: &mut Pair, mut datagram: Vec<u8>) -> (DropCounts, DropCounts) {
    let before = p.server.stats().dropped;
    p.server
        .handle_datagram(p.now, PathId::INITIAL, &mut datagram);
    (before, p.server.stats().dropped)
}

#[test]
fn connection_counts_drops_by_reason() {
    let (c, s) = cfgs();
    let mut p = Pair::new(c, s);
    p.run_until(2000, |p| {
        p.client.is_handshake_confirmed() && p.server.is_handshake_confirmed()
    });
    // A genuine 1-RTT datagram from the client.
    let id = p.client.open_bidi().unwrap();
    p.client.stream_write(id, b"hello", false).unwrap();
    let mut buf = [0u8; 1500];
    let (_, n) = p.client.poll_transmit(p.now, &mut buf).unwrap();
    let genuine = buf[..n].to_vec();

    let (before, after) = server_drops(&mut p, genuine.clone());
    assert_eq!(before, after, "a genuine packet is not a drop");

    let (before, after) = server_drops(&mut p, genuine.clone());
    assert_eq!(after.duplicate, before.duplicate + 1);
    assert_eq!(after.total(), before.total() + 1);

    let mut corrupt = genuine.clone();
    *corrupt.last_mut().unwrap() ^= 1; // the AEAD tag
    let (before, after) = server_drops(&mut p, corrupt);
    assert_eq!(after.decryption_failed, before.decryption_failed + 1);
    assert_eq!(
        after.get(DropReason::DecryptionFailed),
        after.decryption_failed
    );

    let mut other_cid = genuine.clone();
    other_cid[1] ^= 0xff; // first byte of the destination connection ID
    let (before, after) = server_drops(&mut p, other_cid);
    assert_eq!(
        after.unknown_connection_id,
        before.unknown_connection_id + 1
    );

    // Larger than the default max_udp_payload_size (1472).
    let (before, after) = server_drops(&mut p, vec![0x40; 1473]);
    assert_eq!(after.too_large, before.too_large + 1);

    // A long header for an unknown QUIC version.
    let mut unknown = vec![0u8; 1200];
    unknown[0] = 0xc0;
    unknown[1..5].copy_from_slice(&0x1a2a_3a4a_u32.to_be_bytes());
    unknown[5] = 8;
    let (before, after) = server_drops(&mut p, unknown);
    assert_eq!(after.unsupported_packet, before.unsupported_packet + 1);

    // The connection still works afterwards.
    assert!(p.server.is_established());
    assert_eq!(p.client.stats().dropped.total(), 0);
}

#[test]
fn endpoint_counts_drops_by_reason() {
    let (c, s) = cfgs();
    let mut ep: Endpoint<'_, u8, ArrayStore<'_, u8, 1, 4, 2048>> =
        Endpoint::new(s, ArrayStore::new());
    let mut reply = [0u8; 1500];

    // A short header packet for no known connection.
    let mut d = vec![0x40; 64];
    assert_eq!(
        ep.handle_datagram(Instant(0), 1, &mut d, &mut reply, rng),
        Handled::Dropped
    );
    assert_eq!(ep.drops().unroutable, 1);

    // A well-formed Initial header in a datagram under 1200 bytes: type
    // Initial, QUIC v1, 8-byte DCID, empty SCID and token, 20-byte payload.
    let mut short = vec![0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x40, 20];
    short.extend_from_slice(&[0; 20]);
    assert_eq!(
        ep.handle_datagram(Instant(0), 1, &mut short, &mut reply, rng),
        Handled::Dropped
    );
    assert_eq!(ep.drops().unacceptable_initial, 1);

    // An unsupported version that is too short to answer.
    let mut unknown = vec![0u8; 100];
    unknown[0] = 0xc0;
    unknown[1..5].copy_from_slice(&0x1a2a_3a4a_u32.to_be_bytes());
    unknown[5] = 8;
    assert_eq!(
        ep.handle_datagram(Instant(0), 1, &mut unknown, &mut reply, rng),
        Handled::Dropped
    );
    assert_eq!(ep.drops().unsupported_version, 1);

    let mut client = Box::new(Connection::<'static, 4, 2048>::new());
    client.connect(c, Instant(0), rng).unwrap();
    let mut buf = [0u8; 1500];
    let (_, n) = client.poll_transmit(Instant(0), &mut buf).unwrap();

    // The real Initial is accepted; the same connection ID from another
    // address before the handshake completes is not.
    let mut initial = buf[..n].to_vec();
    assert!(matches!(
        ep.handle_datagram(Instant(0), 1, &mut initial.clone(), &mut reply, rng),
        Handled::Accepted(_)
    ));
    assert_eq!(
        ep.handle_datagram(Instant(0), 2, &mut initial, &mut reply, rng),
        Handled::Dropped
    );
    assert_eq!(ep.drops().wrong_address, 1);

    // A second client finds the only slot taken.
    let mut other = Box::new(Connection::<'static, 4, 2048>::new());
    other.connect(c, Instant(0), rng).unwrap();
    let (_, n) = other.poll_transmit(Instant(0), &mut buf).unwrap();
    assert_eq!(
        ep.handle_datagram(Instant(0), 3, &mut buf[..n], &mut reply, rng),
        Handled::Dropped
    );
    assert_eq!(ep.drops().admission_refused, 1);
    assert_eq!(ep.drops().total(), 5);
}
