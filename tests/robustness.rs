//! Feed corrupted / random datagrams to both roles: nothing may panic.

// These tests authenticate the server with a raw public key.
mod common;
use common::*;
use embedded_quic::*;

struct X(u64);
impl X {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn cfgs() -> (&'static Config<'static>, &'static Config<'static>) {
    let sid = identity();
    let alpn: &'static [&'static [u8]] = leak([b"t".as_slice()]);
    let mut c = Config::new(alpn);
    c.peer_auth = PeerAuth::Pinned(leak([sid.spki_sha256()]));
    let mut s = Config::new(alpn);
    s.identity = Some(sid);
    (leak(c), leak(s))
}

#[test]
fn mutated_datagrams_never_panic() {
    let mut x = X(0xdead_beef_1234_5678);
    for round in 0..300 {
        let (c, s) = cfgs();
        let mut p = Pair::new(c, s);
        let mut buf = [0u8; 1500];
        // Capture a few genuine datagrams from each side, mutate and replay them.
        for _ in 0..6 {
            if let Some((_, n)) = p.client.poll_transmit(p.now, &mut buf) {
                let orig = buf[..n].to_vec();
                if !p.accepted {
                    let mut d = orig.clone();
                    p.server.accept(s, p.now, &mut d, None, rng).unwrap();
                    p.accepted = true;
                } else {
                    for _ in 0..4 {
                        let mut d = orig.clone();
                        let flips = 1 + x.next() % 4;
                        for _ in 0..flips {
                            let i = (x.next() as usize) % d.len();
                            d[i] ^= 1 << (x.next() % 8);
                        }
                        if x.next().is_multiple_of(5) {
                            d.truncate((x.next() as usize) % d.len());
                        }
                        p.server.handle_datagram(p.now, PathId::INITIAL, &mut d);
                    }
                    let mut d = orig.clone();
                    p.server.handle_datagram(p.now, PathId::INITIAL, &mut d);
                }
            }
            while let Some((_, n)) = p.server.poll_transmit(p.now, &mut buf) {
                let orig = buf[..n].to_vec();
                for _ in 0..4 {
                    let mut d = orig.clone();
                    let i = (x.next() as usize) % d.len();
                    d[i] ^= 1 << (x.next() % 8);
                    p.client.handle_datagram(p.now, PathId::INITIAL, &mut d);
                }
                let mut d = orig;
                p.client.handle_datagram(p.now, PathId::INITIAL, &mut d);
            }
            // pure garbage, sometimes with a valid-looking first byte
            let len = 1 + (x.next() as usize % 1400);
            let mut g: Vec<u8> = (0..len).map(|_| x.next() as u8).collect();
            if round % 2 == 0 {
                g[0] = 0x40 | (g[0] & 0x3f);
            }
            p.client
                .handle_datagram(p.now, PathId::INITIAL, &mut g.clone());
            p.server.handle_datagram(p.now, PathId::INITIAL, &mut g);
            p.now = p.now.add_us(10_000);
            p.client.handle_timeout(p.now);
            p.server.handle_timeout(p.now);
            while p.client.poll_event().is_some() {}
            while p.server.poll_event().is_some() {}
        }
    }
}

/// Unlike the broad panic-resistance test, this starts with an authenticated
/// connection and verifies that corrupt protected packets cannot break it.
#[test]
fn established_connection_survives_corrupt_datagrams() {
    let (c, s) = cfgs();
    let mut p = Pair::new(c, s);
    p.run_until(5000, |p| {
        p.client.is_handshake_confirmed() && p.server.is_handshake_confirmed()
    });
    // Settle all handshake/control traffic before capturing application packets.
    let settle_at = p.now.add_us(100_000);
    p.run_until(5000, |p| {
        p.now >= settle_at
            && p.client.stats().bytes_in_flight == 0
            && p.server.stats().bytes_in_flight == 0
    });
    while p.client.poll_event().is_some() {}
    while p.server.poll_event().is_some() {}

    let id = p.client.open_bidi().unwrap();
    let request = b"request after corruption";
    let response = b"response after corruption";
    assert_eq!(p.client.stream_write(id, request, true), Ok(request.len()));
    let mut buf = [0u8; 1500];
    let mut received = Vec::new();
    let mut echoed = Vec::new();
    let mut server_fin = false;
    let mut client_fin = false;
    let mut corrupted = [0; 2];
    // Pump I/O here so each protected datagram is first received with an
    // invalid authentication tag, then intact. Advance simulated time for ACKs.
    let deadline = p.now.add_us(5_000_000);
    while !client_fin {
        while let Some((_, n)) = p.client.poll_transmit(p.now, &mut buf) {
            let mut bad = buf[..n].to_vec();
            bad[n - 1] ^= 1;
            p.server.handle_datagram(p.now, PathId::INITIAL, &mut bad);
            assert_eq!(p.server.close_reason(), None);
            p.server
                .handle_datagram(p.now, PathId::INITIAL, &mut buf[..n]);
            corrupted[0] += 1;
        }
        while p.server.poll_event().is_some() {}
        if !server_fin && let Ok((n, fin)) = p.server.stream_read(id, &mut buf) {
            received.extend_from_slice(&buf[..n]);
            if fin {
                server_fin = true;
                assert_eq!(received, request);
                assert_eq!(
                    p.server.stream_write(id, response, true),
                    Ok(response.len())
                );
            }
        }
        while let Some((_, n)) = p.server.poll_transmit(p.now, &mut buf) {
            let mut bad = buf[..n].to_vec();
            bad[n - 1] ^= 1;
            p.client.handle_datagram(p.now, PathId::INITIAL, &mut bad);
            assert_eq!(p.client.close_reason(), None);
            p.client
                .handle_datagram(p.now, PathId::INITIAL, &mut buf[..n]);
            corrupted[1] += 1;
        }
        while p.client.poll_event().is_some() {}
        if let Ok((n, fin)) = p.client.stream_read(id, &mut buf) {
            echoed.extend_from_slice(&buf[..n]);
            client_fin = fin;
        }
        assert!(
            p.now < deadline,
            "connection did not recover from corrupt packets"
        );
        p.now = p.now.add_us(5_000);
        p.client.handle_timeout(p.now);
        p.server.handle_timeout(p.now);
    }
    assert!(server_fin);
    assert_eq!(echoed, response);
    assert!(corrupted.into_iter().all(|count| count > 0));
    assert_eq!(p.client.close_reason(), None);
    assert_eq!(p.server.close_reason(), None);
}
