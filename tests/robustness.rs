//! Feed corrupted / random datagrams to both roles: nothing may panic.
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
            if let Some(n) = p.client.poll_transmit(p.now, &mut buf) {
                let orig = buf[..n].to_vec();
                if !p.accepted {
                    let mut d = orig.clone();
                    p.server.accept(s, p.now, &mut d, rng).unwrap();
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
                        p.server.handle_datagram(p.now, &mut d);
                    }
                    let mut d = orig.clone();
                    p.server.handle_datagram(p.now, &mut d);
                }
            }
            while let Some(n) = p.server.poll_transmit(p.now, &mut buf) {
                let orig = buf[..n].to_vec();
                for _ in 0..4 {
                    let mut d = orig.clone();
                    let i = (x.next() as usize) % d.len();
                    d[i] ^= 1 << (x.next() % 8);
                    p.client.handle_datagram(p.now, &mut d);
                }
                let mut d = orig;
                p.client.handle_datagram(p.now, &mut d);
            }
            // pure garbage, sometimes with a valid-looking first byte
            let len = 1 + (x.next() as usize % 1400);
            let mut g: Vec<u8> = (0..len).map(|_| x.next() as u8).collect();
            if round % 2 == 0 {
                g[0] = 0x40 | (g[0] & 0x3f);
            }
            p.client.handle_datagram(p.now, &mut g.clone());
            p.server.handle_datagram(p.now, &mut g);
            p.now = p.now.add_us(10_000);
            p.client.handle_timeout(p.now);
            p.server.handle_timeout(p.now);
            while p.client.poll_event().is_some() {}
            while p.server.poll_event().is_some() {}
        }
    }
}

#[test]
fn garbage_into_endpoint_routing() {
    let mut x = X(42);
    let mut out = [0u8; 128];
    for _ in 0..20_000 {
        let len = (x.next() as usize) % 1300;
        let mut g: Vec<u8> = (0..len).map(|_| x.next() as u8).collect();
        if !g.is_empty() && x.next().is_multiple_of(2) {
            g[0] |= 0xc0;
        }
        let _ = embedded_quic::endpoint::peek(&g);
        let _ = embedded_quic::endpoint::write_version_negotiation(&g, &mut out);
        let _ = embedded_quic::packet::parse_header(&g, 8);
        let mut r = embedded_quic::codec::Reader::new(&g);
        while embedded_quic::frame::parse(&mut r).is_ok() {}
        let _ = embedded_quic::transport_params::TransportParams::decode(
            &g,
            x.next().is_multiple_of(2),
        );
    }
}
