//! Adversarial tests that bypass packet protection: authenticated (i.e.
//! post-decryption) frames and TLS messages are driven straight into the
//! state machine, which is what a malicious *peer* can do. The datagram-level
//! robustness tests in `tests/robustness.rs` cannot reach this code because
//! bit-flipped packets fail AEAD.
//!
//! Longer campaigns (overflow checks on, optimised):
//!     CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true SEED=7 ITERS=5000 \
//!       cargo test --release --lib fuzz_tests -- --nocapture
extern crate std;
use super::*;
use crate::packet::VERSION_1;
use crate::{Identity, PeerAuth};
use std::boxed::Box;
use std::vec::Vec;

type C = Connection<'static, 4, 256>;
std::thread_local! { static PEER_BIT: core::cell::Cell<u64> = const { core::cell::Cell::new(0) }; }

fn rng(b: &mut [u8]) {
    use rand::RngCore;
    rand::thread_rng().fill_bytes(b)
}

struct X(u64);
impl X {
    fn n(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, k: u64) -> u64 {
        self.n() % k.max(1)
    }
    fn val(&mut self) -> u64 {
        const E: [u64; 22] = [
            0,
            1,
            2,
            3,
            4,
            5,
            7,
            8,
            63,
            64,
            127,
            128,
            255,
            256,
            257,
            511,
            512,
            1 << 14,
            1 << 30,
            1 << 60,
            (1 << 62) - 2,
            (1 << 62) - 1,
        ];
        if self.below(3) == 0 {
            self.below(1000)
        } else {
            E[self.below(E.len() as u64) as usize]
        }
    }
    fn sid(&mut self) -> u64 {
        if self.below(7) == 0 {
            return (self.below(6) << 2) | self.below(4);
        }
        // mostly peer-initiated (receivable) or our own low streams
        let peer_bit = PEER_BIT.with(|b| b.get());
        let uni = if self.below(4) == 0 { 2 } else { 0 };
        if self.below(3) == 0 {
            (self.below(3) << 2) | (peer_bit ^ 1)
        } else {
            (self.below(3) << 2) | uni | peer_bit
        }
    }
}

fn leak<T>(t: T) -> &'static T {
    Box::leak(Box::new(t))
}

// A random identity of a random enabled algorithm.
fn ident() -> &'static Identity {
    let mut k = [0u8; 49];
    rng(&mut k);
    let constructors: &[fn(&[u8; 48]) -> Option<Identity>] = &[
        #[cfg(feature = "ml-dsa-87")]
        |s| Some(Identity::from_ml_dsa_87_seed(s[..32].try_into().unwrap())),
        #[cfg(feature = "ml-dsa-65")]
        |s| Some(Identity::from_ml_dsa_65_seed(s[..32].try_into().unwrap())),
        #[cfg(feature = "ml-dsa-44")]
        |s| Some(Identity::from_ml_dsa_44_seed(s[..32].try_into().unwrap())),
        #[cfg(feature = "ed25519")]
        |s| Some(Identity::from_ed25519_secret(s[..32].try_into().unwrap())),
        #[cfg(feature = "ecdsa-p256")]
        |s| Identity::from_p256_secret(s[..32].try_into().unwrap()),
        #[cfg(feature = "ecdsa-p384")]
        Identity::from_p384_secret,
    ];
    let constructor = constructors[usize::from(k[0]) % constructors.len()];
    let mut secret: [u8; 48] = k[1..].try_into().unwrap();
    loop {
        if let Some(id) = constructor(&secret) {
            return leak(id);
        }
        // ECDSA scalars can exceptionally be out of range.
        rng(&mut secret);
    }
}

fn cfgs() -> (&'static Config<'static>, &'static Config<'static>) {
    let sid = ident();
    let alpn: &'static [&'static [u8]] = leak([b"t".as_slice()]);
    let mut c = Config::new(alpn);
    c.peer_auth = PeerAuth::Pinned(leak([sid.spki_sha256()]));
    let mut s = Config::new(alpn);
    s.identity = Some(sid);
    s.max_remote_bidi_streams = 2;
    s.max_remote_uni_streams = 1;
    c.max_remote_bidi_streams = 2;
    c.max_remote_uni_streams = 1;
    (leak(c), leak(s))
}

fn handshake() -> (Box<C>, Box<C>, Instant) {
    let (cc, sc) = cfgs();
    let mut now = Instant(1_000_000);
    let mut c = Box::new(C::new());
    let mut s = Box::new(C::new());
    c.connect(cc, now, rng).unwrap();
    let mut buf = [0u8; 1500];
    let mut accepted = false;
    for _ in 0..2000 {
        while let Some(n) = c.poll_transmit(now, &mut buf) {
            let mut d = buf[..n].to_vec();
            if !accepted {
                s.accept(sc, now, &mut d, rng).unwrap();
                accepted = true;
            } else {
                s.handle_datagram(now, &mut d);
            }
        }
        while let Some(n) = s.poll_transmit(now, &mut buf) {
            let mut d = buf[..n].to_vec();
            c.handle_datagram(now, &mut d);
        }
        now = now.add_us(1000);
        c.handle_timeout(now);
        s.handle_timeout(now);
        if c.handshake_confirmed && s.handshake_confirmed {
            break;
        }
    }
    assert!(c.handshake_confirmed && s.handshake_confirmed);
    while c.poll_event().is_some() {}
    while s.poll_event().is_some() {}
    (c, s, now)
}

fn gen_frames(x: &mut X, conn: &C, w: &mut Writer) {
    let nframes = 1 + x.below(12);
    for _ in 0..nframes {
        let r: Result<(), BufferFull> = (|| match x.below(20) {
            0 => w.varint(frame::ty::PING),
            1 => {
                let next = conn.spaces[APP].next_pn;
                let largest = x.below(next + 2);
                let first = x.below(largest + 1);
                w.varint(frame::ty::ACK)?;
                w.varint(largest)?;
                w.varint(x.val())?;
                let cnt = x.below(4);
                w.varint(cnt)?;
                w.varint(first)?;
                for _ in 0..cnt {
                    w.varint(x.below(4))?;
                    w.varint(x.below(4))?;
                }
                Ok(())
            }
            2 => {
                w.varint(frame::ty::RESET_STREAM)?;
                w.varint(x.sid())?;
                w.varint(x.val())?;
                w.varint(x.val())
            }
            3 => {
                w.varint(frame::ty::STOP_SENDING)?;
                w.varint(x.sid())?;
                w.varint(x.val())
            }
            4..=8 => {
                let len = x.below(40) as usize;
                let off = if x.below(2) == 0 {
                    x.below(300)
                } else {
                    x.val()
                };
                let fin = x.below(4) == 0;
                frame::write_stream_header(w, x.sid(), off, len, fin)?;
                w.skip(len).map(|_| ())
            }
            9 => {
                w.varint(frame::ty::MAX_DATA)?;
                w.varint(x.val())
            }
            10 => {
                w.varint(frame::ty::MAX_STREAM_DATA)?;
                w.varint(x.sid())?;
                w.varint(x.val())
            }
            11 => {
                w.varint(if x.below(2) == 0 {
                    frame::ty::MAX_STREAMS_BIDI
                } else {
                    frame::ty::MAX_STREAMS_UNI
                })?;
                w.varint(x.val().min(1 << 60))
            }
            12 => {
                w.varint(frame::ty::NEW_CONNECTION_ID)?;
                let seq = x.below(8);
                w.varint(seq)?;
                w.varint(x.below(seq + 1))?;
                let l = 1 + x.below(20) as usize;
                w.u8(l as u8)?;
                for _ in 0..l {
                    w.u8(x.below(3) as u8)?;
                }
                w.bytes(&[x.below(256) as u8; 16])
            }
            13 => {
                w.varint(frame::ty::RETIRE_CONNECTION_ID)?;
                w.varint(if x.below(8) == 0 { x.below(3) } else { 0 })
            }
            14 => {
                w.varint(frame::ty::PATH_CHALLENGE)?;
                w.bytes(&[7; 8])
            }
            15 => {
                w.varint(frame::ty::STREAM_DATA_BLOCKED)?;
                w.varint(x.sid())?;
                w.varint(x.val())
            }
            16 if x.below(8) == 0 => w.varint(frame::ty::HANDSHAKE_DONE),
            17 if x.below(8) == 0 => {
                w.varint(frame::ty::NEW_TOKEN)?;
                w.varint(3)?;
                w.bytes(&[1, 2, 3])
            }
            18 if x.below(8) == 0 => {
                w.varint(frame::ty::CRYPTO)?;
                w.varint(x.below(100))?;
                w.varint(4)?;
                w.bytes(&[4, 0, 0, 0])
            }
            _ => {
                w.varint(frame::ty::DATA_BLOCKED)?;
                w.varint(x.val())
            }
        })();
        if r.is_err() {
            break;
        }
    }
}

fn app_poke(x: &mut X, conn: &mut C, now: Instant) {
    let mut out = [0u8; 1500];
    for _ in 0..x.below(4) {
        let _ = conn.poll_transmit(now, &mut out);
    }
    while conn.poll_event().is_some() {}
    let id = crate::StreamId(x.sid());
    match x.below(8) {
        0 => {
            let _ = conn.open_bidi();
        }
        1 => {
            let _ = conn.open_uni();
        }
        2 => {
            let mut b = [0u8; 100];
            let _ = conn.stream_read(id, &mut b);
        }
        3 => {
            let _ = conn.stream_write(id, &[1; 120], x.below(2) == 0);
        }
        4 => {
            let _ = conn.stream_reset(id, x.val());
        }
        5 => {
            let _ = conn.stream_stop_sending(id, x.val());
        }
        6 => {
            let _ = conn.initiate_key_update();
        }
        _ => {}
    }
}

#[test]
fn fuzz_authenticated_frames() {
    let seed = std::env::var("SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x1234_5678_9abc_def1u64);
    let iters: u64 = std::env::var("ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(200);
    let mut x = X(seed);
    let mut fatal_codes: std::collections::BTreeMap<&'static str, u64> = Default::default();
    for round in 0..iters {
        let (mut c, mut s, mut now) = handshake();
        for _ in 0..200 {
            let target_server = x.below(2) == 0;
            PEER_BIT.with(|b| b.set(if target_server { 0 } else { 1 }));
            let conn: &mut C = if target_server { &mut s } else { &mut c };
            if conn.state != State::Established {
                break;
            }
            let mut payload = [0u8; 1100];
            let mut w = Writer::new(&mut payload);
            gen_frames(&mut x, conn, &mut w);
            let n = w.len();
            if n == 0 {
                continue;
            }
            match conn.process_frames(now, APP, &payload[..n]) {
                Ok(_) => {}
                Err(PacketError::Fatal(e)) => {
                    *fatal_codes.entry(e.reason).or_default() += 1;
                    conn.fail(now, e);
                }
                Err(PacketError::Drop) => {}
            }
            app_poke(&mut x, conn, now);
            now = now.add_us(x.below(200_000));
            conn.handle_timeout(now);
        }
        let _ = round;
    }
    std::eprintln!("fatal reasons: {fatal_codes:#?}");
}

/// Deliver the client's complete first flight, including paced Initials.
fn accept_first_flight(
    s: &mut C,
    sc: &'static Config<'static>,
    mut now: Instant,
    c: &mut C,
) -> Instant {
    let mut buf = [0u8; 1500];
    let n = c.poll_transmit(now, &mut buf).unwrap();
    s.accept(sc, now, &mut buf[..n], rng).unwrap();
    loop {
        while let Some(n) = c.poll_transmit(now, &mut buf) {
            s.handle_datagram(now, &mut buf[..n]);
        }
        let Some(next) = c.initial_pacing_for_test() else {
            break;
        };
        assert!(next > now);
        now = next;
        c.handle_timeout(now);
    }
    now
}

fn crypto_bytes(c: &C, level: usize) -> Vec<u8> {
    let b = &c.crypto_send[level];
    let n = b.written() as usize;
    let mut v = std::vec![0u8; n];
    b.copy_out(0, &mut v);
    v
}

#[test]
fn fuzz_tls_messages() {
    let mut x = X(0x5eed_5eed_1111_2222);
    let iters: u64 = std::env::var("ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(50);
    for _ in 0..iters {
        // Capture a genuine ClientHello and server flight.
        let (cc, sc) = cfgs();
        let now = Instant(1_000_000);
        let mut c = Box::new(C::new());
        c.connect(cc, now, rng).unwrap();
        let ch = crypto_bytes(&c, INITIAL);
        let mut buf = [0u8; 1500];
        let n = c.poll_transmit(now, &mut buf).unwrap();
        for _ in 0..40 {
            // 1. mutated ClientHello into a fresh server
            let mut m = ch.clone();
            for _ in 0..1 + x.below(6) {
                let i = x.below(m.len() as u64) as usize;
                match x.below(3) {
                    0 => m[i] ^= 1 << x.below(8),
                    1 => m[i] = x.below(256) as u8,
                    _ => m[i] = 0,
                }
            }
            let mut fresh = Box::new(C::new());
            let mut b2 = buf[..n].to_vec();
            // Use a real accept to set up keys, then poke TLS with the mutated bytes.
            if fresh.accept(sc, now, &mut b2, rng).is_ok() {
                // restart the server TLS state machine and feed the mutated CH
                let mut sec = [0u8; 32];
                rng(&mut sec);
                assert!(valid_scalar(&mut sec, &mut rng));
                fresh.tls.start_server([3; 32], sec);
                fresh.crypto_rx.reset(0);
                fresh.crypto_rx_off = [0; 3];
                for cs in &mut fresh.crypto_send {
                    cs.reset();
                }
                fresh.state = State::Handshake;
                let _ = fresh.on_crypto(now, INITIAL, 0, &m);
            }
            // 2. mutated server Handshake flight into a fresh client (genuine
            //    exchange first so the ECDHE shares match, then flip bits).
            let mut cl = Box::new(C::new());
            cl.connect(cc, now, rng).unwrap();
            let mut sv = Box::new(C::new());
            let now = accept_first_flight(&mut sv, sc, now, &mut cl);
            let sh2 = crypto_bytes(&sv, INITIAL);
            let mut fl = crypto_bytes(&sv, HANDSHAKE);
            if cl.on_crypto(now, INITIAL, 0, &sh2).is_err() {
                continue;
            }
            for _ in 0..1 + x.below(4) {
                let i = x.below(fl.len() as u64) as usize;
                fl[i] ^= 1 << x.below(8);
            }
            let r = cl.on_crypto(now, HANDSHAKE, 0, &fl);
            if r.is_ok() && cl.tls.is_complete() {
                panic!("mutated server flight was accepted");
            }
        }
    }
}

fn held(c: &C) -> (u64, Option<u64>, Vec<u64>) {
    (
        c.dcid_seq,
        c.spare_cid.map(|(s, _, _)| s),
        c.retire_queue.iter().copied().collect(),
    )
}

#[test]
fn new_cid_kept_when_spare_promoted() {
    let (mut c, _s, _now) = handshake();
    // Synthetic CID sequence tests do not use the handshake-issued spare.
    c.spare_cid = None;
    c.on_new_cid(1, 0, &[0xaa; 8], [1; 16]).unwrap();
    // seq 2 with retire_prior_to = 1: seq 0 retired, 1 promoted, 2 kept.
    c.on_new_cid(2, 1, &[0xbb; 8], [2; 16]).unwrap();
    assert_eq!(held(&c), (1, Some(2), std::vec![0]));
    assert_eq!(c.dcid.as_slice(), &[0xaa; 8]);
    assert_eq!(c.peer_reset_token, Some([1; 16]));
}

#[test]
fn new_cid_below_retire_prior_to_is_retired() {
    let (mut c, _s, _now) = handshake();
    // Synthetic CID sequence tests do not use the handshake-issued spare.
    c.spare_cid = None;
    // seq 3 arrives first and retires everything below 3 ...
    c.on_new_cid(3, 3, &[0xcc; 8], [3; 16]).unwrap();
    assert_eq!(held(&c), (3, None, std::vec![0]));
    // ... then the reordered seq 2 arrives: it must be retired, not ignored.
    c.on_new_cid(2, 0, &[0xbb; 8], [2; 16]).unwrap();
    assert_eq!(held(&c), (3, None, std::vec![0, 2]));
}

#[test]
fn reordered_live_cid_below_active_is_kept() {
    let (mut c, _s, _now) = handshake();
    // Synthetic CID sequence tests do not use the handshake-issued spare.
    c.spare_cid = None;
    c.on_new_cid(2, 1, &[0xbb; 8], [2; 16]).unwrap();
    assert_eq!(held(&c), (2, None, std::vec![0]));
    // seq 1 >= retire_prior_to, so it is still live from the peer's view.
    c.on_new_cid(1, 0, &[0xaa; 8], [1; 16]).unwrap();
    assert_eq!(held(&c), (2, Some(1), std::vec![0]));
}

#[test]
fn new_cid_limit_and_retirement_limit_are_errors() {
    let (mut c, _s, _now) = handshake();
    // Synthetic CID sequence tests do not use the handshake-issued spare.
    c.spare_cid = None;
    c.on_new_cid(1, 0, &[0xaa; 8], [1; 16]).unwrap();
    let e = c.on_new_cid(2, 0, &[0xbb; 8], [2; 16]).unwrap_err();
    assert_eq!(e.code, code::CONNECTION_ID_LIMIT_ERROR);

    // Unacknowledged retirements are bounded; exceeding the bound is an
    // error rather than silently forgetting a CID.
    let (mut c, _s, _now) = handshake();
    // Synthetic CID sequence tests do not use the handshake-issued spare.
    c.spare_cid = None;
    let mut seq = 1;
    let r = loop {
        let r = c.on_new_cid(seq, seq, &[seq as u8; 8], [seq as u8; 16]);
        if r.is_err() || seq > 10 {
            break r;
        }
        seq += 1;
    };
    assert_eq!(r.unwrap_err().code, code::CONNECTION_ID_LIMIT_ERROR);
    assert_eq!(seq as usize, RETIRE_LIMIT + 1);
}

#[test]
fn lost_retirement_is_resent_and_ack_frees_budget() {
    let (mut c, mut s, mut now) = handshake();
    // Switch to the actual spare issued by the server during confirmation.
    assert!(c.spare_cid.is_some());
    c.switch_to_spare().unwrap();
    assert_eq!(c.retire_outstanding, 1);
    let mut buf = [0u8; 1500];
    // Lose the packet carrying the RETIRE.
    let n = c.poll_transmit(now, &mut buf).unwrap();
    assert!(n > 0 && c.retire_queue.is_empty());
    let lost_before = c.stats.packets_lost;
    // Then keep traffic flowing so ACK-based loss detection kicks in.
    let sid = c.open_bidi().unwrap();
    for _ in 0..100 {
        let _ = c.stream_write(sid, &[1; 50], false);
        while let Some(n) = c.poll_transmit(now, &mut buf) {
            s.handle_datagram(now, &mut buf[..n]);
        }
        while let Some(n) = s.poll_transmit(now, &mut buf) {
            c.handle_datagram(now, &mut buf[..n]);
        }
        while s.poll_event().is_some() {}
        let mut sink = [0u8; 256];
        while s.stream_read(sid, &mut sink).is_ok_and(|(n, _)| n > 0) {}
        now = now.add_us(30_000);
        c.handle_timeout(now);
        s.handle_timeout(now);
        if c.retire_outstanding == 0 {
            break;
        }
    }
    assert!(
        c.stats.packets_lost > lost_before,
        "RETIRE packet declared lost"
    );
    assert_eq!(c.retire_outstanding, 0);
}

#[test]
fn small_initial_after_accept_is_dropped() {
    let (cc, sc) = cfgs();
    let now = Instant(1_000_000);
    let mut c = Box::new(C::new());
    c.connect(cc, now, rng).unwrap();
    let mut buf = [0u8; 1500];
    let mut s = Box::new(C::new());
    let now = accept_first_flight(&mut s, sc, now, &mut c);
    // Deliver the server's Initial so the client owes an Initial ACK.
    while let Some(m) = s.poll_transmit(now, &mut buf) {
        c.handle_datagram(now, &mut buf[..m].to_vec());
    }
    // Build an *unpadded* client Initial (ACK only) by bypassing the client padding rule.
    c.is_client = false;
    c.spaces[HANDSHAKE].ack_unsent = false;
    let mut out = [0u8; 1500];
    let built = c.build_packet(now, INITIAL, &mut out[..1200], 0, false);
    c.is_client = true;
    assert!(built > 0 && built < 1200, "built {built}");
    let rx_before = s.spaces[INITIAL].largest_rx;
    let bytes_before = s.bytes_rx;
    s.handle_datagram(now, &mut out[..built]);
    assert_eq!(
        s.spaces[INITIAL].largest_rx, rx_before,
        "Initial in <1200-byte datagram processed"
    );
    // Still counted for amplification purposes (RFC 9000 §8.1).
    assert_eq!(s.bytes_rx, bytes_before + built as u64);
    // The same packet padded to 1200 bytes is processed.
    let mut c2 = c;
    let mut out2 = [0u8; 1500];
    c2.spaces[INITIAL].ack_unsent = true;
    let built2 = c2.build_packet(now, INITIAL, &mut out2[..1200], 1200, false);
    assert_eq!(built2, 1200);
    s.handle_datagram(now, &mut out2[..built2]);
    assert!(s.spaces[INITIAL].largest_rx > rx_before);
}

#[test]
fn retry_tag_rejects_oversize_and_retry_token_bound_checked_first() {
    assert_eq!(crate::crypto::retry_tag(&[1; 8], &[0u8; 600]), None);
    assert_eq!(crate::crypto::retry_tag(&[1; 21], &[0u8; 10]), None);
    assert!(crate::crypto::retry_tag(&[1; 8], &[0u8; 512]).is_some());

    // A Retry with an oversized token and an all-zero tag is dropped.
    let (cc, _sc) = cfgs();
    let now = Instant(1_000_000);
    let mut c = Box::new(C::new());
    c.connect(cc, now, rng).unwrap();
    let mut pkt = Vec::new();
    pkt.push(0xf0);
    pkt.extend_from_slice(&VERSION_1.to_be_bytes());
    pkt.push(c.scid.len() as u8);
    pkt.extend_from_slice(c.scid.as_slice());
    pkt.push(8);
    pkt.extend_from_slice(&[9; 8]);
    pkt.extend_from_slice(&[0x55; 600]); // token
    pkt.extend_from_slice(&[0; 16]); // tag
    c.handle_datagram(now, &mut pkt);
    assert!(c.retry_scid.is_none());
    assert!(c.token.is_empty());
}

#[test]
fn server_close_before_client_has_handshake_keys_is_readable() {
    let (cc, sc) = cfgs();
    let now = Instant(1_000_000);
    let mut c = Box::new(C::new());
    c.connect(cc, now, rng).unwrap();
    let mut buf = [0u8; 1500];
    let mut s = Box::new(C::new());
    let now = accept_first_flight(&mut s, sc, now, &mut c);
    assert!(s.tx_ready(HANDSHAKE), "server holds Handshake keys");
    // The server's first flight is lost; the server then fails.
    while s.poll_transmit(now, &mut buf).is_some() {}
    s.fail(now, TransportError::internal("test"));
    let n = s.poll_transmit(now, &mut buf).unwrap();
    assert!(!c.tx_ready(HANDSHAKE), "client has no Handshake keys");
    c.handle_datagram(now, &mut buf[..n]);
    assert_eq!(
        c.close_reason(),
        Some(CloseReason::Peer {
            app: false,
            code: code::INTERNAL_ERROR
        })
    );
}

#[test]
fn duplicate_ack_does_not_postpone_pto() {
    let (mut c, mut s, mut now) = handshake();
    let mut buf = [0u8; 1500];
    // Settle: every client packet so far gets acknowledged.
    let sid = c.open_bidi().unwrap();
    c.stream_write(sid, b"settle", false).unwrap();
    for _ in 0..20 {
        while let Some(n) = c.poll_transmit(now, &mut buf) {
            s.handle_datagram(now, &mut buf[..n]);
        }
        while let Some(n) = s.poll_transmit(now, &mut buf) {
            c.handle_datagram(now, &mut buf[..n]);
        }
        now = now.add_us(30_000);
        c.handle_timeout(now);
        s.handle_timeout(now);
    }
    assert!(c.spaces[APP].largest_acked.is_some_and(|l| l >= 1));
    c.stream_write(sid, b"x", false).unwrap();
    while c.poll_transmit(now, &mut buf).is_some() {} // lost
    let anchor = c.pto_anchor;
    let later = now.add_us(5_000);
    // An ACK for an already-acknowledged packet (pn 0) acknowledges nothing new.
    let mut payload = [0u8; 32];
    let mut w = Writer::new(&mut payload);
    frame::write_ack(&mut w, core::iter::once(0u64..1u64), 0, 32).unwrap();
    let n = w.len();
    assert!(c.process_frames(later, APP, &payload[..n]).is_ok());
    assert_eq!(c.pto_anchor, anchor);
    let _ = &mut s;
}

#[test]
fn config_validation() {
    let alpn_long: &'static [&'static [u8]] = leak([[b'a'; 33].as_slice()]);
    let alpn_empty: &'static [&'static [u8]] = leak([b"".as_slice()]);
    let alpn_ok: &'static [&'static [u8]] = leak([b"ok".as_slice()]);
    let mk = |alpn, f: &dyn Fn(&mut Config<'static>)| {
        let mut c = Config::new(alpn);
        c.peer_auth = PeerAuth::InsecureAcceptAnyServer;
        f(&mut c);
        let c = leak(c);
        let mut conn = Box::new(C::new());
        conn.connect(c, Instant(0), rng)
    };
    assert!(mk(alpn_ok, &|_| {}).is_ok());
    assert!(mk(alpn_long, &|_| {}).is_err());
    assert!(mk(alpn_empty, &|_| {}).is_err());
    assert!(mk(alpn_ok, &|c| c.idle_timeout_ms = u64::MAX).is_err());
    assert!(mk(alpn_ok, &|c| c.keep_alive_ms = u64::MAX).is_err());
    assert!(mk(alpn_ok, &|c| c.initial_rtt_ms = 0).is_err());
    assert!(mk(alpn_ok, &|c| c.max_udp_payload_size = 70_000).is_err());
    let mut idle = Box::new(C::new());
    idle.close(Instant(0), 1, "x");
    assert!(idle.close_reason().is_none());
}

#[test]
fn accept_retried_validates_address_and_sets_tps() {
    let (cc, sc) = cfgs();
    let now = Instant(1_000_000);
    let mut c = Box::new(C::new());
    c.connect(cc, now, rng).unwrap();
    let odcid = c.odcid;
    let mut buf = [0u8; 1500];
    let n = c.poll_transmit(now, &mut buf).unwrap();
    // Too-short original DCID is refused outright.
    let mut s = Box::new(C::new());
    assert!(
        s.accept_retried(
            sc,
            now,
            &mut buf[..n].to_vec(),
            ConnectionId::new(&[1; 4]).unwrap(),
            rng
        )
        .is_err()
    );
    let mut s = Box::new(C::new());
    let fake_original = ConnectionId::new(&[0x42; 8]).unwrap();
    s.accept_retried(sc, now, &mut buf[..n].to_vec(), fake_original, rng)
        .unwrap();
    assert!(s.address_validated);
    assert_eq!(s.tp_odcid, fake_original);
    assert_eq!(s.retry_scid, Some(odcid));
    // Plain accept: unvalidated, original DCID is the packet's DCID, no retry TP.
    let mut s2 = Box::new(C::new());
    s2.accept(sc, now, &mut buf[..n].to_vec(), rng).unwrap();
    assert!(!s2.address_validated);
    assert_eq!(s2.tp_odcid, odcid);
    assert_eq!(s2.retry_scid, None);
}
