use super::retry::{MAX_RETRY_PACKET_LEN, RETRY_TOKEN_LIFETIME_MS};
use super::*;
use crate::PathId;
use crate::crypto;
use crate::packet::{self, HeaderForm, LongType, VERSION_1, VERSION_2, Version};

#[test]
fn version_negotiation() {
    let mut d = [0u8; 1200];
    d[0] = 0xc0;
    d[1..5].copy_from_slice(&0xbabababau32.to_be_bytes());
    d[5] = 8;
    d[6..14].copy_from_slice(&[1; 8]);
    d[14] = 4;
    d[15..19].copy_from_slice(&[2; 4]);
    assert_eq!(peek(&d), Route::UnsupportedVersion { respond: true });
    let mut out = [0u8; 64];
    let n = write_version_negotiation(&[Version::V1, Version::V2], &d, &mut out).unwrap();
    let h = packet::parse_header(&out[..n], 8).unwrap();
    assert_eq!(h.form, HeaderForm::VersionNegotiation);
    assert_eq!(h.dcid, &[2; 4]);
    assert_eq!(h.scid, &[1; 8]);
    assert_eq!(&out[n - 12..n - 8], &VERSION_1.to_be_bytes());
    assert_eq!(&out[n - 8..n - 4], &VERSION_2.to_be_bytes());
}

#[test]
fn version_negotiation_sets_fixed_bit() {
    // RFC 9000 §17.2.1: servers SHOULD set 0x40 in the Unused field so VN
    // packets appear to have the Fixed Bit, whatever the trigger's first byte.
    let mut d = [0u8; 1200];
    d[1..5].copy_from_slice(&0xbabababau32.to_be_bytes());
    d[5] = 8;
    d[14] = 4;
    let mut out = [0u8; 64];
    for first in 0x80..=0xffu8 {
        d[0] = first;
        write_version_negotiation(&[Version::V1], &d, &mut out).unwrap();
        assert_eq!(out[0] & 0xc0, 0xc0, "first byte {first:#04x}");
    }
}

mod admission_tests {
    use super::*;
    use crate::PeerAuth;

    #[test]
    fn protected_initial_with_tls_error_sends_close() {
        static SERVER_ALPN: [&[u8]; 1] = [b"server"];
        static CLIENT_ALPN: [&[u8]; 1] = [b"client"];
        let identity = crate::auth::test_identity(1);
        let mut server_cfg = Config::new(&SERVER_ALPN);
        crate::auth::test_serve(&mut server_cfg, &identity);
        let mut client_cfg = Config::new(&CLIENT_ALPN);
        client_cfg.peer_auth = PeerAuth::InsecureAcceptAnyServer;
        let mut client = Connection::<1, 64>::new();
        client
            .connect(&client_cfg, Instant(0), |b| b.fill(7))
            .unwrap();
        let mut buf = [0; MIN_INITIAL_SIZE];
        let (_, n) = client.poll_transmit(Instant(0), &mut buf).unwrap();
        assert_eq!(n, MIN_INITIAL_SIZE);
        assert!(matches!(
            peek(&buf[..n]),
            Route::Initial {
                acceptable: true,
                ..
            }
        ));

        // Feed identical copies of the complete ClientHello to both paths.
        // Multiple KEM shares can exceed the initial two-packet pacing burst.
        let mut direct = Connection::<1, 64>::new();
        let mut direct_buf = buf;
        let result = direct.accept(&server_cfg, Instant(0), &mut direct_buf[..n], None, |b| {
            b.fill(8)
        });
        assert_eq!(result, Ok(()), "direct accept: {:?}", direct.close_reason());
        let mut ep = Endpoint::new(&server_cfg, ArrayStore::<u8, 1, 1, 64>::new());
        let mut reply = [0; 64];
        let outcome = ep.handle_datagram(Instant(0), 1, &mut buf[..n], &mut reply, |b| b.fill(8));
        let Handled::Accepted(h) = outcome else {
            panic!("valid Initial with TLS error must retain its closing slot; got {outcome:?}")
        };
        let mut now = Instant(0);
        loop {
            while let Some((_, n)) = client.poll_transmit(now, &mut buf) {
                let mut copy = buf;
                direct.handle_datagram(now, PathId::INITIAL, &mut copy[..n]);
                let outcome = ep.handle_datagram(now, 1, &mut buf[..n], &mut reply, |b| b.fill(8));
                assert_eq!(outcome, Handled::Delivered(h));
            }
            let Some(next) = client.initial_pacing_for_test() else {
                break;
            };
            assert!(next > now);
            now = next;
            client.handle_timeout(now);
        }
        assert!(
            matches!(direct.close_reason(), Some(crate::CloseReason::LocalError(e))
            if e.code == 0x178 && e.reason == "tls: no common ALPN"),
            "direct close reason: {:?}",
            direct.close_reason()
        );
        let mut direct_close = [0; MIN_INITIAL_SIZE];
        assert!(
            direct.poll_transmit(now, &mut direct_close).is_some(),
            "direct closing connection must emit a packet"
        );

        let reason = ep.connection(h).unwrap().close_reason();
        assert!(matches!(reason, Some(crate::CloseReason::LocalError(e))
            if e.code == 0x178 && e.reason == "tls: no common ALPN"));
        let (to, n) = ep.poll_transmit(now, &mut buf).unwrap();
        assert_eq!(to, 1);
        client.handle_datagram(now, PathId::INITIAL, &mut buf[..n]);
        assert_eq!(
            client.close_reason(),
            Some(crate::CloseReason::Peer {
                app: false,
                code: 0x178,
            })
        );
        ep.handle_timeout(ep.poll_timeout().unwrap());
        while ep.poll_event().is_some() {}
        assert_eq!(ep.handles().count(), 0);
    }

    #[test]
    fn invalid_initial_does_not_reserve_slot_and_stale_handle_is_rejected() {
        static ALPN: [&[u8]; 1] = [b"test"];
        let identity = crate::auth::test_identity(1);
        let mut server_cfg = Config::new(&ALPN);
        crate::auth::test_serve(&mut server_cfg, &identity);
        server_cfg.handshake_timeout_ms = 5;
        let mut client_cfg = Config::new(&ALPN);
        client_cfg.peer_auth = PeerAuth::InsecureAcceptAnyServer;
        let mut client = Connection::<1, 64>::new();
        client
            .connect(&client_cfg, Instant(0), |b| b.fill(7))
            .unwrap();
        let mut original = [0; MIN_INITIAL_SIZE];
        let (_, n) = client.poll_transmit(Instant(0), &mut original).unwrap();
        assert_eq!(n, MIN_INITIAL_SIZE);
        let mut ep = Endpoint::new(&server_cfg, ArrayStore::<u8, 1, 1, 64>::new());
        let mut reply = [0; 64];
        let mut corrupted = original;
        corrupted[n - 1] ^= 1;
        let mut direct = Connection::<1, 64>::new();
        let mut bad = corrupted;
        assert_eq!(
            direct.accept(&server_cfg, Instant(0), &mut bad, None, |b| b.fill(8)),
            Err(crate::Error::InvalidState)
        );
        assert!(direct.is_closed());
        assert!(direct.poll_transmit(Instant(0), &mut bad).is_none());
        assert_eq!(
            ep.handle_datagram(Instant(0), 1, &mut corrupted, &mut reply, |b| b.fill(8)),
            Handled::Dropped
        );
        assert_eq!(ep.handles().count(), 0);
        let mut first = original;
        let Handled::Accepted(old) =
            ep.handle_datagram(Instant(0), 1, &mut first, &mut reply, |b| b.fill(8))
        else {
            panic!()
        };
        let mut wrong_path = original;
        assert_eq!(
            ep.handle_datagram(Instant(1), 2, &mut wrong_path, &mut reply, |b| b.fill(8)),
            Handled::Dropped
        );
        ep.handle_timeout(Instant(5000));
        while ep.poll_event().is_some() {}
        assert_eq!(ep.handles().count(), 0);
        let mut second = original;
        let Handled::Accepted(new) =
            ep.handle_datagram(Instant(5001), 1, &mut second, &mut reply, |b| b.fill(8))
        else {
            panic!()
        };
        assert_ne!(old, new);
        assert_eq!(old.0, new.0);
        assert!(ep.connection(old).is_none());
        assert!(ep.peer(old).is_none());
        assert!(ep.connection(new).is_some());
    }

    fn retry_setup(version: Version) -> (&'static Config<'static>, &'static Config<'static>) {
        static ALPN: [&[u8]; 1] = [b"test"];
        extern crate std;
        let identity = std::boxed::Box::leak(std::boxed::Box::new(crate::auth::test_identity(1)));
        let mut s = Config::new(&ALPN);
        crate::auth::test_serve(&mut s, identity);
        let mut c = Config::new(&ALPN);
        c.version = version;
        crate::auth::test_trust(&mut c, identity);
        (
            std::boxed::Box::leak(std::boxed::Box::new(c)),
            std::boxed::Box::leak(std::boxed::Box::new(s)),
        )
    }

    fn counter_rng() -> impl FnMut(&mut [u8]) {
        let mut k = 1u8;
        move |b: &mut [u8]| {
            for x in b.iter_mut() {
                k = k.wrapping_mul(31).wrapping_add(7);
                *x = k;
            }
        }
    }

    #[test]
    fn admission_is_bounded_and_recovers_after_window() {
        let (_, sc) = retry_setup(Version::V1);
        let mut ep = Endpoint::new(sc, ArrayStore::<u8, 1, 1, 64>::new());
        ep.set_admission_limits(AdmissionLimits {
            max_pending: 1,
            max_pending_per_address: 1,
            attempts_per_second: 2,
            attempts_per_address_per_second: 1,
        });
        assert!(ep.admit_attempt(Instant(0), 1));
        assert!(!ep.admit_attempt(Instant(1), 1));
        assert!(ep.admit_attempt(Instant(2), 2));
        assert!(!ep.admit_attempt(Instant(3), 3));
        assert!(ep.admit_attempt(Instant(ADMISSION_WINDOW_US), 1));
        ep.set_admission_limits(AdmissionLimits {
            max_pending: 0,
            ..AdmissionLimits::DEFAULT
        });
        assert!(!ep.admit_slot(1));
    }

    #[test]
    fn reset_without_routable_cid_reaches_correct_connection() {
        let (cc, sc) = retry_setup(Version::V1);
        let mut client = Connection::<1, 64>::new();
        client.connect(cc, Instant(0), counter_rng()).unwrap();
        let mut ep = Endpoint::new(sc, ArrayStore::<u8, 1, 1, 64>::new());
        let mut buf = [0; MIN_INITIAL_SIZE];
        let mut reply = [0; MAX_RETRY_PACKET_LEN];
        let (_, n) = client.poll_transmit(Instant(0), &mut buf).unwrap();
        let Handled::Accepted(h) =
            ep.handle_datagram(Instant(0), 1, &mut buf[..n], &mut reply, counter_rng())
        else {
            panic!("initial not accepted")
        };
        ep.connection(h)
            .unwrap()
            .set_reset_token_for_test([0xC3; 16]);
        let mut reset = [0xA5; 32];
        reset[0] = 0x40;
        reset[16..].fill(0xC3);
        assert!(ep.find(&ConnectionId::new(&reset[1..9]).unwrap()).is_none());
        assert_eq!(
            ep.handle_datagram(Instant(1), 2, &mut reset, &mut reply, counter_rng()),
            Handled::Dropped
        );
        assert_eq!(
            ep.handle_datagram(Instant(2), 1, &mut reset, &mut reply, counter_rng()),
            Handled::Delivered(h)
        );
        assert_eq!(
            ep.connection(h).unwrap().close_reason(),
            Some(crate::CloseReason::StatelessReset)
        );
    }

    #[test]
    fn retry_round_trip_then_handshake() {
        retry_round_trip(Version::V1, &[Version::V1], Version::V1);
    }

    #[test]
    fn v2_retry_round_trip_then_handshake() {
        retry_round_trip(Version::V2, &[Version::V2], Version::V2);
    }

    /// RFC 9369 §4.1: the Retry and the Initial that answers it use the
    /// original version; the switch happens afterwards.
    #[test]
    fn retry_round_trip_then_compatible_version_switch() {
        let both = &[Version::V2, Version::V1];
        retry_round_trip(Version::V1, both, Version::V2);
    }

    fn retry_round_trip(version: Version, offer: &'static [Version], negotiated: Version) {
        extern crate std;
        let (cc, sc) = retry_setup(version);
        let mut cc = Config { ..*cc };
        cc.versions = offer;
        let cc = std::boxed::Box::leak(std::boxed::Box::new(cc));
        let mut client = std::boxed::Box::new(Connection::<1, 64>::new());
        client.connect(cc, Instant(0), counter_rng()).unwrap();
        let mut ep = Endpoint::new(sc, ArrayStore::<u8, 1, 1, 64>::new());
        ep.set_retry(Some(RetryTokens::new([9; 32])));
        let mut buf = [0u8; 1500];
        let mut reply = [0u8; MAX_RETRY_PACKET_LEN];
        let (_, n) = client.poll_transmit(Instant(0), &mut buf).unwrap();
        let odcid = ConnectionId::new(packet::parse_header(&buf[..n], LOCAL_CID_LEN).unwrap().dcid)
            .unwrap();
        let Handled::Reply(r) =
            ep.handle_datagram(Instant(0), 1, &mut buf[..n], &mut reply, counter_rng())
        else {
            panic!("expected a Retry")
        };
        assert_eq!(ep.handles().count(), 0, "no state before the token returns");
        // A fragmented ClientHello may produce additional Initials in the
        // first pacing burst. A stateless server replies to them too; the
        // client must ignore later Retries (RFC 9000 §17.2.5.2).
        let mut stray = [0u8; MAX_RETRY_PACKET_LEN];
        let mut stray_len = None;
        while let Some((_, n)) = client.poll_transmit(Instant(0), &mut buf) {
            let Handled::Reply(r) =
                ep.handle_datagram(Instant(0), 1, &mut buf[..n], &mut stray, counter_rng())
            else {
                panic!("expected a Retry for the rest of the first flight")
            };
            stray_len = Some(r);
        }
        // Even a Retry with a valid integrity tag must be ignored when its
        // version differs from the original Initial.
        let wrong_version = match version {
            Version::V1 => Version::V2,
            Version::V2 => Version::V1,
        };
        let mut wrong = reply;
        wrong[0] = (wrong[0] & !0x30)
            | (wrong_version.long_type(LongType::Retry) << packet::LONG_TYPE_SHIFT);
        wrong[1..5].copy_from_slice(&wrong_version.wire().to_be_bytes());
        let tag_at = r - crypto::TAG_LEN;
        let tag = crypto::retry_tag(wrong_version, odcid.as_slice(), &wrong[..tag_at]).unwrap();
        wrong[tag_at..r].copy_from_slice(&tag);
        client.handle_datagram(Instant(1), PathId::INITIAL, &mut wrong[..r]);
        assert!(client.poll_transmit(Instant(1), &mut buf).is_none());
        client.handle_datagram(Instant(1), PathId::INITIAL, &mut reply[..r]);
        if let Some(n) = stray_len {
            let accepted_retry = client.retry_scid_for_test();
            assert!(accepted_retry.is_some());
            client.handle_datagram(Instant(1), PathId::INITIAL, &mut stray[..n]);
            assert_eq!(
                client.retry_scid_for_test(),
                accepted_retry,
                "second Retry must be ignored"
            );
        }
        let mut now = Instant(1);
        let mut accepted = None;
        // Fragmented hellos and authentication flights can need several bursts.
        for _ in 0..2000 {
            while let Some((_, n)) = client.poll_transmit(now, &mut buf) {
                match ep.handle_datagram(now, 1, &mut buf[..n], &mut reply, counter_rng()) {
                    Handled::Accepted(h) => accepted = Some(h),
                    Handled::Reply(_) => panic!("second Retry"),
                    _ => {}
                }
            }
            while let Some((_, n)) = ep.poll_transmit(now, &mut buf) {
                client.handle_datagram(now, PathId::INITIAL, &mut buf[..n]);
            }
            now = now.add_us(1000);
            if client.is_handshake_confirmed() {
                break;
            }
        }
        assert_eq!(client.version(), negotiated);
        assert_eq!(
            ep.connection(accepted.unwrap()).unwrap().version(),
            negotiated
        );
        assert!(
            client.is_handshake_confirmed(),
            "client verified retry_source_connection_id"
        );
    }

    #[test]
    fn retry_budget_is_capped_and_separate_from_admission() {
        extern crate std;
        let (cc, sc) = retry_setup(Version::V1);
        let mut client = std::boxed::Box::new(Connection::<1, 64>::new());
        client.connect(cc, Instant(0), counter_rng()).unwrap();
        let mut ep = Endpoint::new(sc, ArrayStore::<u8, 1, 1, 64>::new());
        ep.set_retry(Some(RetryTokens::new([9; 32])));
        ep.set_retry_limit(2);
        // A one-attempt handshake budget: Retry traffic must not consume it.
        ep.set_admission_limits(AdmissionLimits {
            attempts_per_second: 1,
            attempts_per_address_per_second: 1,
            ..AdmissionLimits::DEFAULT
        });
        let mut first = [0u8; 1500];
        let (_, n) = client.poll_transmit(Instant(0), &mut first).unwrap();
        let mut reply = [0u8; MAX_RETRY_PACKET_LEN];
        let no_rng = |_: &mut [u8]| -> () { panic!("RNG drawn past the Retry budget") };
        for from in [1, 2] {
            let mut d = first;
            assert!(matches!(
                ep.handle_datagram(Instant(0), from, &mut d[..n], &mut reply, counter_rng()),
                Handled::Reply(_)
            ));
        }
        // Over budget: dropped before any RNG or crypto work, from any address.
        let mut d = first;
        assert_eq!(
            ep.handle_datagram(Instant(1), 3, &mut d[..n], &mut reply, no_rng),
            Handled::Dropped
        );
        // The window rolls over.
        let window = Instant(ADMISSION_WINDOW_US);
        let mut d = first;
        let Handled::Reply(r) =
            ep.handle_datagram(window, 1, &mut d[..n], &mut reply, counter_rng())
        else {
            panic!("Retry budget did not recover after the window")
        };
        let mut spare = [0u8; MAX_RETRY_PACKET_LEN];
        let mut d = first;
        assert!(matches!(
            ep.handle_datagram(window, 2, &mut d[..n], &mut spare, counter_rng()),
            Handled::Reply(_)
        ));
        let mut d = first;
        assert_eq!(
            ep.handle_datagram(window, 3, &mut d[..n], &mut spare, no_rng),
            Handled::Dropped
        );
        // With the Retry budget exhausted, a client holding a valid token is
        // still admitted: the two budgets are independent.
        let now = window.add_us(1);
        client.handle_datagram(now, PathId::INITIAL, &mut reply[..r]);
        let mut second = [0u8; 1500];
        let (_, n) = client.poll_transmit(now, &mut second).unwrap();
        assert!(matches!(
            ep.handle_datagram(now, 1, &mut second[..n], &mut reply, counter_rng()),
            Handled::Accepted(_)
        ));
    }

    #[test]
    fn zero_retry_budget_sends_no_retries() {
        let (cc, sc) = retry_setup(Version::V1);
        let mut client = Connection::<1, 64>::new();
        client.connect(cc, Instant(0), counter_rng()).unwrap();
        let mut ep = Endpoint::new(sc, ArrayStore::<u8, 1, 1, 64>::new());
        ep.set_retry(Some(RetryTokens::new([9; 32])));
        ep.set_retry_limit(0);
        let mut d = [0u8; 1500];
        let (_, n) = client.poll_transmit(Instant(0), &mut d).unwrap();
        let mut reply = [0u8; MAX_RETRY_PACKET_LEN];
        assert_eq!(
            ep.handle_datagram(Instant(0), 1, &mut d[..n], &mut reply, counter_rng()),
            Handled::Dropped
        );
        assert_eq!(ep.handles().count(), 0);
    }

    /// A server connection whose ALPN check failed: closing, one `Closed` event.
    fn add_rejected_connection(
        ep: &mut Endpoint<'static, u8, ArrayStore<'static, u8, 2, 1, 64>, 1, 64>,
        from: u8,
        now: &mut Instant,
    ) -> ConnHandle {
        extern crate std;
        static OTHER_ALPN: [&[u8]; 1] = [b"other"];
        let mut cfg = Config::new(&OTHER_ALPN);
        cfg.peer_auth = PeerAuth::InsecureAcceptAnyServer;
        let cfg = std::boxed::Box::leak(std::boxed::Box::new(cfg));
        let mut client = std::boxed::Box::new(Connection::<1, 64>::new());
        client.connect(cfg, *now, |b| b.fill(7)).unwrap();
        let mut buf = [0u8; 1500];
        let mut reply = [0u8; MAX_RETRY_PACKET_LEN];
        let mut accepted = None;
        loop {
            while let Some((_, n)) = client.poll_transmit(*now, &mut buf) {
                if let Handled::Accepted(h) =
                    ep.handle_datagram(*now, from, &mut buf[..n], &mut reply, |b| b.fill(8))
                {
                    accepted = Some(h);
                }
            }
            let Some(next) = client.initial_pacing_for_test() else {
                break;
            };
            *now = next;
            client.handle_timeout(*now);
        }
        let h = accepted.unwrap();
        assert!(matches!(
            ep.connection(h).unwrap().close_reason(),
            Some(crate::CloseReason::LocalError(_))
        ));
        h
    }

    #[test]
    fn poll_event_is_round_robin_across_connections() {
        extern crate std;
        let (cc, sc) = retry_setup(Version::V1);
        let mut ep = Endpoint::new(sc, ArrayStore::<u8, 2, 1, 64>::new());
        // Slot 0: a completed handshake, so it has several pending events.
        let mut client = std::boxed::Box::new(Connection::<1, 64>::new());
        client.connect(cc, Instant(0), counter_rng()).unwrap();
        let mut buf = [0u8; 1500];
        let mut reply = [0u8; MAX_RETRY_PACKET_LEN];
        let mut now = Instant(0);
        let mut busy = None;
        for _ in 0..2000 {
            while let Some((_, n)) = client.poll_transmit(now, &mut buf) {
                if let Handled::Accepted(h) =
                    ep.handle_datagram(now, 1, &mut buf[..n], &mut reply, counter_rng())
                {
                    busy = Some(h);
                }
            }
            while let Some((_, n)) = ep.poll_transmit(now, &mut buf) {
                client.handle_datagram(now, PathId::INITIAL, &mut buf[..n]);
            }
            if client.is_handshake_confirmed()
                && ep
                    .connection(busy.unwrap())
                    .unwrap()
                    .is_handshake_confirmed()
            {
                break;
            }
            now = now.add_us(1000);
        }
        let busy = busy.unwrap();
        // Slot 1: a connection with a single pending event.
        let other = add_rejected_connection(&mut ep, 2, &mut now);
        assert_eq!((busy.0, other.0), (0, 1));

        let mut order = std::vec::Vec::new();
        while let Some((h, e)) = ep.poll_event() {
            order.push((h, e));
        }
        assert!(order.len() >= 3, "events: {order:?}");
        assert_eq!(order.iter().filter(|(h, _)| *h == other).count(), 1);
        // The single-event connection is served second, not after every
        // event of the busier slot 0.
        assert_eq!(order[0].0, busy, "events: {order:?}");
        assert_eq!(order[1].0, other, "events: {order:?}");
        assert!(matches!(order[1].1, Event::Closed(_)));
    }

    #[test]
    fn closed_slot_is_reclaimed_without_another_poll_event() {
        let (_, sc) = retry_setup(Version::V1);
        let mut ep = Endpoint::new(sc, ArrayStore::<u8, 2, 1, 64>::new());
        let mut now = Instant(0);
        let h = add_rejected_connection(&mut ep, 1, &mut now);
        // The application consumes the Closed event while the connection is
        // still closing, then stops calling poll_event.
        assert!(matches!(ep.poll_event(), Some((e, Event::Closed(_))) if e == h));
        assert!(ep.poll_event().is_none());
        let mut buf = [0u8; 1500];
        while ep.poll_transmit(now, &mut buf).is_some() {}
        assert!(!ep.connection(h).unwrap().is_closed());
        // Timers alone finish the close and release the slot.
        for _ in 0..100 {
            let Some(t) = ep.poll_timeout() else { break };
            ep.handle_timeout(t);
        }
        assert!(ep.connection(h).is_none());
        assert_eq!(ep.handles().count(), 0);
    }

    #[test]
    fn undelivered_closed_event_keeps_its_slot() {
        let (_, sc) = retry_setup(Version::V1);
        let mut ep = Endpoint::new(sc, ArrayStore::<u8, 2, 1, 64>::new());
        let mut now = Instant(0);
        let h = add_rejected_connection(&mut ep, 1, &mut now);
        let mut buf = [0u8; 1500];
        while ep.poll_transmit(now, &mut buf).is_some() {}
        for _ in 0..100 {
            let Some(t) = ep.poll_timeout() else { break };
            ep.handle_timeout(t);
        }
        // Fully closed, but its Closed event has not been returned yet.
        assert!(ep.connection(h).unwrap().is_closed());
        let (e, ev) = ep.poll_event().unwrap();
        assert_eq!(e, h);
        assert!(matches!(ev, Event::Closed(_)));
        // Still inspectable right after its last event is returned.
        assert!(ep.connection(h).is_some());
        assert!(ep.poll_event().is_none());
        assert!(ep.connection(h).is_none());
    }

    #[test]
    fn retry_token_rejections() {
        let (cc, sc) = retry_setup(Version::V1);
        let rt = RetryTokens::new([9; 32]);
        let mut client = Connection::<1, 64>::new();
        client.connect(cc, Instant(0), counter_rng()).unwrap();
        let mut first = [0u8; 1500];
        let (_, n) = client.poll_transmit(Instant(0), &mut first).unwrap();
        assert_eq!(
            rt.validate(Instant(0), &1u8, &first[..n]),
            TokenCheck::Absent
        );
        let mut retry = [0u8; MAX_RETRY_PACKET_LEN];
        let r = rt
            .write_retry(Instant(0), &1u8, &first[..n], &[5; 8], &mut retry)
            .unwrap();
        client.handle_datagram(Instant(1), PathId::INITIAL, &mut retry[..r]);
        let mut second = [0u8; 1500];
        let (_, n) = client.poll_transmit(Instant(1), &mut second).unwrap();
        let d = &second[..n];
        let h = packet::parse_header(d, LOCAL_CID_LEN).unwrap();
        let odcid = packet::parse_header(&first, LOCAL_CID_LEN).unwrap().dcid;
        assert_eq!(
            rt.validate(Instant(2), &1u8, d),
            TokenCheck::Valid(ConnectionId::new(odcid).unwrap())
        );
        // Re-label the Initial as v2 without changing its token. The token
        // must fail even though its CID and address are unchanged.
        let mut switched = second;
        switched[0] = (switched[0] & !0x30) | 0x10;
        switched[1..5].copy_from_slice(&VERSION_2.to_be_bytes());
        assert_eq!(
            rt.validate(Instant(2), &1u8, &switched[..n]),
            TokenCheck::Invalid
        );
        // Another address, another key, or too late.
        assert_eq!(rt.validate(Instant(2), &2u8, d), TokenCheck::Invalid);
        assert_eq!(
            RetryTokens::new([8; 32]).validate(Instant(2), &1u8, d),
            TokenCheck::Invalid
        );
        let late = Instant(RETRY_TOKEN_LIFETIME_MS * 1000 + 1);
        assert_eq!(rt.validate(late, &1u8, d), TokenCheck::Invalid);
        // Tampered token byte (MAC fails).
        let tok_at = h.token.as_ptr() as usize - d.as_ptr() as usize;
        let mut bad = second;
        bad[tok_at + 3] ^= 1;
        assert_eq!(
            rt.validate(Instant(2), &1u8, &bad[..n]),
            TokenCheck::Invalid
        );
        // A token bound to a different Retry SCID (datagram DCID) fails.
        let mut other_dcid = second;
        other_dcid[6] ^= 1;
        assert_eq!(
            rt.validate(Instant(2), &1u8, &other_dcid[..n]),
            TokenCheck::Invalid
        );

        // Through the Endpoint: an invalid token is dropped, never accepted.
        let mut ep = Endpoint::new(sc, ArrayStore::<u8, 1, 1, 64>::new());
        ep.set_retry(Some(RetryTokens::new([9; 32])));
        let mut reply = [0u8; MAX_RETRY_PACKET_LEN];
        let mut spoofed = second;
        assert_eq!(
            ep.handle_datagram(Instant(2), 2, &mut spoofed[..n], &mut reply, counter_rng()),
            Handled::Dropped
        );
        assert_eq!(ep.handles().count(), 0);
        let mut real = second;
        assert!(matches!(
            ep.handle_datagram(Instant(2), 1, &mut real[..n], &mut reply, counter_rng()),
            Handled::Accepted(_)
        ));
    }
}
