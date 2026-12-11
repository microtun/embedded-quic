//! Loopback handshakes and streams over raw public keys.

mod common;
use common::*;
use embedded_quic::*;

type Configs = (
    &'static Config<'static>,
    &'static Config<'static>,
    [u8; 32],
    [u8; 32],
);

fn configs(mutual: bool) -> Configs {
    configs_for_version(mutual, Version::V1)
}

fn configs_for_version(mutual: bool, version: Version) -> Configs {
    configs_with(mutual, version, KEY_KINDS[0], KEY_KINDS[0])
}

/// Returns (client, server, server SPKI hash, client SPKI hash).
fn configs_with(mutual: bool, version: Version, server: KeyKind, client: KeyKind) -> Configs {
    let sid = identity_of(server);
    let cid = identity_of(client);
    let spk = leak([sid.spki_sha256()]);
    let cpk = leak([cid.spki_sha256()]);
    let alpn: &'static [&'static [u8]] = leak([b"test".as_slice()]);
    let mut c = Config::new(alpn);
    c.version = version;
    c.peer_auth = PeerAuth::Pinned(spk);
    c.server_name = Some("example.com");
    if mutual {
        c.identity = Some(cid);
    }
    let mut s = Config::new(alpn);
    s.identity = Some(sid);
    if mutual {
        s.peer_auth = PeerAuth::Pinned(cpk);
    }
    (leak(c), leak(s), sid.spki_sha256(), cid.spki_sha256())
}

fn drain<const S: usize, const B: usize, const P: usize>(
    c: &mut Connection<'_, S, B, P>,
) -> Vec<Event> {
    let mut v = vec![];
    while let Some(e) = c.poll_event() {
        v.push(e);
    }
    v
}

#[test]
fn handshake_server_auth() {
    let (c, s, spk, _) = configs(false);
    let mut p = Pair::new(c, s);
    p.run_until(2000, |p| {
        p.client.is_handshake_confirmed() && p.server.is_established()
    });
    assert_eq!(p.client.peer_spki_sha256(), Some(&spk));
    assert_eq!(p.server.peer_spki_sha256(), None);
    assert_eq!(p.client.alpn(), b"test");
    assert!(drain(&mut p.client).contains(&Event::Connected));
    assert!(drain(&mut p.server).contains(&Event::Connected));
}

/// Keep same-algorithm and cyclic mixed-algorithm pairings in the fast suite.
#[test]
fn handshake_mutual_auth_representative_key_type_pairs() {
    handshake_mutual_auth_key_type_pairs(false);
}

/// The remaining mixed pairings, run by the extended CI step.
#[test]
#[ignore = "extended authentication matrix"]
fn handshake_mutual_auth_remaining_key_type_pairs() {
    handshake_mutual_auth_key_type_pairs(true);
}

fn handshake_mutual_auth_key_type_pairs(extended: bool) {
    for (i, &server) in KEY_KINDS.iter().enumerate() {
        for (j, &client) in KEY_KINDS.iter().enumerate() {
            let representative = i == j || j == (i + 1) % KEY_KINDS.len();
            if representative == extended {
                continue;
            }
            let (c, s, spk, cpk) = configs_with(true, Version::V1, server, client);
            let mut p = Pair::new(c, s);
            p.run_until(2000, |p| {
                p.client.is_handshake_confirmed() && p.server.is_established()
            });
            assert_eq!(
                p.client.peer_spki_sha256(),
                Some(&spk),
                "{server:?}/{client:?}"
            );
            assert_eq!(
                p.server.peer_spki_sha256(),
                Some(&cpk),
                "{server:?}/{client:?}"
            );
        }
    }
}

#[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87"))]
#[test]
fn ml_dsa_handshakes_with_loss() {
    let kinds = [
        #[cfg(feature = "ml-dsa-44")]
        KeyKind::MlDsa44,
        #[cfg(feature = "ml-dsa-65")]
        KeyKind::MlDsa65,
        #[cfg(feature = "ml-dsa-87")]
        KeyKind::MlDsa87,
    ];
    for kind in kinds {
        for version in [Version::V1, Version::V2] {
            let (c, s, spk, cpk) = configs_with(true, version, kind, kind);
            let mut p = Pair::new(c, s);
            let mut server_packets = 0;
            p.drop = Box::new(move |from_client, _| {
                if !from_client {
                    server_packets += 1;
                    return server_packets == 2;
                }
                false
            });
            p.run_until(60_000, |p| {
                p.client.is_handshake_confirmed() && p.server.is_established()
            });
            assert_eq!(
                p.client.peer_spki_sha256(),
                Some(&spk),
                "{kind:?}/{version:?}"
            );
            assert_eq!(
                p.server.peer_spki_sha256(),
                Some(&cpk),
                "{kind:?}/{version:?}"
            );
        }
    }
}

#[test]
fn wrong_pin_rejected_for_all_key_types() {
    for &kind in KEY_KINDS {
        let (_, s, spk, _) = configs_with(false, Version::V1, kind, kind);
        let mut wrong_pin = spk;
        wrong_pin[0] ^= 1;
        let mut c = Config::new(s.alpn);
        c.peer_auth = PeerAuth::Pinned(leak([wrong_pin]));
        let mut p = Pair::new(leak(c), s);
        p.run_until(5000, |p| {
            p.client.close_reason().is_some() && p.server.close_reason().is_some()
        });
        assert!(
            matches!(p.client.close_reason(), Some(CloseReason::LocalError(e)) if e.code == 0x12a),
            "{kind:?}: {:?}",
            p.client.close_reason()
        );
        assert_eq!(
            p.server.close_reason(),
            Some(CloseReason::Peer {
                app: false,
                code: 0x12a
            }),
            "{kind:?}"
        );
    }
}

#[test]
fn mutual_auth_missing_client_key() {
    let (_, s, spk, _) = configs(true);
    let alpn: &'static [&'static [u8]] = leak([b"test".as_slice()]);
    let mut c = Config::new(alpn);
    c.peer_auth = PeerAuth::Pinned(leak([spk]));
    let mut p = Pair::new(leak(c), s);
    p.run_until(5000, |p| {
        p.client.close_reason().is_some() && p.server.close_reason().is_some()
    });
    assert!(matches!(
        p.server.close_reason(),
        Some(CloseReason::LocalError(e))
            if e.code == 0x174 && e.reason == "tls: client cannot send a raw public key"
    ));
    assert_eq!(
        p.client.close_reason(),
        Some(CloseReason::Peer {
            app: false,
            code: 0x174
        })
    );
}

fn transfer<const S: usize, const B: usize, const P: usize>(
    p: &mut TunedPair<S, B, P>,
    size: usize,
) {
    p.run_until(5000, |p| {
        p.client.is_established() && p.server.is_established()
    });
    drain(&mut p.client);
    drain(&mut p.server);
    let id = p.client.open_bidi().unwrap();
    let data: Vec<u8> = (0..size).map(|i| (i * 7 % 251) as u8).collect();
    let mut sent = 0;
    let mut got = Vec::new();
    let mut echoed = Vec::new();
    let mut received_echo = Vec::new();
    let mut server_fin = false;
    let mut client_fin = false;
    let mut server_stream = None;
    p.run_until(120_000, |p| {
        if sent < data.len()
            && let Ok(n) = p.client.stream_write(id, &data[sent..], true)
        {
            sent += n;
        }
        while let Some(e) = p.server.poll_event() {
            if let Event::StreamOpened(s) = e {
                server_stream = Some(s);
            }
        }
        if let Some(s) = server_stream {
            let mut b = [0u8; 700];
            while !server_fin {
                match p.server.stream_read(s, &mut b) {
                    Ok((n, fin)) => {
                        got.extend_from_slice(&b[..n]);
                        server_fin = fin;
                    }
                    Err(_) => break,
                }
            }
            if server_fin && echoed.is_empty() {
                // echo back a short digest
                echoed = got.iter().rev().take(100).copied().collect();
                p.server.stream_write(s, &echoed, true).unwrap();
            }
        }
        drain(&mut p.client);
        // Force partial reads even for the short echo.
        let mut b = [0u8; 17];
        if let Ok((n, fin)) = p.client.stream_read(id, &mut b) {
            received_echo.extend_from_slice(&b[..n]);
            client_fin = fin;
        }
        client_fin
    });
    assert_eq!(got, data);
    let expected_echo: Vec<_> = data.iter().rev().take(100).copied().collect();
    assert_eq!(received_echo, expected_echo);
}

#[test]
fn stream_transfer() {
    let (c, s, _, _) = configs(false);
    let mut p = Pair::new(c, s);
    transfer(&mut p, 50_000);
}

#[test]
fn v2_handshake_and_stream_transfer() {
    let (c, s, spk, cpk) = configs_for_version(true, Version::V2);
    assert_eq!(s.version, Version::V1);
    let mut p = Pair::new(c, s);
    transfer(&mut p, 50_000);
    assert_eq!(p.client.version(), Version::V2);
    assert_eq!(p.server.version(), Version::V2);
    assert_eq!(p.client.peer_spki_sha256(), Some(&spk));
    assert_eq!(p.server.peer_spki_sha256(), Some(&cpk));
}

#[test]
fn stream_transfer_with_loss() {
    let (c, s, _, _) = configs(true);
    let mut p = Pair::new(c, s);
    let mut x: u64 = 12345;
    p.drop = Box::new(move |_, _| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x.is_multiple_of(10) // 10% loss
    });
    transfer(&mut p, 30_000);
}

#[test]
fn tuned_stream_transfer_with_loss() {
    let (base, s, _, _) = configs(false);
    // The client has one slot and initiates the stream itself. Do not reserve
    // that slot for a peer-initiated stream.
    let mut c = Config::new(base.alpn);
    c.peer_auth = base.peer_auth;
    c.server_name = base.server_name;
    c.max_remote_bidi_streams = 0;
    let c = leak(c);
    // Small normal tracking table and an odd-sized ring exercise both knobs.
    let mut compact = TunedPair::<1, 1025, 20>::new(c, s);
    compact.drop = Box::new(|_, i| i % 13 == 0);
    transfer(&mut compact, 30_000);

    // Larger buffers and packet table are not constrained by the old defaults.
    let mut wide = TunedPair::<1, 16384, 80>::new(c, s);
    wide.drop = Box::new(|_, i| i % 13 == 0);
    transfer(&mut wide, 100_000);
}

#[test]
fn handshake_with_heavy_early_loss() {
    for k in 1..8u64 {
        let (c, s, _, _) = configs(k % 2 == 0);
        let mut p = Pair::new(c, s);
        p.drop = Box::new(move |_, i| i <= 6 && (i + k) % 2 == 0);
        p.run_until(60_000, |p| {
            p.client.is_handshake_confirmed() && p.server.is_handshake_confirmed()
        });
    }
}

#[test]
fn key_update() {
    key_update_for_version(Version::V1);
}

#[test]
fn v2_key_update() {
    key_update_for_version(Version::V2);
}

fn key_update_for_version(version: Version) {
    let (c, s, _, _) = configs_for_version(false, version);
    let mut p = Pair::new(c, s);
    p.run_until(2000, |p| {
        p.client.is_handshake_confirmed() && p.server.is_handshake_confirmed()
    });
    let client_updates = p.client.stats().key_updates;
    let server_updates = p.server.stats().key_updates;
    // need an acked packet in the current phase first
    let id = p.client.open_bidi().unwrap();
    p.client.stream_write(id, b"one", false).unwrap();
    let mut got = Vec::new();
    p.run_until(2000, |p| {
        drain(&mut p.server);
        let mut b = [0u8; 16];
        if let Ok((n, fin)) = p.server.stream_read(id, &mut b) {
            got.extend_from_slice(&b[..n]);
            assert!(!fin);
        }
        got.len() >= 3
    });
    assert_eq!(got, b"one");
    p.run_until(2000, |p| p.client.initiate_key_update().is_ok());
    p.client.stream_write(id, b"two", true).unwrap();
    p.run_until(5000, |p| {
        drain(&mut p.server);
        let mut b = [0u8; 16];
        if let Ok((n, fin)) = p.server.stream_read(id, &mut b) {
            got.extend_from_slice(&b[..n]);
            return fin;
        }
        false
    });
    assert_eq!(got, b"onetwo");
    p.run_until(2000, |p| {
        p.client.stats().key_updates > client_updates
            && p.server.stats().key_updates > server_updates
    });
    // and the server can update too, once it has had a packet acked in its new phase
    let sid = p.server.open_bidi().unwrap();
    p.server.stream_write(sid, b"x", false).unwrap();
    let mut reverse = Vec::new();
    p.run_until(2000, |p| {
        drain(&mut p.client);
        let mut b = [0u8; 4];
        if let Ok((n, fin)) = p.client.stream_read(sid, &mut b) {
            reverse.extend_from_slice(&b[..n]);
            assert!(!fin);
        }
        !reverse.is_empty()
    });
    assert_eq!(reverse, b"x");
    p.run_until(2000, |p| p.server.initiate_key_update().is_ok());
    p.server.stream_write(sid, b"y", true).unwrap();
    p.run_until(2000, |p| {
        while p.client.poll_event().is_some() {}
        let mut b = [0u8; 4];
        if let Ok((n, fin)) = p.client.stream_read(sid, &mut b) {
            reverse.extend_from_slice(&b[..n]);
            return fin;
        }
        false
    });
    assert_eq!(reverse, b"xy");
    p.run_until(2000, |p| {
        p.client.stats().key_updates == client_updates + 2
            && p.server.stats().key_updates == server_updates + 2
    });
}

#[test]
fn close_and_idle() {
    let (c, s, _, _) = configs(false);
    let mut p = Pair::new(c, s);
    p.run_until(2000, |p| {
        p.client.is_established() && p.server.is_established()
    });
    p.client.close(p.now, 7, "bye");
    p.run_until(5000, |p| p.server.is_closed() && p.client.is_closed());
    assert_eq!(
        p.server.close_reason(),
        Some(CloseReason::Peer { app: true, code: 7 })
    );
    let evs = drain(&mut p.server);
    assert!(evs.contains(&Event::Closed(CloseReason::Peer { app: true, code: 7 })));

    let (c, s, _, _) = configs(false);
    let mut p = Pair::new(c, s);
    p.run_until(2000, |p| {
        p.client.is_established() && p.server.is_established()
    });
    p.drop = Box::new(|_, _| true);
    p.run_until(100_000, |p| p.client.is_closed());
    assert_eq!(p.client.close_reason(), Some(CloseReason::IdleTimeout));
}

#[test]
fn many_streams_and_limits() {
    let (c, s, _, _) = configs(false);
    let mut p = Pair::new(c, s);
    p.run_until(2000, |p| {
        p.client.is_established() && p.server.is_established()
    });
    // server allows 2 remote bidi streams
    let a = p.client.open_bidi().unwrap();
    let b = p.client.open_bidi().unwrap();
    assert_eq!(p.client.open_bidi(), Err(Error::StreamLimit));
    p.client.stream_write(a, b"a", true).unwrap();
    p.client.stream_write(b, b"b", true).unwrap();
    let mut server_opened = [false; 2];
    let mut server_done = [false; 2];
    let mut client_done = [false; 2];
    let mut server_data = [Vec::new(), Vec::new()];
    let mut client_data = [Vec::new(), Vec::new()];
    p.run_until(5000, |p| {
        for e in drain(&mut p.server) {
            if let Event::StreamOpened(s) = e {
                let i = [a, b]
                    .iter()
                    .position(|id| *id == s)
                    .expect("unexpected stream");
                server_opened[i] = true;
            }
        }
        for (i, s) in [a, b].into_iter().enumerate() {
            let mut buf = [0u8; 1];
            if server_opened[i]
                && !server_done[i]
                && let Ok((n, fin)) = p.server.stream_read(s, &mut buf)
            {
                server_data[i].extend_from_slice(&buf[..n]);
                if fin {
                    assert_eq!(server_data[i], [b'a' + i as u8]);
                    assert_eq!(
                        p.server.stream_write(s, &[b'o', b'a' + i as u8], true),
                        Ok(2)
                    );
                    server_done[i] = true;
                }
            }
            if !client_done[i]
                && let Ok((n, fin)) = p.client.stream_read(s, &mut buf)
            {
                client_data[i].extend_from_slice(&buf[..n]);
                if fin {
                    assert_eq!(client_data[i], [b'o', b'a' + i as u8]);
                    client_done[i] = true;
                }
            }
        }
        drain(&mut p.client);
        client_done.into_iter().all(|done| done)
    });
    // credit returns once streams are fully closed
    // (slots are only recycled after their events have been drained)
    p.run_until(5000, |p| {
        while p.client.poll_event().is_some() {}
        while p.server.poll_event().is_some() {}
        p.client.open_bidi().is_ok()
    });
}

fn established_cwnd<const S: usize, const B: usize, const P: usize>(
    p: &mut TunedPair<S, B, P>,
) -> u64 {
    p.run_until(5000, |p| {
        p.client.is_handshake_confirmed() && p.server.is_handshake_confirmed()
    });
    // Drain post-handshake control traffic and delayed ACKs before measuring.
    // This advances the loopback's simulated clock, not wall-clock time.
    let settle_at = p.now.add_us(100_000);
    p.run_until(5000, |p| {
        p.now >= settle_at
            && p.client.stats().bytes_in_flight == 0
            && p.server.stats().bytes_in_flight == 0
    });
    p.client.stats().cwnd
}

#[test]
fn congestion_window_grows_only_when_used() {
    // INITIAL_WINDOW for a 1200-byte datagram (RFC 9002 §7.2).
    const INITIAL_WINDOW: u64 = 12_000;
    // A 2 KiB stream send buffer keeps the sender far below the window.
    let (c, s, _, _) = configs(false);
    let mut p = Pair::new(c, s);
    assert_eq!(p.client.stats().cwnd, INITIAL_WINDOW);
    // TLS CRYPTO traffic can already have grown the congestion window.
    let baseline = established_cwnd(&mut p);
    transfer(&mut p, 200_000);
    assert_eq!(p.client.stats().cwnd, baseline);
    // With a large send buffer the window itself is the limit and grows.
    let (c, s, _, _) = configs(false);
    let mut p = TunedPair::<4, 65536, 48>::new(c, s);
    let baseline = established_cwnd(&mut p);
    transfer(&mut p, 200_000);
    assert!(p.client.stats().cwnd > baseline);
    assert!(p.client.stats().cwnd > 4 * INITIAL_WINDOW);
}

/// Both endpoints of `configs(false)`, switched to CUBIC.
fn cubic_configs() -> (&'static Config<'static>, &'static Config<'static>) {
    let (c, s, _, _) = configs(false);
    let mut cc = Config::new(c.alpn);
    cc.peer_auth = c.peer_auth;
    cc.server_name = c.server_name;
    cc.congestion_control = CongestionControl::Cubic;
    let mut sc = Config::new(s.alpn);
    sc.identity = s.identity;
    sc.congestion_control = CongestionControl::Cubic;
    (leak(cc), leak(sc))
}

#[test]
fn cubic_stream_transfer_with_loss() {
    let (c, s) = cubic_configs();
    let mut p = TunedPair::<4, 65536, 48>::new(c, s);
    p.drop = Box::new(|_, i| i % 17 == 0);
    transfer(&mut p, 300_000);
    assert!(p.client.stats().packets_lost > 0);
    assert!(p.client.stats().cwnd >= 2 * 1200);
}

#[test]
fn cubic_window_grows_only_when_used() {
    let (c, s) = cubic_configs();
    let mut p = Pair::new(c, s);
    let baseline = established_cwnd(&mut p);
    transfer(&mut p, 200_000);
    assert_eq!(p.client.stats().cwnd, baseline);
    let mut p = TunedPair::<4, 65536, 48>::new(c, s);
    let baseline = established_cwnd(&mut p);
    transfer(&mut p, 200_000);
    assert!(p.client.stats().cwnd > baseline);
}
