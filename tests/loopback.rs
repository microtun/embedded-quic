mod common;
use common::*;
use embedded_quic::*;

fn configs(
    mutual: bool,
) -> (
    &'static Config<'static>,
    &'static Config<'static>,
    [u8; 65],
    [u8; 65],
) {
    configs_for_version(mutual, Version::V1)
}

fn configs_for_version(
    mutual: bool,
    version: Version,
) -> (
    &'static Config<'static>,
    &'static Config<'static>,
    [u8; 65],
    [u8; 65],
) {
    let sid = identity();
    let cid = identity();
    let spk = leak([sid.public_key()]);
    let cpk = leak([cid.public_key()]);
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
    (leak(c), leak(s), sid.public_key(), cid.public_key())
}

fn drain<const S: usize, const B: usize, const P: usize, const M: usize>(
    c: &mut Connection<'_, S, B, P, M>,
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
    assert_eq!(p.client.peer_public_key(), Some(&spk));
    assert_eq!(p.server.peer_public_key(), None);
    assert_eq!(p.client.alpn(), b"test");
    assert!(drain(&mut p.client).contains(&Event::Connected));
    assert!(drain(&mut p.server).contains(&Event::Connected));
}

#[test]
fn handshake_mutual_auth() {
    let (c, s, spk, cpk) = configs(true);
    let mut p = Pair::new(c, s);
    p.run_until(2000, |p| {
        p.client.is_handshake_confirmed() && p.server.is_established()
    });
    assert_eq!(p.client.peer_public_key(), Some(&spk));
    assert_eq!(p.server.peer_public_key(), Some(&cpk));
}

#[test]
fn wrong_pin_rejected() {
    let (_, s, _, _) = configs(false);
    let other = leak([identity().public_key()]);
    let alpn: &'static [&'static [u8]] = leak([b"test".as_slice()]);
    let mut c = Config::new(alpn);
    c.peer_auth = PeerAuth::Pinned(other);
    let mut p = Pair::new(leak(c), s);
    p.run_until(5000, |p| {
        p.client.close_reason().is_some() && p.server.close_reason().is_some()
    });
    assert!(
        matches!(p.client.close_reason(), Some(CloseReason::LocalError(e)) if e.code == 0x100 + 42)
    );
    assert!(matches!(
        p.server.close_reason(),
        Some(CloseReason::Peer {
            app: false,
            code: 0x12a
        })
    ));
}

#[test]
fn mutual_auth_missing_client_key() {
    let (_, s, spk, _) = configs(true);
    let alpn: &'static [&'static [u8]] = leak([b"test".as_slice()]);
    let mut c = Config::new(alpn);
    c.peer_auth = PeerAuth::Pinned(leak([spk]));
    let mut p = Pair::new(leak(c), s);
    p.run_until(5000, |p| p.client.close_reason().is_some());
}

fn transfer<const S: usize, const B: usize, const P: usize, const M: usize>(
    p: &mut TunedPair<S, B, P, M>,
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
        let mut b = [0u8; 200];
        if let Ok((n, fin)) = p.client.stream_read(id, &mut b) {
            assert_eq!(&b[..n], &echoed[..n]);
            client_fin = fin;
        }
        client_fin
    });
    assert_eq!(got, data);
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
    assert_eq!(p.client.peer_public_key(), Some(&spk));
    assert_eq!(p.server.peer_public_key(), Some(&cpk));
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
    let mut compact = TunedPair::<1, 1025, 20, { bitmap_bytes(1025) }>::new(c, s);
    compact.drop = Box::new(|_, i| i % 13 == 0);
    transfer(&mut compact, 30_000);

    // Larger buffers and packet table are not constrained by the old defaults.
    let mut wide = TunedPair::<1, 16384, 80, { bitmap_bytes(16384) }>::new(c, s);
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
    p.run_until(2000, |p| p.client.is_handshake_confirmed());
    // need an acked packet in the current phase first
    let id = p.client.open_bidi().unwrap();
    p.client.stream_write(id, b"one", false).unwrap();
    p.run_until(2000, |p| p.client.initiate_key_update().is_ok());
    p.client.stream_write(id, b"two", true).unwrap();
    let mut got = vec![];
    p.run_until(5000, |p| {
        while let Some(e) = p.server.poll_event() {
            let _ = e;
        }
        let mut b = [0u8; 16];
        let r = p.server.stream_read(id, &mut b);
        if let Ok((n, _)) = r {
            got.extend_from_slice(&b[..n]);
        }
        got == b"onetwo"
    });
    // and the server can update too, once it has had a packet acked in its new phase
    let sid = p.server.open_bidi().unwrap();
    p.server.stream_write(sid, b"x", false).unwrap();
    p.run_until(2000, |p| p.server.initiate_key_update().is_ok());
    p.server.stream_write(sid, b"y", true).unwrap();
    p.run_until(2000, |p| {
        while p.client.poll_event().is_some() {}
        let mut b = [0u8; 4];
        matches!(p.client.stream_read(sid, &mut b), Ok((_, true)))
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
    let mut done = 0;
    let mut sids = vec![];
    p.run_until(5000, |p| {
        while let Some(e) = p.server.poll_event() {
            if let Event::StreamOpened(s) = e {
                sids.push(s);
            }
        }
        for s in &sids {
            let mut buf = [0u8; 4];
            if let Ok((1, true)) = p.server.stream_read(*s, &mut buf) {
                p.server
                    .stream_write(*s, b"ok", true)
                    .unwrap_or_else(|_| panic!("{s:?}"));
            }
        }
        for s in [a, b] {
            let mut buf = [0u8; 4];
            if let Ok((2, true)) = p.client.stream_read(s, &mut buf) {
                done += 1;
            }
        }
        while p.client.poll_event().is_some() {}
        done == 2
    });
    // credit returns once streams are fully closed
    // (slots are only recycled after their events have been drained)
    p.run_until(5000, |p| {
        while p.client.poll_event().is_some() {}
        while p.server.poll_event().is_some() {}
        p.client.open_bidi().is_ok()
    });
}

#[test]
fn connection_size() {
    eprintln!(
        "size_of::<Connection<4, 2048>>() = {}",
        core::mem::size_of::<Conn>()
    );
    eprintln!(
        "size_of::<Connection<2, 1024>>() = {}",
        core::mem::size_of::<Connection<'static, 2, 1024>>()
    );
}
