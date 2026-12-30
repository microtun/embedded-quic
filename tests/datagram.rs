//! Unreliable datagrams (RFC 9221) between two connections in memory.

mod common;
use common::*;
use embedded_quic::*;

/// Datagram queue capacity used by most tests.
const D: usize = 4096;

type DgramPair = TunedPair<4, 2048, 48, D, D>;

fn configs() -> (&'static Config<'static>, &'static Config<'static>) {
    let sid = identity();
    let spk = leak([sid.spki_sha256()]);
    let alpn: &'static [&'static [u8]] = leak([b"dgram".as_slice()]);
    let mut c = Config::new(alpn);
    c.peer_auth = PeerAuth::Pinned(spk);
    let mut s = Config::new(alpn);
    s.identity = Some(sid);
    s.max_remote_uni_streams = 1;
    (leak(c), leak(s))
}

fn established<const DC: usize, const DS: usize>() -> TunedPair<4, 2048, 48, DC, DS> {
    let (c, s) = configs();
    let mut p = TunedPair::new(c, s);
    p.run_until(2000, |p| {
        p.client.is_handshake_confirmed() && p.server.is_established()
    });
    p
}

fn events<const DX: usize>(c: &mut Connection<'_, 4, 2048, 48, DX>) -> Vec<Event> {
    std::iter::from_fn(|| c.poll_event()).collect()
}

fn recv_all<const DX: usize>(c: &mut Connection<'_, 4, 2048, 48, DX>) -> Vec<Vec<u8>> {
    let mut out = vec![];
    let mut buf = [0u8; 2048];
    while let Ok(n) = c.datagram_recv(&mut buf) {
        out.push(buf[..n].to_vec());
    }
    out
}

fn payload(i: usize, len: usize) -> Vec<u8> {
    (0..len).map(|k| (i * 31 + k) as u8).collect()
}

#[test]
fn datagrams_flow_both_ways_in_order() {
    let mut p = established::<D, D>();
    let max = p.client.datagram_max_size().expect("negotiated");
    assert_eq!(p.server.datagram_max_size(), Some(max));
    // One packet minus the worst-case short header, AEAD tag and frame header.
    assert!((1100..1200).contains(&max), "{max}");

    let sizes = [0, 1, 100, max];
    for (i, &len) in sizes.iter().enumerate() {
        p.client.datagram_send(&payload(i, len)).unwrap();
        p.server.datagram_send(&payload(i + 10, len)).unwrap();
    }
    p.run_until(1000, |p| {
        p.client.stats().datagrams_received == 4 && p.server.stats().datagrams_received == 4
    });
    assert!(events(&mut p.server).contains(&Event::DatagramReceived));
    assert!(events(&mut p.client).contains(&Event::DatagramReceived));
    let want_server: Vec<_> = sizes
        .iter()
        .enumerate()
        .map(|(i, &l)| payload(i, l))
        .collect();
    let want_client: Vec<_> = sizes
        .iter()
        .enumerate()
        .map(|(i, &l)| payload(i + 10, l))
        .collect();
    assert_eq!(recv_all(&mut p.server), want_server);
    assert_eq!(recv_all(&mut p.client), want_client);
    // Drained: no further event until more arrive.
    assert!(!events(&mut p.server).contains(&Event::DatagramReceived));
    assert_eq!(p.client.stats().datagrams_sent, 4);
    assert_eq!(p.server.stats().datagrams_received, 4);
    assert_eq!(p.server.stats().datagrams_dropped, 0);
}

#[test]
fn send_errors() {
    let (c, s) = configs();
    let mut p = DgramPair::new(c, s);
    // Before the handshake completes the peer's limit is unknown.
    assert_eq!(p.client.datagram_max_size(), None);
    assert_eq!(p.client.datagram_send(b"early"), Err(Error::InvalidState));
    p.run_until(2000, |p| {
        p.client.is_handshake_confirmed() && p.server.is_established()
    });
    let max = p.client.datagram_max_size().unwrap();
    assert_eq!(
        p.client.datagram_send(&vec![0; max + 1]),
        Err(Error::DatagramTooLarge)
    );
    assert!(!p.client.datagram_send_ready(max + 1));
    // Fill the send queue without polling: each record costs 2 + len bytes.
    let mut queued = 0;
    while p.client.datagram_send_ready(max) {
        p.client.datagram_send(&vec![1; max]).unwrap();
        queued += 1;
    }
    assert_eq!(queued, D / (max + 2));
    assert_eq!(
        p.client.datagram_send(&vec![1; max]),
        Err(Error::WouldBlock)
    );
    let mut small = [0u8; 4];
    p.run_until(1000, |p| p.server.datagram_recv_len().is_some());
    assert_eq!(
        p.server.datagram_recv(&mut small),
        Err(Error::BufferTooSmall)
    );
    assert_eq!(p.server.datagram_recv_len(), Some(max));
    p.client.close(p.now, 0, "done");
    assert_eq!(p.client.datagram_send(b"late"), Err(Error::Closed));
}

#[test]
fn not_negotiated_when_either_side_has_no_queue() {
    let mut p = established::<D, 0>();
    assert_eq!(p.client.datagram_max_size(), None);
    assert_eq!(p.server.datagram_max_size(), None);
    assert_eq!(p.client.datagram_send(b"x"), Err(Error::InvalidState));
    let mut p = established::<0, D>();
    assert_eq!(p.server.datagram_send(b"x"), Err(Error::InvalidState));
    let mut buf = [0u8; 8];
    assert_eq!(p.server.datagram_recv(&mut buf), Err(Error::WouldBlock));
}

#[test]
fn peer_limit_follows_small_receive_queue() {
    // The server advertises a frame limit that fits its 64-byte queue.
    let mut p = established::<D, 64>();
    let max = p.client.datagram_max_size().unwrap();
    assert_eq!(max, 61, "63-byte frame minus type and one-byte length");
    // The server's own sends are bounded by its 64-byte send queue.
    assert_eq!(p.server.datagram_max_size(), Some(62));
    // The server does not read; arrivals beyond its queue are dropped, but
    // the connection stays up and later datagrams still arrive.
    for i in 0..8 {
        p.client.datagram_send(&payload(i, 20)).unwrap();
    }
    p.run_until(1000, |p| p.server.stats().datagrams_received > 0);
    while p.step() {}
    let st = p.server.stats();
    assert_eq!(st.datagrams_received + st.datagrams_dropped, 8);
    assert!(st.datagrams_dropped > 0);
    assert_eq!(recv_all(&mut p.server)[0], payload(0, 20));
    p.client.datagram_send(b"after").unwrap();
    p.run_until(1000, |p| p.server.datagram_recv_len().is_some());
    assert_eq!(recv_all(&mut p.server), vec![b"after".to_vec()]);
    assert!(p.client.is_established() && p.server.is_established());
}

#[test]
fn lost_datagrams_are_not_retransmitted() {
    let mut p = established::<D, D>();
    let id = p.client.open_uni().unwrap();
    p.client.stream_write(id, b"reliable", true).unwrap();
    p.client.datagram_send(b"unreliable").unwrap();
    // Drop the next client datagram, which carries both frames.
    let first = p.counter + 1;
    p.drop = Box::new(move |from_client, i| from_client && i == first);
    let mut got = vec![];
    p.run_until(5000, |p| {
        let mut buf = [0u8; 64];
        if let Ok((n, _)) = p.server.stream_read(id, &mut buf) {
            got.extend_from_slice(&buf[..n]);
        }
        got == b"reliable"
    });
    // The stream data was retransmitted; the datagram was not.
    while p.step() {}
    assert_eq!(p.client.stats().datagrams_sent, 1);
    assert_eq!(p.server.stats().datagrams_received, 0);
    assert_eq!(p.server.datagram_recv_len(), None);
}

#[test]
fn max_size_datagrams_interleave_with_bulk_stream_data() {
    let mut p = established::<D, D>();
    let max = p.client.datagram_max_size().unwrap();
    let id = p.client.open_uni().unwrap();
    let bulk = vec![7u8; 32 * 1024];
    let mut written = 0;
    let mut sent = 0;
    let mut received = vec![];
    let mut stream = vec![];
    p.run_until(20_000, |p| {
        if written < bulk.len() {
            match p.client.stream_write(id, &bulk[written..], false) {
                Ok(n) => written += n,
                Err(Error::WouldBlock) => {}
                Err(e) => panic!("{e:?}"),
            }
            if written == bulk.len() {
                p.client.stream_finish(id).unwrap();
            }
        }
        if sent < 40 && p.client.datagram_send(&payload(sent, max)).is_ok() {
            sent += 1;
        }
        let mut buf = [0u8; 4096];
        while let Ok((n, fin)) = p.server.stream_read(id, &mut buf) {
            stream.extend_from_slice(&buf[..n]);
            if fin {
                break;
            }
        }
        received.extend(recv_all(&mut p.server));
        stream.len() == bulk.len() && received.len() == 40
    });
    assert_eq!(stream, bulk);
    let want: Vec<_> = (0..40).map(|i| payload(i, max)).collect();
    assert_eq!(received, want);
}

#[test]
fn endpoint_carries_datagram_capacity() {
    const N: usize = 2;
    type Store = ArrayStore<'static, u8, N, 4, 2048, 48, D>;
    let (c, s) = configs();
    let mut ep: Box<Endpoint<'static, u8, Store, 4, 2048, 48, D>> =
        Box::new(Endpoint::new(s, Store::new()));
    let mut client = Box::new(Connection::<'static, 4, 2048, 48, D>::new());
    let mut now = Instant::from_millis(1000);
    client.connect(c, now, rng).unwrap();
    let mut handle = None;
    let mut buf = [0u8; 1500];
    let mut reply = [0u8; 1500];
    let mut sent = false;
    for _ in 0..400 {
        while let Some((_, n)) = client.poll_transmit(now, &mut buf) {
            match ep.handle_datagram(now, 1, &mut buf[..n], &mut reply, rng) {
                Handled::Accepted(h) | Handled::Delivered(h) => handle = Some(h),
                other => panic!("{other:?}"),
            }
        }
        while let Some((to, n)) = ep.poll_transmit(now, &mut buf) {
            assert_eq!(to, 1);
            client.handle_datagram(now, PathId::INITIAL, &mut buf[..n]);
        }
        while let Some((h, e)) = ep.poll_event() {
            if e == Event::DatagramReceived {
                let conn = ep.connection(h).unwrap();
                let mut d = [0u8; 64];
                let n = conn.datagram_recv(&mut d).unwrap();
                assert_eq!(&d[..n], b"ping");
                conn.datagram_send(b"pong").unwrap();
            }
        }
        if !sent && client.is_handshake_confirmed() {
            client.datagram_send(b"ping").unwrap();
            sent = true;
        }
        let mut d = [0u8; 64];
        if let Ok(n) = client.datagram_recv(&mut d) {
            assert_eq!(&d[..n], b"pong");
            assert!(handle.is_some());
            return;
        }
        now = now.add_us(1000);
        client.handle_timeout(now);
        ep.handle_timeout(now);
    }
    panic!("no datagram echo");
}
