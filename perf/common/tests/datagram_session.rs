//! Exercise the board-independent server against a real QUIC client in
//! memory, with intentionally missing and reordered benchmark messages.

use embedded_quic::{Config, Connection, Error, Event, Identity, Instant, PathId, PeerAuth};
use embedded_quic_perf_common::{
    config::server_config,
    datagram,
    protocol::{ACK, ALPN, CONTROL, PATTERN_TABLE_LEN, Pattern, READY, Report, Request},
    session::{Phase, Session},
};

type Conn<'a> = Connection<'a, 3, 4096, 64, 4800>;

// Deterministic entropy for a test only, not for deployed endpoints.
fn fill(seed: &mut u64, bytes: &mut [u8]) {
    for b in bytes {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *b = (*seed >> 56) as u8;
    }
}

struct Rig<'a> {
    client: Conn<'a>,
    server: Conn<'a>,
    server_config: &'a Config<'a>,
    session: Session<'a>,
    accepted: bool,
    now: u64,
    client_control: Vec<u8>,
    client_fin: bool,
}

impl Rig<'_> {
    fn tick(&mut self) {
        let now = Instant::from_micros(self.now);
        let mut buf = [0; 1500];
        self.client.handle_timeout(now);
        if self.accepted {
            self.server.handle_timeout(now);
        }
        while let Some((_, len)) = self.client.poll_transmit(now, &mut buf) {
            if self.accepted {
                self.server.handle_datagram(now, PathId::INITIAL, &mut buf[..len]);
            } else {
                let mut seed = 0x9876_5432_1234_5678;
                self.server
                    .accept(self.server_config, now, &mut buf[..len], None, |b| fill(&mut seed, b))
                    .unwrap();
                self.accepted = true;
            }
        }
        if self.accepted {
            while let Some(event) = self.server.poll_event() {
                match event {
                    Event::StreamReadable(id) => {
                        self.session.on_readable(&mut self.server, id, self.now).unwrap();
                    }
                    Event::DatagramReceived => {
                        self.session.on_datagrams(&mut self.server, self.now).unwrap();
                    }
                    Event::Closed(reason) => panic!("server closed: {reason:?}"),
                    _ => {}
                }
            }
            if self.server.is_established() {
                self.session.produce(&mut self.server, self.now).unwrap();
            }
            while let Some((_, len)) = self.server.poll_transmit(now, &mut buf) {
                self.client.handle_datagram(now, PathId::INITIAL, &mut buf[..len]);
            }
        }
        while let Some(event) = self.client.poll_event() {
            match event {
                Event::StreamReadable(CONTROL) => loop {
                    match self.client.stream_read(CONTROL, &mut buf) {
                        Ok((len, fin)) => {
                            self.client_control.extend_from_slice(&buf[..len]);
                            if fin {
                                self.client_fin = true;
                                break;
                            }
                        }
                        Err(Error::WouldBlock) => break,
                        Err(e) => panic!("client read: {e:?}"),
                    }
                },
                Event::Closed(reason) => panic!("client closed: {reason:?}"),
                _ => {}
            }
        }
        self.now += 1000;
    }

    fn wait(&mut self, mut done: impl FnMut(&Self) -> bool) {
        for _ in 0..10_000 {
            if done(self) {
                return;
            }
            self.tick();
        }
        panic!("simulated benchmark timed out");
    }
}

fn forward_loss(sequences: &[u64]) {
    let mut secret = [0; 48];
    secret[47] = 1;
    let identity = Identity::from_p384_secret(&secret).unwrap();
    let pins = [identity.spki_sha256()];
    let server_cfg = server_config(&identity, 1, false);
    let mut client_cfg = Config::new(ALPN);
    client_cfg.peer_auth = PeerAuth::Pinned(&pins);
    client_cfg.max_remote_bidi_streams = 0;
    client_cfg.max_remote_uni_streams = 1;
    let mut table = [0; PATTERN_TABLE_LEN];
    let pattern = Pattern::generate(&mut table);
    let mut client = Conn::new();
    let mut seed = 0x1234_5678_9876_5432;
    client.connect(&client_cfg, Instant::from_micros(1000), |b| fill(&mut seed, b)).unwrap();
    let mut rig = Rig {
        client,
        server: Conn::new(),
        server_config: &server_cfg,
        session: Session::new(pattern, 1, || None),
        accepted: false,
        now: 1000,
        client_control: Vec::new(),
        client_fin: false,
    };
    rig.wait(|r| r.client.is_handshake_confirmed() && r.server.is_established());

    let size = 256;
    let request = Request { seconds: 1, streams: 1, reverse: false, datagram_size: Some(size) };
    assert_eq!(rig.client.open_bidi().unwrap(), CONTROL);
    assert_eq!(rig.client.stream_write(CONTROL, &request.encode(), false).unwrap(), request.encode().len());
    rig.wait(|r| r.client_control == READY);
    rig.client_control.clear();

    for &sequence in sequences {
        let mut buf = [0; 256];
        buf[..datagram::HEADER_LEN].copy_from_slice(&sequence.to_be_bytes());
        buf[datagram::HEADER_LEN..].copy_from_slice(pattern.slice(
            0, datagram::offset(sequence, size).unwrap(), datagram::payload_size(size),
        ));
        rig.client.datagram_send(&buf).unwrap();
    }
    let end = datagram::End { micros: 1_000_000, count: 3 };
    assert_eq!(rig.client.stream_write(CONTROL, &end.encode(), false).unwrap(), datagram::END_LEN);
    rig.wait(|r| r.session.drain_deadline().is_some());
    // The absent sequence is expected loss, not a protocol failure.
    let deadline = rig.session.drain_deadline().unwrap();
    assert!(!rig.client_fin);
    rig.wait(|r| r.client_fin);
    assert!(rig.now >= deadline);
    let report = Report::decode(&rig.client_control, 1).unwrap();
    assert_eq!(report.micros, end.micros);
    assert_eq!(report.bytes(), sequences.len() as u64 * datagram::payload_size(size) as u64);
    assert_eq!(rig.session.datagram_counts(), Some((3, sequences.len() as u64)));
    assert_eq!(rig.client.stream_write(CONTROL, ACK, true).unwrap(), ACK.len());
    rig.wait(|r| r.session.phase() == Phase::Done);
    rig.session.reset();
    assert!(rig.session.datagram_counts().is_none());
    assert!(rig.session.drain_deadline().is_none());
}

#[test]
fn forward_datagrams_with_gap_and_reordering() {
    std::thread::Builder::new().stack_size(16 * 1024 * 1024)
        .spawn(|| forward_loss(&[2, 0])).unwrap().join().unwrap();
}

#[test]
fn forward_datagrams_with_total_loss() {
    std::thread::Builder::new().stack_size(16 * 1024 * 1024)
        .spawn(|| forward_loss(&[])).unwrap().join().unwrap();
}
