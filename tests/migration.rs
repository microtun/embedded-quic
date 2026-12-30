//! In-memory network: an address is a socket/NAT binding. Dropped datagrams
//! simulate a retired interface, loss or a spoofed source.

// These tests authenticate the server with a raw public key.
mod common;
use common::*;
use embedded_quic::*;

type Server = Endpoint<'static, u8, ArrayStore<'static, u8, 1, 4, 2048>, 4, 2048>;

struct Network {
    client: Box<Conn>,
    server: Box<Server>,
    handle: Option<ConnHandle>,
    now: Instant,
    addr: u8,
}

impl Network {
    fn new(allow: bool) -> Self {
        let identity = identity();
        let alpn: &'static [&'static [u8]] = leak([b"migration".as_slice()]);
        let mut client_cfg = Config::new(alpn);
        client_cfg.peer_auth = PeerAuth::InsecureAcceptAnyServer;
        let mut server_cfg = Config::new(alpn);
        server_cfg.identity = Some(identity);
        server_cfg.allow_active_migration = allow;
        let now = Instant::from_millis(1000);
        let mut client = Box::new(Conn::new());
        client.connect(leak(client_cfg), now, rng).unwrap();
        let mut net = Self {
            client,
            server: Box::new(Endpoint::new(leak(server_cfg), ArrayStore::new())),
            handle: None,
            now,
            addr: 1,
        };
        for _ in 0..100 {
            net.step();
        }
        assert!(net.client.is_handshake_confirmed());
        let h = net.handle.unwrap();
        assert!(net.server.connection(h).unwrap().is_handshake_confirmed());
        assert_eq!(net.client.can_migrate(), allow);
        net
    }

    fn step(&mut self) {
        let mut buf = [0; 1500];
        let mut reply = [0; 1500];
        for _ in 0..100 {
            let mut moved = false;
            while let Some((path, n)) = self.client.poll_transmit(self.now, &mut buf) {
                assert_eq!(path, self.client.active_path());
                let result = self.server.handle_datagram(
                    self.now,
                    self.addr,
                    &mut buf[..n],
                    &mut reply,
                    rng,
                );
                match result {
                    Handled::Accepted(h) => {
                        assert!(self.handle.is_none());
                        self.handle = Some(h);
                    }
                    Handled::Delivered(h) => assert_eq!(Some(h), self.handle),
                    Handled::Reply(n) => {
                        self.client.handle_datagram(self.now, path, &mut reply[..n])
                    }
                    Handled::Dropped => {}
                }
                moved = true;
            }
            while let Some((to, n)) = self.server.poll_transmit(self.now, &mut buf) {
                if to == self.addr {
                    let path = self.client.active_path();
                    self.client.handle_datagram(self.now, path, &mut buf[..n]);
                }
                moved = true;
            }
            if !moved {
                break;
            }
        }
        self.now = self.now.add_us(10_000);
        self.client.handle_timeout(self.now);
        self.server.handle_timeout(self.now);
    }

    fn until_peer(&mut self, addr: u8) {
        let h = self.handle.unwrap();
        for _ in 0..600 {
            self.step();
            assert!(self.client.close_reason().is_none());
            assert!(self.server.connection(h).unwrap().close_reason().is_none());
            if self.server.peer(h) == Some(addr) && self.client.candidate_path().is_none() {
                return;
            }
        }
        panic!("migration did not complete");
    }
}

#[test]
fn nat_rebinding_validates_and_preserves_live_stream_even_when_active_migration_disabled() {
    let mut net = Network::new(false);
    let h = net.handle.unwrap();
    let stream = net.client.open_bidi().unwrap();
    net.client.stream_write(stream, b"before", false).unwrap();
    for _ in 0..10 {
        net.step();
    }
    let mut read = [0; 32];
    let (n, fin) = net
        .server
        .connection(h)
        .unwrap()
        .stream_read(stream, &mut read)
        .unwrap();
    assert_eq!(&read[..n], b"before");
    assert!(!fin);

    net.addr = 2;
    net.client.stream_write(stream, b"after", true).unwrap();
    let mut buf = [0; 1500];
    let mut reply = [0; 1500];
    let (_, n) = net.client.poll_transmit(net.now, &mut buf).unwrap();
    let mut forged = buf;
    forged[n - 1] ^= 1;
    assert_eq!(
        net.server
            .handle_datagram(net.now, 2, &mut forged[..n], &mut reply, rng),
        Handled::Dropped
    );
    assert_eq!(net.server.peer(h), Some(1));
    assert_eq!(net.server.connection(h).unwrap().candidate_path(), None);

    let mut replay = buf;
    assert_eq!(
        net.server
            .handle_datagram(net.now, 2, &mut buf[..n], &mut reply, rng),
        Handled::Delivered(h)
    );
    assert_eq!(
        net.server.peer(h),
        Some(1),
        "authenticated data alone must not promote the address"
    );
    assert!(net.server.connection(h).unwrap().candidate_path().is_some());
    // Replaying the same authenticated packet must not create another path.
    let _ = net
        .server
        .handle_datagram(net.now, 3, &mut replay[..n], &mut reply, rng);
    let (to, probe_len) = net.server.poll_transmit(net.now, &mut buf).unwrap();
    assert_eq!(to, 2);
    assert!(probe_len <= 3 * n, "candidate anti-amplification budget");
    // Drop the first challenge; the independent timer must retry it.
    net.until_peer(2);
    assert_eq!(net.server.handles().count(), 1);
    let (n, fin) = net
        .server
        .connection(h)
        .unwrap()
        .stream_read(stream, &mut read)
        .unwrap();
    assert_eq!(&read[..n], b"after");
    assert!(fin);
    net.server
        .connection(h)
        .unwrap()
        .stream_write(stream, b"echo", true)
        .unwrap();
    for _ in 0..20 {
        net.step();
    }
    let (n, fin) = net.client.stream_read(stream, &mut read).unwrap();
    assert_eq!(&read[..n], b"echo");
    assert!(fin);
}

#[test]
fn intentional_client_migration_can_repeat_with_fresh_cids() {
    let mut net = Network::new(true);
    let h = net.handle.unwrap();
    let stream = net.client.open_bidi().unwrap();
    let first_cids = net.server.connection(h).unwrap().local_cids();
    net.client.migrate(net.now, PathId(1)).unwrap();
    net.addr = 2;
    net.client.stream_write(stream, b"one", false).unwrap();
    net.until_peer(2);
    for _ in 0..100 {
        net.step();
    }
    assert!(
        net.client.can_migrate(),
        "retirement should replenish the CID pool"
    );
    assert!(
        !net.server
            .connection(h)
            .unwrap()
            .accepts_local_cid(&first_cids[0])
    );
    net.client.migrate(net.now, PathId(2)).unwrap();
    net.addr = 3;
    net.client.stream_write(stream, b"two", true).unwrap();
    net.until_peer(3);
    let mut read = [0; 16];
    let (n, fin) = net
        .server
        .connection(h)
        .unwrap()
        .stream_read(stream, &mut read)
        .unwrap();
    assert_eq!(&read[..n], b"onetwo");
    assert!(fin);
    assert_eq!(net.server.handles().count(), 1);
}

#[test]
fn failed_candidate_keeps_original_address_and_connection() {
    let mut net = Network::new(false);
    let h = net.handle.unwrap();
    assert_eq!(
        net.client.migrate(net.now, PathId(1)),
        Err(Error::InvalidState)
    );
    let stream = net.client.open_bidi().unwrap();
    net.client.stream_write(stream, b"data", false).unwrap();
    let mut buf = [0; 1500];
    let mut reply = [0; 1500];
    let (_, n) = net.client.poll_transmit(net.now, &mut buf).unwrap();
    let _ = net
        .server
        .handle_datagram(net.now, 2, &mut buf[..n], &mut reply, rng);
    assert!(net.server.connection(h).unwrap().candidate_path().is_some());
    // Candidate is unreachable: drop all datagrams to address 2.
    for _ in 0..600 {
        net.step();
    }
    assert_eq!(net.server.peer(h), Some(1));
    assert_eq!(net.server.connection(h).unwrap().candidate_path(), None);
    assert!(net.server.connection(h).unwrap().is_established());
    net.client
        .stream_write(stream, b"still alive", true)
        .unwrap();
    for _ in 0..20 {
        net.step();
    }
    let mut read = [0; 32];
    let (n, fin) = net
        .server
        .connection(h)
        .unwrap()
        .stream_read(stream, &mut read)
        .unwrap();
    assert_eq!(&read[..n], b"datastill alive");
    assert!(fin);
}

#[test]
fn late_initial_after_migration_is_not_on_the_wrong_path() {
    let mut net = Network::new(true);
    let h = net.handle.unwrap();
    net.client.migrate(net.now, PathId(1)).unwrap();
    net.addr = 2;
    net.until_peer(2);

    // An Initial to the original connection ID still routes to the connection.
    let conn = net.server.connection(h).unwrap();
    let odcid = conn.local_cids()[2];
    let before = conn.stats().dropped;
    let mut initial = [0; 1200];
    initial[..5].copy_from_slice(&[0xc0, 0, 0, 0, 1]);
    initial[5] = odcid.len() as u8;
    let end = 6 + odcid.len();
    initial[6..end].copy_from_slice(odcid.as_slice());
    // Empty source connection ID and token, then a two-byte length.
    let rest = (initial.len() - end - 4) as u16;
    initial[end + 2..end + 4].copy_from_slice(&(0x4000 | rest).to_be_bytes());
    assert_eq!(
        net.server
            .handle_datagram(net.now, 2, &mut initial, &mut [0; 1500], rng),
        Handled::Delivered(h)
    );
    let after = net.server.connection(h).unwrap().stats().dropped;
    assert_eq!(after.total(), before.total() + 1);
    assert_eq!(after.wrong_path, before.wrong_path);
}
