//! Interoperability tests against quinn (rustls, raw public keys) over real UDP.

mod common;
use common::*;
use embedded_quic::*;

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use p256::pkcs8::EncodePrivateKey;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key,
};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};

const ALPN: &[u8] = b"embedded-quic-interop";

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// A P-256 key in both embedded-quic and rustls form.
struct TestKey {
    secret: [u8; 32],
    id: &'static Identity,
}

impl TestKey {
    fn new() -> Self {
        loop {
            let mut k = [0u8; 32];
            rng(&mut k);
            if let Some(id) = Identity::from_secret_bytes(&k) {
                return TestKey {
                    secret: k,
                    id: leak(id),
                };
            }
        }
    }
    fn spki(&self) -> Vec<u8> {
        self.id.spki_der().to_vec()
    }
    fn certified(&self) -> Arc<CertifiedKey> {
        let sk = p256::SecretKey::from_slice(&self.secret).unwrap();
        let der = sk.to_pkcs8_der().unwrap();
        let key = provider()
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                der.as_bytes().to_vec(),
            )))
            .unwrap();
        Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(self.spki())],
            key,
        ))
    }
}

/// Accepts exactly one raw public key, for either role.
#[derive(Debug)]
struct PinnedRpk {
    spki: Vec<u8>,
    algs: WebPkiSupportedAlgorithms,
}

impl PinnedRpk {
    fn new(spki: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            spki,
            algs: provider().signature_verification_algorithms,
        })
    }
    fn check(&self, cert: &CertificateDer) -> Result<(), rustls::Error> {
        if cert.as_ref() == self.spki.as_slice() {
            Ok(())
        } else {
            Err(rustls::Error::General("unexpected raw public key".into()))
        }
    }
    fn verify13(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.algs,
        )
    }
}

impl ServerCertVerifier for PinnedRpk {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity)
            .map(|_| ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("tls12".into()))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify13(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for PinnedRpk {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity)
            .map(|_| ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("tls12".into()))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify13(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

fn quinn_server_config(
    server: &TestKey,
    client: Option<&TestKey>,
    crypto: Arc<CryptoProvider>,
) -> quinn::ServerConfig {
    let b = rustls::ServerConfig::builder_with_provider(crypto)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap();
    let b = match client {
        Some(c) => b.with_client_cert_verifier(PinnedRpk::new(c.spki())),
        None => b.with_no_client_auth(),
    };
    let mut tls = b.with_cert_resolver(Arc::new(
        rustls::server::AlwaysResolvesServerRawPublicKeys::new(server.certified()),
    ));
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let qc = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    quinn::ServerConfig::with_crypto(Arc::new(qc))
}

fn quinn_client_config(server: &TestKey, client: Option<&TestKey>) -> quinn::ClientConfig {
    quinn_client_config_with(server, client, provider())
}

fn quinn_client_config_with(
    server: &TestKey,
    client: Option<&TestKey>,
    provider: Arc<CryptoProvider>,
) -> quinn::ClientConfig {
    let b = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedRpk::new(server.spki()));
    let mut tls = match client {
        Some(c) => b.with_client_cert_resolver(Arc::new(
            rustls::client::AlwaysResolvesClientRawPublicKeys::new(c.certified()),
        )),
        None => b.with_no_client_auth(),
    };
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let qc = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    quinn::ClientConfig::new(Arc::new(qc))
}

fn our_config(
    me: Option<&TestKey>,
    peer: Option<&TestKey>,
    is_client: bool,
) -> &'static Config<'static> {
    let alpn: &'static [&'static [u8]] = leak([ALPN]);
    let mut c = Config::new(alpn);
    c.identity = me.map(|k| k.id);
    if let Some(p) = peer {
        c.peer_auth = PeerAuth::Pinned(leak([p.id.public_key()]));
    }
    if is_client {
        if peer.is_none() {
            c.peer_auth = PeerAuth::InsecureAcceptAnyServer;
        }
        c.server_name = Some("localhost");
    }
    c.idle_timeout_ms = 10_000;
    leak(c)
}

fn payload(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 % 253) as u8).collect()
}

/// Simple deterministic loss: drop roughly `pct`% of datagrams.
struct Loss {
    x: u64,
    pct: u64,
}
impl Loss {
    fn drop(&mut self) -> bool {
        if self.pct == 0 {
            return false;
        }
        self.x ^= self.x << 13;
        self.x ^= self.x >> 7;
        self.x ^= self.x << 17;
        self.x % 100 < self.pct
    }
}

/// Drive one of our connections over a UDP socket. `app` is called after
/// every I/O round and returns true when done.
fn drive(
    conn: &mut Conn,
    sock: &UdpSocket,
    peer: &mut Option<SocketAddr>,
    start: std::time::Instant,
    loss_pct: u64,
    mut app: impl FnMut(&mut Conn, Instant) -> bool,
) {
    let now = || Instant::from_micros(start.elapsed().as_micros() as u64);
    let mut loss = Loss {
        x: 0x9e3779b97f4a7c15,
        pct: loss_pct,
    };
    let mut buf = [0u8; 2048];
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        assert!(
            std::time::Instant::now() < deadline,
            "drive timed out: {:?}",
            conn.close_reason()
        );
        if app(conn, now()) {
            return;
        }
        while let Some(n) = conn.poll_transmit(now(), &mut buf) {
            if !loss.drop() {
                sock.send_to(&buf[..n], peer.unwrap()).unwrap();
            }
        }
        if conn.is_closed() {
            assert!(
                app(conn, now()),
                "connection closed before app finished: {:?}",
                conn.close_reason()
            );
            return;
        }
        let wait = conn
            .poll_timeout()
            .map(|t| t.as_micros().saturating_sub(now().as_micros()))
            .unwrap_or(50_000)
            .clamp(200, 50_000);
        sock.set_read_timeout(Some(Duration::from_micros(wait)))
            .unwrap();
        if let Ok((n, from)) = sock.recv_from(&mut buf) {
            *peer = Some(from);
            if !loss.drop() {
                conn.handle_datagram(now(), &mut buf[..n]);
            }
        }
        conn.handle_timeout(now());
    }
}

/// Our client: open a bidi stream, send `data`, expect it echoed back.
fn run_our_client(
    server_addr: SocketAddr,
    cfg: &'static Config<'static>,
    data: Vec<u8>,
    loss: u64,
    key_update: bool,
) -> Box<Conn> {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let start = std::time::Instant::now();
    let mut conn = Box::new(Conn::new());
    conn.connect(cfg, Instant::from_micros(0), rng).unwrap();
    let mut peer = Some(server_addr);
    let mut stream = None;
    let mut sent = 0;
    let mut echoed = Vec::new();
    let mut updated = false;
    let mut closed_at: Option<Instant> = None;
    drive(&mut conn, &sock, &mut peer, start, loss, |c, now| {
        while let Some(_e) = c.poll_event() {}
        if c.is_closed() {
            return true;
        }
        if !c.is_established() {
            return false;
        }
        let id = *stream.get_or_insert_with(|| c.open_bidi().unwrap());
        if sent < data.len() {
            sent += c.stream_write(id, &data[sent..], true).unwrap_or(0);
        }
        if key_update && !updated && sent > data.len() / 2 && c.initiate_key_update().is_ok() {
            updated = true;
        }
        let mut b = [0u8; 1024];
        loop {
            match c.stream_read(id, &mut b) {
                Ok((n, fin)) => {
                    echoed.extend_from_slice(&b[..n]);
                    if fin {
                        assert_eq!(echoed, data, "echo mismatch");
                        c.close(now, 0, "done");
                        closed_at = Some(now);
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        false
    });
    assert!(
        closed_at.is_some(),
        "client never finished: {:?}",
        conn.close_reason()
    );
    assert!(!key_update || updated, "key update never initiated");
    conn
}

async fn quinn_echo_server(endpoint: quinn::Endpoint, retry: bool) -> Option<Vec<u8>> {
    let incoming = endpoint.accept().await?;
    let incoming = if retry && !incoming.remote_address_validated() {
        incoming.retry().unwrap();
        endpoint.accept().await?
    } else {
        incoming
    };
    let conn = incoming.await.expect("quinn: handshake failed");
    let peer_key = conn
        .peer_identity()
        .and_then(|i| i.downcast::<Vec<CertificateDer<'static>>>().ok())
        .map(|v| v[0].to_vec());
    let (mut send, mut recv) = conn.accept_bi().await.expect("quinn: accept_bi");
    let data = recv.read_to_end(1 << 20).await.expect("quinn: read");
    send.write_all(&data).await.unwrap();
    send.finish().unwrap();
    let _ = conn.closed().await;
    peer_key
}

fn our_client_vs_quinn(mutual: bool, retry: bool, loss: u64, key_update: bool, size: usize) {
    our_client_vs_quinn_with(mutual, retry, loss, key_update, size, provider());
}

fn our_client_vs_quinn_with(
    mutual: bool,
    retry: bool,
    loss: u64,
    key_update: bool,
    size: usize,
    crypto: Arc<CryptoProvider>,
) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let skey = TestKey::new();
    let ckey = TestKey::new();
    let sc = quinn_server_config(&skey, mutual.then_some(&ckey), crypto);
    let endpoint =
        rt.block_on(async { quinn::Endpoint::server(sc, "127.0.0.1:0".parse().unwrap()).unwrap() });
    let addr = endpoint.local_addr().unwrap();
    let server = rt.spawn(quinn_echo_server(endpoint, retry));
    let cfg = our_config(mutual.then_some(&ckey), Some(&skey), true);
    let conn = run_our_client(addr, cfg, payload(size), loss, key_update);
    assert_eq!(conn.peer_public_key(), Some(&skey.id.public_key()));
    assert_eq!(conn.alpn(), ALPN);
    let peer_key = rt.block_on(server).unwrap();
    if mutual {
        assert_eq!(peer_key, Some(ckey.spki()));
    }
    eprintln!("client stats: {:?}", conn.stats());
}

#[test]
fn client_connects_to_single_group_servers() {
    use rustls::crypto::ring::kx_group::SECP256R1;
    for group in [
        #[cfg(feature = "curve25519")]
        rustls::crypto::ring::kx_group::X25519,
        SECP256R1,
    ] {
        let p = CryptoProvider {
            kx_groups: vec![group],
            ..rustls::crypto::ring::default_provider()
        };
        our_client_vs_quinn_with(true, false, 0, false, 3_000, Arc::new(p));
    }
}

#[test]
fn client_basic() {
    our_client_vs_quinn(false, false, 0, false, 20_000);
}

#[test]
fn client_mutual_auth() {
    our_client_vs_quinn(true, false, 0, false, 5_000);
}

#[test]
fn client_retry() {
    our_client_vs_quinn(false, true, 0, false, 5_000);
}

#[test]
fn client_key_update() {
    our_client_vs_quinn(false, false, 0, true, 100_000);
}

#[test]
fn client_lossy() {
    our_client_vs_quinn(true, false, 10, false, 50_000);
}

// ---------------------------------------------------------------------------
// quinn client -> our server

fn run_our_server(
    sock: UdpSocket,
    cfg: &'static Config<'static>,
    loss: u64,
    expect_streams: usize,
) -> Box<Conn> {
    let start = std::time::Instant::now();
    let now = || Instant::from_micros(start.elapsed().as_micros() as u64);
    let mut conn = Box::new(Conn::new());
    let mut buf = [0u8; 2048];
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let (n, from) = sock.recv_from(&mut buf).unwrap();
    conn.accept(cfg, now(), &mut buf[..n], rng).unwrap();
    let mut peer = Some(from);
    let mut bufs: Vec<(StreamId, Vec<u8>, bool)> = Vec::new();
    let mut done = 0;
    drive(&mut conn, &sock, &mut peer, start, loss, |c, _now| {
        while let Some(e) = c.poll_event() {
            if let Event::StreamOpened(id) = e {
                bufs.push((id, Vec::new(), false));
            }
        }
        if c.is_closed() {
            return true;
        }
        for (id, data, echoed) in bufs.iter_mut() {
            if *echoed {
                continue;
            }
            let mut b = [0u8; 1024];
            loop {
                match c.stream_read(*id, &mut b) {
                    Ok((n, fin)) => {
                        data.extend_from_slice(&b[..n]);
                        if fin {
                            *echoed = true;
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        // echo (buffer-limited writes are retried every round)
        for (id, data, echoed) in bufs.iter_mut() {
            if *echoed
                && !data.is_empty()
                && let Ok(n) = c.stream_write(*id, data, true)
            {
                data.drain(..n);
                if data.is_empty() {
                    done += 1;
                }
            }
        }
        let _ = expect_streams;
        false
    });
    assert_eq!(done, expect_streams, "server echoed {done} streams");
    conn
}

fn quinn_client_vs_our_server(
    mutual: bool,
    loss: u64,
    key_update: bool,
    size: usize,
    streams: usize,
) {
    quinn_client_vs_our_server_with(mutual, loss, key_update, size, streams, provider())
}

fn quinn_client_vs_our_server_with(
    mutual: bool,
    loss: u64,
    key_update: bool,
    size: usize,
    streams: usize,
    client_provider: Arc<CryptoProvider>,
) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let skey = TestKey::new();
    let ckey = TestKey::new();
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    let cfg = {
        let alpn: &'static [&'static [u8]] = leak([ALPN]);
        let mut c = Config::new(alpn);
        c.identity = Some(skey.id);
        if mutual {
            c.peer_auth = PeerAuth::Pinned(leak([ckey.id.public_key()]));
        }
        c.max_remote_bidi_streams = 4;
        c.idle_timeout_ms = 10_000;
        leak(c)
    };
    let server = std::thread::spawn(move || run_our_server(sock, cfg, loss, streams));
    let qc = quinn_client_config_with(&skey, mutual.then_some(&ckey), client_provider);
    rt.block_on(async move {
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(qc);
        let conn = ep
            .connect(addr, "localhost")
            .unwrap()
            .await
            .expect("quinn: connect");
        let mut tasks = Vec::new();
        for k in 0..streams {
            let c2 = conn.clone();
            tasks.push(tokio::spawn(async move {
                let conn = c2;
                let data = payload(size + k);
                let (mut s, mut r) = conn.open_bi().await.unwrap();
                s.write_all(&data).await.unwrap();
                s.finish().unwrap();
                let back = r.read_to_end(1 << 20).await.unwrap();
                assert_eq!(back, data);
            }));
            if key_update && k == 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                conn.force_key_update();
            }
        }
        for t in tasks {
            t.await.unwrap();
        }
        conn.close(0u32.into(), b"bye");
        ep.wait_idle().await;
    });
    let conn = server.join().unwrap();
    assert_eq!(
        conn.close_reason(),
        Some(CloseReason::Peer { app: true, code: 0 })
    );
    if mutual {
        assert_eq!(conn.peer_public_key(), Some(&ckey.id.public_key()));
    }
    eprintln!("server stats: {:?}", conn.stats());
}

#[test]
fn server_basic() {
    quinn_client_vs_our_server(false, 0, false, 20_000, 1);
}

#[test]
fn server_mutual_auth() {
    quinn_client_vs_our_server(true, 0, false, 5_000, 1);
}

#[test]
fn server_multi_stream() {
    quinn_client_vs_our_server(false, 0, false, 8_000, 4);
}

#[test]
fn server_key_update() {
    quinn_client_vs_our_server(false, 0, true, 60_000, 2);
}

/// Force a retry for each group by sending only a P-384 share in ClientHello1.
#[test]
fn server_hello_retry_request() {
    use rustls::crypto::ring::kx_group::{SECP256R1, SECP384R1};
    for group in [
        #[cfg(feature = "curve25519")]
        rustls::crypto::ring::kx_group::X25519,
        SECP256R1,
    ] {
        let p = CryptoProvider {
            kx_groups: vec![SECP384R1, group],
            ..rustls::crypto::ring::default_provider()
        };
        quinn_client_vs_our_server_with(true, 0, false, 3_000, 1, Arc::new(p));
    }
}

#[cfg(feature = "curve25519")]
#[test]
fn server_accepts_x25519_only_client() {
    use rustls::crypto::ring::kx_group::X25519;
    let p = CryptoProvider {
        kx_groups: vec![X25519],
        ..rustls::crypto::ring::default_provider()
    };
    quinn_client_vs_our_server_with(true, 0, false, 3_000, 1, Arc::new(p));
}

/// Client offers P-256 first: handshake completes without HelloRetryRequest.
#[test]
fn server_p256_first_no_retry() {
    use rustls::crypto::ring::kx_group::{SECP256R1, X25519};
    let p = CryptoProvider {
        kx_groups: vec![SECP256R1, X25519],
        ..rustls::crypto::ring::default_provider()
    };
    quinn_client_vs_our_server_with(false, 0, false, 3_000, 1, Arc::new(p));
}

/// Without X25519, an X25519-first client can retry with P-256.
#[cfg(not(feature = "curve25519"))]
#[test]
fn server_x25519_first_retries_with_p256() {
    use rustls::crypto::ring::kx_group::{SECP256R1, X25519};
    let p = CryptoProvider {
        kx_groups: vec![X25519, SECP256R1],
        ..rustls::crypto::ring::default_provider()
    };
    quinn_client_vs_our_server_with(true, 0, false, 3_000, 1, Arc::new(p));
}

/// A client that offers only P-384 is refused cleanly.
#[test]
fn server_rejects_p384_only_client() {
    reject_single_group_client(rustls::crypto::ring::kx_group::SECP384R1);
}

#[cfg(not(feature = "curve25519"))]
#[test]
fn server_rejects_x25519_only_client() {
    reject_single_group_client(rustls::crypto::ring::kx_group::X25519);
}

fn reject_single_group_client(group: &'static dyn rustls::crypto::SupportedKxGroup) {
    let p = CryptoProvider {
        kx_groups: vec![group],
        ..rustls::crypto::ring::default_provider()
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let skey = TestKey::new();
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    let mut cfg = Config::new(leak([ALPN]));
    cfg.identity = Some(skey.id);
    let cfg = leak(cfg);
    let server = std::thread::spawn(move || run_our_server(sock, cfg, 0, 0));
    let qc = quinn_client_config_with(&skey, None, Arc::new(p));

    rt.block_on(async move {
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(qc);
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            ep.connect(addr, "localhost").unwrap(),
        )
        .await
        .expect("server must reject the handshake, not time out");
        match result {
            Err(quinn::ConnectionError::ConnectionClosed(close)) => {
                assert_eq!(close.error_code, quinn::TransportErrorCode::crypto(40));
                assert_eq!(close.reason.as_ref(), b"tls: no common key exchange group");
            }
            Err(e) => panic!("expected peer CONNECTION_CLOSE, got {e:?}"),
            Ok(_) => panic!("unsupported single-group client unexpectedly connected"),
        }
        ep.wait_idle().await;
    });
    let conn = server.join().unwrap();
    assert!(matches!(
        conn.close_reason(),
        Some(CloseReason::LocalError(e))
            if e.code == 0x128 && e.reason == "tls: no common key exchange group"
    ));
}

#[test]
fn server_lossy() {
    quinn_client_vs_our_server(true, 10, false, 30_000, 2);
}

// ---------------------------------------------------------------------------
// several quinn clients -> our Endpoint (array-backed and heap-backed)

fn endpoint_test<
    St: embedded_quic::endpoint::SlotStore<'static, SocketAddr, 4, 2048> + Send + 'static,
>(
    store: St,
    clients: usize,
    retry: bool,
) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let skey = TestKey::new();
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    let cfg = {
        let alpn: &'static [&'static [u8]] = leak([ALPN]);
        let mut c = Config::new(alpn);
        c.identity = Some(skey.id);
        leak(c)
    };
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop2 = stop.clone();
    let server = std::thread::spawn(move || {
        let mut ep: Endpoint<'static, SocketAddr, St> = Endpoint::new(cfg, store);
        if retry {
            let mut key = [0u8; 32];
            rng(&mut key);
            ep.set_retry(Some(embedded_quic::RetryTokens::new(key)));
        }
        let mut retries = 0;
        let start = std::time::Instant::now();
        let now = || Instant::from_micros(start.elapsed().as_micros() as u64);
        let mut buf = [0u8; 2048];
        let mut reply = [0u8; 128];
        let mut accepted = 0;
        let mut closed = 0;
        let mut streams: Vec<(ConnHandle, StreamId, Vec<u8>, bool)> = vec![];
        while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
            while let Some((to, n)) = ep.poll_transmit(now(), &mut buf) {
                sock.send_to(&buf[..n], to).unwrap();
            }
            let wait = ep
                .poll_timeout()
                .map(|t| t.as_micros().saturating_sub(now().as_micros()))
                .unwrap_or(20_000);
            sock.set_read_timeout(Some(Duration::from_micros(wait.clamp(200, 20_000))))
                .unwrap();
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                match ep.handle_datagram(now(), from, &mut buf[..n], &mut reply, rng) {
                    Handled::Accepted(_) => accepted += 1,
                    Handled::Reply(n) => {
                        retries += 1;
                        sock.send_to(&reply[..n], from).unwrap();
                    }
                    _ => {}
                }
            }
            ep.handle_timeout(now());
            while let Some((h, e)) = ep.poll_event() {
                match e {
                    Event::StreamOpened(id) => streams.push((h, id, vec![], false)),
                    Event::Closed(_) => closed += 1,
                    _ => {}
                }
            }
            for (h, id, data, done) in streams.iter_mut() {
                if *done {
                    continue;
                }
                let Some(c) = ep.connection(*h) else { continue };
                let mut b = [0u8; 1024];
                while let Ok((n, fin)) = c.stream_read(*id, &mut b) {
                    data.extend_from_slice(&b[..n]);
                    if fin {
                        data.reverse();
                        c.stream_write(*id, data, true).unwrap();
                        *done = true;
                        break;
                    }
                }
            }
        }
        (accepted, closed, ep.handles().count(), retries)
    });
    let qc = quinn_client_config(&skey, None);
    rt.block_on(async move {
        let mut tasks = vec![];
        for k in 0..clients {
            let qc = qc.clone();
            tasks.push(tokio::spawn(async move {
                let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
                ep.set_default_client_config(qc);
                let conn = ep
                    .connect(addr, "localhost")
                    .unwrap()
                    .await
                    .expect("connect");
                let (mut s, mut r) = conn.open_bi().await.unwrap();
                let msg = format!("hello from client {k}").into_bytes();
                s.write_all(&msg).await.unwrap();
                s.finish().unwrap();
                let back = r.read_to_end(1000).await.unwrap();
                let mut expect = msg.clone();
                expect.reverse();
                assert_eq!(back, expect);
                conn.close(0u32.into(), b"");
                ep.wait_idle().await;
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    });
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let (accepted, closed, live, retries) = server.join().unwrap();
    assert_eq!(accepted, clients);
    assert_eq!(closed, clients);
    if retry {
        // Every client must have gone through exactly one Retry first.
        assert_eq!(retries, clients);
    } else {
        assert_eq!(retries, 0);
    }
    eprintln!("endpoint: accepted={accepted} closed={closed} live={live} retries={retries}");
}

#[test]
fn endpoint_array_store() {
    endpoint_test(
        ArrayStore::<'static, SocketAddr, 3, 4, 2048>::new(),
        3,
        false,
    );
}

#[test]
fn endpoint_with_retry() {
    endpoint_test(
        ArrayStore::<'static, SocketAddr, 3, 4, 2048>::new(),
        3,
        true,
    );
}

#[cfg(feature = "alloc")]
#[test]
fn endpoint_heap_store() {
    endpoint_test(HeapStore::<'static, SocketAddr, 4, 2048>::new(8), 5, false);
}
