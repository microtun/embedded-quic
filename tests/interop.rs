//! Interoperability tests against quinn (rustls, raw public keys) over real UDP.

// The ring-backed test provider only supports classical signatures.
#![cfg(all(classical_signature, interop_key_exchange))]

mod common;
use common::*;
use embedded_quic::*;

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[cfg(feature = "ecdsa-p256")]
use p256::pkcs8::EncodePrivateKey;
#[cfg(all(feature = "ecdsa-p384", not(feature = "ecdsa-p256")))]
use p384::pkcs8::EncodePrivateKey;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SupportedKxGroup,
    WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key,
};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};

const INTEROP_KEY_KINDS: &[KeyKind] = &[
    #[cfg(feature = "ecdsa-p256")]
    KeyKind::P256,
    #[cfg(feature = "ecdsa-p384")]
    KeyKind::P384,
    #[cfg(feature = "ed25519")]
    KeyKind::Ed25519,
];

const ALPN: &[u8] = b"embedded-quic-interop";

fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: supported_test_groups().collect(),
        ..rustls::crypto::ring::default_provider()
    })
}

/// A key in both embedded-quic and rustls form.
struct TestKey {
    kind: KeyKind,
    secret: [u8; 48],
    id: &'static Identity,
}

impl TestKey {
    /// A key of the build's first key type (P-256 when enabled).
    fn new() -> Self {
        Self::of(INTEROP_KEY_KINDS[0])
    }
    fn of(kind: KeyKind) -> Self {
        let (id, secret) = identity_with_secret(kind);
        TestKey { kind, secret, id }
    }
    fn spki(&self) -> Vec<u8> {
        self.id.spki_der().to_vec()
    }
    fn pkcs8(&self) -> Vec<u8> {
        match self.kind {
            #[cfg(feature = "ecdsa-p256")]
            KeyKind::P256 => {
                let sk = p256::SecretKey::from_slice(&self.secret[..32]).unwrap();
                sk.to_pkcs8_der().unwrap().as_bytes().to_vec()
            }
            #[cfg(feature = "ecdsa-p384")]
            KeyKind::P384 => {
                let sk = p384::SecretKey::from_slice(&self.secret).unwrap();
                sk.to_pkcs8_der().unwrap().as_bytes().to_vec()
            }
            // RFC 8410 §7 OneAsymmetricKey v1: id-Ed25519 and the 32-byte key.
            #[cfg(feature = "ed25519")]
            KeyKind::Ed25519 => {
                let mut der = hex::decode("302e020100300506032b657004220420").unwrap();
                der.extend_from_slice(&self.secret[..32]);
                der
            }
            #[cfg(feature = "ml-dsa-44")]
            KeyKind::MlDsa44 => unreachable!("ring-backed interop tests use classical keys"),
            #[cfg(feature = "ml-dsa-65")]
            KeyKind::MlDsa65 => unreachable!("ring-backed interop tests use classical keys"),
            #[cfg(feature = "ml-dsa-87")]
            KeyKind::MlDsa87 => unreachable!("ring-backed interop tests use classical keys"),
        }
    }
    fn certified(&self) -> Arc<CertifiedKey> {
        let key = provider()
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8())))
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

fn initial_suite() -> rustls::quic::Suite {
    let rustls::SupportedCipherSuite::Tls13(suite) =
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
    suite.quic_suite().unwrap()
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
    let qc = quinn::crypto::rustls::QuicServerConfig::with_initial(Arc::new(tls), initial_suite())
        .unwrap();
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
    let qc = quinn::crypto::rustls::QuicClientConfig::with_initial(Arc::new(tls), initial_suite())
        .unwrap();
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
        c.peer_auth = PeerAuth::Pinned(leak([p.id.spki_sha256()]));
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
fn drive<const D: usize>(
    conn: &mut Connection<'static, 4, 2048, 48, D>,
    sock: &UdpSocket,
    peer: &mut Option<SocketAddr>,
    start: std::time::Instant,
    loss_pct: u64,
    mut app: impl FnMut(&mut Connection<'static, 4, 2048, 48, D>, Instant) -> bool,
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
        let limit = if key_update && !updated {
            data.len() / 2
        } else {
            data.len()
        };
        if sent < limit {
            sent += c
                .stream_write(id, &data[sent..limit], limit == data.len())
                .unwrap_or(0);
        }
        if key_update && !updated && sent == limit && c.initiate_key_update().is_ok() {
            updated = true;
        }
        let mut b = [0u8; 1024];
        while let Ok((n, fin)) = c.stream_read(id, &mut b) {
            echoed.extend_from_slice(&b[..n]);
            if fin {
                assert_eq!(echoed, data, "echo mismatch");
                c.close(now, 0, "done");
                closed_at = Some(now);
                break;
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
    assert!(
        !key_update || conn.stats().key_updates > 0,
        "client did not authenticate any packet in the new key phase"
    );
    conn
}

async fn quinn_echo_server(endpoint: quinn::Endpoint, retry: bool) -> Option<Vec<u8>> {
    let mut incoming = endpoint.accept().await?;
    // A ClientHello carrying an X25519MLKEM768 share spans two Initial
    // datagrams. The second can surface as its own unvalidated Incoming; it
    // gets a Retry too, which the client must ignore (RFC 9000 §17.2.5.2).
    while retry && !incoming.remote_address_validated() {
        incoming.retry().unwrap();
        incoming = endpoint.accept().await?;
    }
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
    let kinds = (INTEROP_KEY_KINDS[0], INTEROP_KEY_KINDS[0]);
    our_client_vs_quinn_keys(mutual, retry, loss, key_update, size, crypto, kinds);
}

/// `kinds` is (server key type, client key type).
fn our_client_vs_quinn_keys(
    mutual: bool,
    retry: bool,
    loss: u64,
    key_update: bool,
    size: usize,
    crypto: Arc<CryptoProvider>,
    kinds: (KeyKind, KeyKind),
) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let skey = TestKey::of(kinds.0);
    let ckey = TestKey::of(kinds.1);
    let sc = quinn_server_config(&skey, mutual.then_some(&ckey), crypto);
    let endpoint =
        rt.block_on(async { quinn::Endpoint::server(sc, "127.0.0.1:0".parse().unwrap()).unwrap() });
    let addr = endpoint.local_addr().unwrap();
    let server = rt.spawn(quinn_echo_server(endpoint, retry));
    let cfg = our_config(mutual.then_some(&ckey), Some(&skey), true);
    let conn = run_our_client(addr, cfg, payload(size), loss, key_update);
    assert_eq!(conn.peer_spki_sha256(), Some(&skey.id.spki_sha256()));
    assert_eq!(conn.alpn(), ALPN);
    let peer_key = rt.block_on(server).unwrap();
    if mutual {
        assert_eq!(peer_key, Some(ckey.spki()));
    }
    eprintln!("client stats: {:?}", conn.stats());
}

fn supported_test_groups() -> impl Iterator<Item = &'static dyn SupportedKxGroup> {
    [
        #[cfg(feature = "x25519mlkem768")]
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        #[cfg(feature = "secp256r1mlkem768")]
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
        // P-384/ML-KEM-1024 is not exposed by the pinned rustls provider.
        #[cfg(feature = "ml-kem-1024")]
        rustls::crypto::aws_lc_rs::kx_group::MLKEM1024,
        #[cfg(feature = "ml-kem-768")]
        rustls::crypto::aws_lc_rs::kx_group::MLKEM768,
        #[cfg(feature = "secp384r1")]
        rustls::crypto::ring::kx_group::SECP384R1,
        #[cfg(feature = "x25519")]
        rustls::crypto::ring::kx_group::X25519,
        #[cfg(feature = "secp256r1")]
        rustls::crypto::ring::kx_group::SECP256R1,
    ]
    .into_iter()
}

#[test]
fn each_supported_group_interoperates_in_both_roles() {
    for group in supported_test_groups() {
        let p = CryptoProvider {
            kx_groups: vec![group],
            ..rustls::crypto::ring::default_provider()
        };
        let p = Arc::new(p);
        our_client_vs_quinn_with(true, false, 0, false, 3_000, p.clone());
        quinn_client_vs_our_server_with(true, 0, false, 3_000, 1, p);
    }
}

/// Our client sends a share only for its most preferred group. A server
/// limited to the least preferred one answers with a HelloRetryRequest,
/// which the client must follow to complete the handshake.
#[test]
fn client_follows_hello_retry_request() {
    let groups: Vec<_> = supported_test_groups().collect();
    // With SecP384r1MLKEM1024 enabled, the client's first share is for a
    // group rustls lacks, so every group below needs a retry.
    let retried = if cfg!(feature = "secp384r1mlkem1024") {
        &groups[..]
    } else {
        &groups[1..]
    };
    for &group in retried {
        let p = CryptoProvider {
            kx_groups: vec![group],
            ..rustls::crypto::ring::default_provider()
        };
        our_client_vs_quinn_with(false, false, 0, false, 3_000, Arc::new(p));
    }
    // Also with a Retry packet and loss, so the second ClientHello is
    // retransmitted on its own.
    if let Some(&group) = retried.last() {
        let p = CryptoProvider {
            kx_groups: vec![group],
            ..rustls::crypto::ring::default_provider()
        };
        our_client_vs_quinn_with(true, true, 10, false, 3_000, Arc::new(p));
    }
}

fn supported_test_ciphers() -> impl Iterator<Item = rustls::SupportedCipherSuite> {
    use rustls::crypto::ring::cipher_suite;
    [
        #[cfg(feature = "aes-128-gcm")]
        cipher_suite::TLS13_AES_128_GCM_SHA256,
        #[cfg(feature = "aes-256-gcm")]
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        #[cfg(feature = "chacha20-poly1305")]
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ]
    .into_iter()
}

/// Force each enabled cipher independently in both roles, including key updates.
#[test]
fn each_enabled_cipher_interoperates() {
    for suite in supported_test_ciphers() {
        let mut p = (*provider()).clone();
        p.cipher_suites = vec![suite];
        let p = Arc::new(p);
        our_client_vs_quinn_with(true, false, 0, true, 60000, p.clone());
        quinn_client_vs_our_server_with(true, 0, true, 60000, 1, p);
    }
}

/// Same-algorithm and cyclic mixed-algorithm pairings, in both roles.
#[test]
fn representative_key_type_pairs_interoperate() {
    key_type_pairs_interoperate(false);
}

/// The remaining mixed pairings, run by the extended CI step.
#[test]
#[ignore = "extended authentication matrix"]
fn remaining_key_type_pairs_interoperate() {
    key_type_pairs_interoperate(true);
}

fn key_type_pairs_interoperate(extended: bool) {
    for (i, &server) in INTEROP_KEY_KINDS.iter().enumerate() {
        for (j, &client) in INTEROP_KEY_KINDS.iter().enumerate() {
            let representative = i == j || j == (i + 1) % INTEROP_KEY_KINDS.len();
            if representative == extended {
                continue;
            }
            eprintln!("server {server:?}, client {client:?}");
            let kinds = (server, client);
            our_client_vs_quinn_keys(true, false, 0, false, 3_000, provider(), kinds);
            quinn_client_vs_our_server_keys(true, 0, false, 3_000, 1, provider(), kinds);
        }
    }
}

#[test]
fn client_basic() {
    our_client_vs_quinn(false, false, 0, false, 20_000);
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
    conn.accept(cfg, now(), &mut buf[..n], None, rng).unwrap();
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
            while let Ok((n, fin)) = c.stream_read(*id, &mut b) {
                data.extend_from_slice(&b[..n]);
                if fin {
                    *echoed = true;
                    break;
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
    let kinds = (INTEROP_KEY_KINDS[0], INTEROP_KEY_KINDS[0]);
    quinn_client_vs_our_server_keys(
        mutual,
        loss,
        key_update,
        size,
        streams,
        client_provider,
        kinds,
    );
}

/// `kinds` is (server key type, client key type).
fn quinn_client_vs_our_server_keys(
    mutual: bool,
    loss: u64,
    key_update: bool,
    size: usize,
    streams: usize,
    client_provider: Arc<CryptoProvider>,
    kinds: (KeyKind, KeyKind),
) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let skey = TestKey::of(kinds.0);
    let ckey = TestKey::of(kinds.1);
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    let cfg = {
        let alpn: &'static [&'static [u8]] = leak([ALPN]);
        let mut c = Config::new(alpn);
        c.identity = Some(skey.id);
        if mutual {
            c.peer_auth = PeerAuth::Pinned(leak([ckey.id.spki_sha256()]));
        }
        c.max_remote_bidi_streams = 4;
        c.idle_timeout_ms = 10_000;
        leak(c)
    };
    // Finish a warm-up stream before forcing a key update. Every measured
    // stream then starts after the update instead of racing a wall-clock delay.
    let expect_streams = streams + usize::from(key_update);
    let server = std::thread::spawn(move || run_our_server(sock, cfg, loss, expect_streams));
    let qc = quinn_client_config_with(&skey, mutual.then_some(&ckey), client_provider);
    rt.block_on(async move {
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(qc);
        let conn = ep
            .connect(addr, "localhost")
            .unwrap()
            .await
            .expect("quinn: connect");
        if key_update {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(b"before key update").await.unwrap();
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(1024).await.unwrap(), b"before key update");
            conn.force_key_update();
        }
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
        assert_eq!(conn.peer_spki_sha256(), Some(&ckey.id.spki_sha256()));
    }
    assert!(
        !key_update || conn.stats().key_updates > 0,
        "server did not authenticate any packet in the new key phase"
    );
    eprintln!("server stats: {:?}", conn.stats());
}

#[test]
fn server_basic() {
    quinn_client_vs_our_server(false, 0, false, 20_000, 1);
}

#[test]
fn server_multi_stream() {
    quinn_client_vs_our_server(false, 0, false, 8_000, 4);
}

#[test]
fn server_key_update() {
    quinn_client_vs_our_server(false, 0, true, 60_000, 2);
}

/// Count key-share creation in the rustls client without modifying its crypto.
#[derive(Debug)]
struct ObservedGroup {
    inner: &'static dyn SupportedKxGroup,
    starts: AtomicUsize,
}

impl ObservedGroup {
    fn new(inner: &'static dyn SupportedKxGroup) -> &'static Self {
        leak(Self {
            inner,
            starts: AtomicUsize::new(0),
        })
    }

    fn starts(&self) -> usize {
        self.starts.load(Ordering::Relaxed)
    }
}

impl SupportedKxGroup for ObservedGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        self.starts.fetch_add(1, Ordering::Relaxed);
        self.inner.start()
    }

    fn name(&self) -> rustls::NamedGroup {
        self.inner.name()
    }

    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> Result<CompletedKeyExchange, rustls::Error> {
        self.inner.start_and_complete(peer_pub_key)
    }

    fn fips(&self) -> bool {
        self.inner.fips()
    }

    fn usable_for_version(&self, version: rustls::ProtocolVersion) -> bool {
        self.inner.usable_for_version(version)
    }
}

/// The initial share is classical (or an unrelated hybrid), so the second
/// group cannot be sent as an implicit hybrid component. A new share for it
/// proves that the client processed an HRR selecting that group.
fn server_retry_case(
    first: &'static dyn SupportedKxGroup,
    selected: &'static dyn SupportedKxGroup,
) {
    let first = ObservedGroup::new(first);
    let selected = ObservedGroup::new(selected);
    let p = CryptoProvider {
        kx_groups: vec![first, selected],
        ..rustls::crypto::ring::default_provider()
    };
    quinn_client_vs_our_server_with(true, 0, false, 3_000, 1, Arc::new(p));
    assert_eq!(first.starts(), 1, "initial share: {:?}", first.name());
    assert_eq!(selected.starts(), 1, "HRR share: {:?}", selected.name());
}

/// Exercise direct negotiation and retry to a preferred or enabled group.
#[test]
fn server_hello_retry_request() {
    use rustls::crypto::ring::kx_group::{SECP256R1, SECP384R1, X25519};
    let first = if !cfg!(feature = "secp384r1") {
        SECP384R1
    } else if !cfg!(feature = "x25519") {
        X25519
    } else {
        SECP256R1
    };
    for group in supported_test_groups() {
        if first.name() != group.name() {
            server_retry_case(first, group);
        }
    }
    // Preserve the original server-only authentication/no-retry scenario.
    #[cfg(feature = "secp256r1")]
    {
        let group = ObservedGroup::new(SECP256R1);
        let p = CryptoProvider {
            kx_groups: vec![group],
            ..rustls::crypto::ring::default_provider()
        };
        quinn_client_vs_our_server_with(false, 0, false, 3_000, 1, Arc::new(p));
        assert_eq!(group.starts(), 1, "P-256 must not retry");
    }
    #[cfg(all(not(feature = "x25519"), feature = "secp256r1"))]
    if first.name() != X25519.name() {
        server_retry_case(X25519, SECP256R1);
    }
    #[cfg(all(not(feature = "x25519mlkem768"), feature = "secp256r1"))]
    server_retry_case(
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        SECP256R1,
    );
}

/// A client offering only X25519MLKEM768 completes the post-quantum
/// handshake; its ClientHello spans two Initial packets.
#[cfg(feature = "x25519mlkem768")]
#[test]
fn server_accepts_hybrid_only_client() {
    let p = CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
        ..rustls::crypto::ring::default_provider()
    };
    quinn_client_vs_our_server_with(true, 5, false, 3_000, 1, Arc::new(p));
}

/// With `p256` disabled, a P-256-only client is refused cleanly.
#[cfg(not(feature = "secp256r1"))]
#[test]
fn server_rejects_p256_only_client() {
    reject_single_group_client(rustls::crypto::ring::kx_group::SECP256R1);
}

#[cfg(not(feature = "secp256r1mlkem768"))]
#[test]
fn server_rejects_disabled_p256_hybrid_client() {
    reject_single_group_client(rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768);
}

/// A client that offers only P-384 is refused cleanly when disabled.
#[cfg(not(feature = "secp384r1"))]
#[test]
fn server_rejects_p384_only_client() {
    reject_single_group_client(rustls::crypto::ring::kx_group::SECP384R1);
}

#[cfg(not(feature = "x25519"))]
#[test]
fn server_rejects_x25519_only_client() {
    reject_single_group_client(rustls::crypto::ring::kx_group::X25519);
}

#[cfg(any(
    not(feature = "secp256r1"),
    not(feature = "secp256r1mlkem768"),
    not(feature = "secp384r1"),
    not(feature = "x25519"),
))]
fn reject_single_group_client(group: &'static dyn SupportedKxGroup) {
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

// A macro rather than a generic function: the store trait `Endpoint` is
// generic over is private to the crate, so each call names a concrete store.
macro_rules! endpoint_test {
    ($store:expr, $clients:expr, $retry:expr $(,)?) => {{
        let store = $store;
        let clients: usize = $clients;
        let retry: bool = $retry;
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
            let mut ep: Endpoint<'static, SocketAddr, _> = Endpoint::new(cfg, store);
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
            while !stop2.load(Ordering::Relaxed) {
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
        stop.store(true, Ordering::Relaxed);
        let (accepted, closed, live, retries) = server.join().unwrap();
        assert_eq!(accepted, clients);
        assert_eq!(closed, clients);
        if retry {
            // Every client must have gone through a Retry first. The stateless
            // server answers each datagram of a client's first flight, and an
            // large ClientHello can span several; clients ignore later Retries.
            // rustls sends one initial share (plus a possible classical component).
            let per_client = 3;
            assert!(
                (clients..=clients * per_client).contains(&retries),
                "retries={retries}"
            );
        } else {
            assert_eq!(retries, 0);
        }
        eprintln!("endpoint: accepted={accepted} closed={closed} live={live} retries={retries}");
    }};
}

#[test]
fn endpoint_array_store() {
    endpoint_test!(
        ArrayStore::<'static, SocketAddr, 3, 4, 2048>::new(),
        3,
        false,
    );
}

#[test]
fn endpoint_with_retry() {
    endpoint_test!(
        ArrayStore::<'static, SocketAddr, 3, 4, 2048>::new(),
        3,
        true,
    );
}

#[cfg(feature = "alloc")]
#[test]
fn endpoint_heap_store() {
    endpoint_test!(HeapStore::<'static, SocketAddr, 4, 2048>::new(8), 5, false);
}

// ---------------------------------------------------------------------------
// Unreliable datagrams (RFC 9221). quinn enables DATAGRAM frames by default.

type DgramConn = Connection<'static, 4, 2048, 48, 4096>;

/// Payload sizes exchanged one at a time; the last is our largest datagram.
fn datagram_sizes(max: usize) -> [usize; 5] {
    [0, 1, 100, 1000, max]
}

#[test]
fn client_datagrams() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let skey = TestKey::of(INTEROP_KEY_KINDS[0]);
    let sc = quinn_server_config(&skey, None, provider());
    let endpoint =
        rt.block_on(async { quinn::Endpoint::server(sc, "127.0.0.1:0".parse().unwrap()).unwrap() });
    let addr = endpoint.local_addr().unwrap();
    let server = rt.spawn(async move {
        let conn = endpoint
            .accept()
            .await
            .unwrap()
            .await
            .expect("quinn: handshake failed");
        let mut echoed = 0;
        while let Ok(d) = conn.read_datagram().await {
            conn.send_datagram(d).expect("quinn: send_datagram");
            echoed += 1;
        }
        echoed
    });
    let cfg = our_config(None, Some(&skey), true);
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let start = std::time::Instant::now();
    let mut conn = Box::new(DgramConn::new());
    conn.connect(cfg, Instant::from_micros(0), rng).unwrap();
    let mut peer = Some(addr);
    let mut next = 0;
    let mut waiting: Option<Vec<u8>> = None;
    drive(&mut conn, &sock, &mut peer, start, 0, |c, now| {
        while c.poll_event().is_some() {}
        if c.is_closed() {
            return true;
        }
        if !c.is_established() {
            return false;
        }
        let max = c.datagram_max_size().expect("quinn accepts datagrams");
        if let Some(want) = &waiting {
            let mut b = [0u8; 2048];
            match c.datagram_recv(&mut b) {
                Ok(n) => {
                    assert_eq!(&b[..n], &want[..], "echo mismatch");
                    waiting = None;
                    next += 1;
                }
                Err(Error::WouldBlock) => return false,
                Err(e) => panic!("{e:?}"),
            }
        }
        let sizes = datagram_sizes(max);
        if next == sizes.len() {
            c.close(now, 0, "done");
            return false;
        }
        let d = payload(sizes[next]);
        c.datagram_send(&d).unwrap();
        waiting = Some(d);
        false
    });
    assert_eq!(next, 5, "client finished early: {:?}", conn.close_reason());
    assert_eq!(rt.block_on(server).unwrap(), 5);
    let st = conn.stats();
    assert_eq!((st.datagrams_sent, st.datagrams_received), (5, 5));
}

fn run_our_datagram_echo_server(sock: UdpSocket, cfg: &'static Config<'static>) -> Box<DgramConn> {
    let start = std::time::Instant::now();
    let now = || Instant::from_micros(start.elapsed().as_micros() as u64);
    let mut conn = Box::new(DgramConn::new());
    let mut buf = [0u8; 2048];
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let (n, from) = sock.recv_from(&mut buf).unwrap();
    conn.accept(cfg, now(), &mut buf[..n], None, rng).unwrap();
    let mut peer = Some(from);
    drive(&mut conn, &sock, &mut peer, start, 0, |c, _now| {
        while c.poll_event().is_some() {}
        if c.is_closed() {
            return true;
        }
        let mut b = [0u8; 2048];
        while let Ok(n) = c.datagram_recv(&mut b) {
            c.datagram_send(&b[..n]).expect("echo datagram");
        }
        false
    });
    conn
}

#[test]
fn server_datagrams() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let skey = TestKey::of(INTEROP_KEY_KINDS[0]);
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    let cfg = our_config(Some(&skey), None, false);
    let server = std::thread::spawn(move || run_our_datagram_echo_server(sock, cfg));
    let qc = quinn_client_config(&skey, None);
    rt.block_on(async move {
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(qc);
        let conn = ep
            .connect(addr, "localhost")
            .unwrap()
            .await
            .expect("quinn: connect");
        // quinn's limit can exceed ours, which the echo must also respect.
        let max = conn.max_datagram_size().expect("server enabled datagrams");
        for len in datagram_sizes(max.min(1100)) {
            let data = payload(len);
            conn.send_datagram(data.clone().into()).unwrap();
            let back = tokio::time::timeout(Duration::from_secs(5), conn.read_datagram())
                .await
                .expect("echo timed out")
                .unwrap();
            assert_eq!(&back[..], &data[..]);
        }
        conn.close(0u32.into(), b"bye");
        ep.wait_idle().await;
    });
    let conn = server.join().unwrap();
    assert_eq!(
        conn.close_reason(),
        Some(CloseReason::Peer { app: true, code: 0 })
    );
    let st = conn.stats();
    assert_eq!((st.datagrams_sent, st.datagrams_received), (5, 5));
}
