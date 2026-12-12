//! TLS protocol regression and interoperability vectors.

use super::*;
struct NoOutput;

impl HandshakeSink for NoOutput {
    fn write(&mut self, _: Level, _: &[u8]) -> Result<(), TransportError> {
        panic!("unexpected handshake output");
    }
}

#[test]
fn candidate_peer_key_hidden_until_finished() {
    for identity in crate::auth::test_identities(1) {
        candidate_peer_key_hidden_until_finished_for(&identity);
    }
}

fn candidate_peer_key_hidden_until_finished_for(identity: &Identity) {
    let pins = [identity.spki_sha256()];
    let mut cfg = Config::new(&[b"test"]);
    cfg.peer_auth = PeerAuth::Pinned(&pins);
    let mut tls = Tls::EMPTY;
    tls.is_client = true;
    tls.state = State::WaitServerCert;
    tls.suite = Some(CIPHER_SUITES[0]);
    tls.transcript = Some(Transcript::new());
    let mut buf = [0; 16 + auth::MAX_SPKI_LEN];
    let mut w = Writer::new(&mut buf);
    w.u8(hs::CERTIFICATE).unwrap();
    w.vec24(|w| {
        w.u8(0)?;
        w.vec24(|w| {
            w.vec24(|w| w.bytes(identity.spki_der()))?;
            w.u16(0)
        })
    })
    .unwrap();
    tls.read_message(&cfg, Level::Handshake, w.written(), &[], &mut NoOutput)
        .unwrap();
    assert_eq!(tls.peer_spki_sha256, Some(pins[0]));
    assert!(tls.peer_spki_sha256().is_none());
    let [hi, lo] = identity.scheme().to_be_bytes();
    let invalid_verify = [hs::CERTIFICATE_VERIFY, 0, 0, 5, hi, lo, 0, 1, 0];
    assert!(
        tls.read_message(&cfg, Level::Handshake, &invalid_verify, &[], &mut NoOutput)
            .is_err()
    );
    assert!(tls.peer_spki_sha256().is_none());
}

/// RPK must be explicitly selected in EncryptedExtensions. In particular,
/// absence must not be interpreted as implicit acceptance of a raw key.
#[test]
fn client_requires_explicit_server_rpk_selection() {
    let identity = crate::auth::test_identity(1);
    let mut cfg = Config::new(&[b"test"]);
    for (has_identity, server_type, client_type, expected_alert) in [
        (false, None, None, Some(alert::UNSUPPORTED_CERTIFICATE)),
        (false, Some(0), None, Some(alert::ILLEGAL_PARAMETER)),
        (false, Some(2), None, None),
        (false, Some(2), Some(2), Some(alert::UNSUPPORTED_EXTENSION)),
        (true, Some(2), Some(0), Some(alert::ILLEGAL_PARAMETER)),
        (true, Some(2), None, None),
        (true, Some(2), Some(2), None),
    ] {
        cfg.identity = has_identity.then_some(&identity);
        let mut tls = Tls::EMPTY;
        tls.is_client = true;
        tls.state = State::WaitEncryptedExtensions;
        tls.suite = Some(CIPHER_SUITES[0]);
        tls.transcript = Some(Transcript::new());
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        w.u8(hs::ENCRYPTED_EXTENSIONS).unwrap();
        w.vec24(|w| {
            w.vec16(|w| {
                w.u16(ext::ALPN)?;
                w.vec16(|w| w.vec16(|w| w.vec8(|w| w.bytes(b"test"))))?;
                w.u16(ext::QUIC_TRANSPORT_PARAMETERS)?;
                // Empty initial_source_connection_id and original_destination_connection_id.
                w.vec16(|w| w.bytes(&[0x0f, 0, 0x00, 0]))?;
                for (kind, ty) in [
                    (ext::SERVER_CERT_TYPE, server_type),
                    (ext::CLIENT_CERT_TYPE, client_type),
                ] {
                    if let Some(ty) = ty {
                        w.u16(kind)?;
                        w.vec16(|w| w.u8(ty))?;
                    }
                }
                Ok(())
            })
        })
        .unwrap();
        let result = tls.read_message(&cfg, Level::Handshake, w.written(), &[], &mut NoOutput);
        match expected_alert {
            Some(alert) => {
                assert_eq!(
                    result.unwrap_err().code,
                    crate::types::code::CRYPTO_ERROR + u64::from(alert)
                );
                assert_eq!(tls.state, State::WaitEncryptedExtensions);
            }
            None => {
                result.unwrap();
                assert_eq!(tls.state, State::WaitCertOrCertReq);
                assert_eq!(tls.client_rpk_negotiated, client_type == Some(2));
            }
        }
    }
}

/// A server requires an explicit RPK offer and, for mutual authentication,
/// requires the client to advertise that it can send a raw public key.
#[test]
fn server_requires_explicit_rpk_offers() {
    struct Capture(crate::auth::std::vec::Vec<u8>);
    impl HandshakeSink for Capture {
        fn write(&mut self, _: Level, data: &[u8]) -> Result<(), TransportError> {
            self.0.extend_from_slice(data);
            Ok(())
        }
    }
    let identity = crate::auth::test_identity(1);
    let pins = [identity.spki_sha256()];
    let mut cfg = Config::new(&[b"test"]);
    cfg.identity = Some(&identity);
    let mut client = Tls::EMPTY;
    let mut hello = Capture(crate::auth::std::vec::Vec::new());
    client
        .start_client(&cfg, [1; 32], [2; 32], &[0x0f, 0], &mut hello)
        .unwrap();
    let mut body = Reader::new(&hello.0[HANDSHAKE_HEADER_LEN..]);
    body.bytes(34).unwrap();
    body.vec8().unwrap();
    body.vec16().unwrap();
    body.vec8().unwrap();
    let prefix = &hello.0[HANDSHAKE_HEADER_LEN..HANDSHAKE_HEADER_LEN + body.position()];
    let extensions = body.vec16().unwrap();
    for (mutual, server_offer, client_offer, expected_alert) in [
        (false, None, Some(2), Some(alert::UNSUPPORTED_CERTIFICATE)),
        (
            false,
            Some(0),
            Some(2),
            Some(alert::UNSUPPORTED_CERTIFICATE),
        ),
        (false, Some(2), None, None),
        (false, Some(2), Some(0), None),
        (true, Some(2), None, Some(alert::CERTIFICATE_REQUIRED)),
        (true, Some(2), Some(0), Some(alert::CERTIFICATE_REQUIRED)),
        (true, Some(2), Some(2), None),
    ] {
        cfg.peer_auth = if mutual {
            PeerAuth::Pinned(&pins)
        } else {
            PeerAuth::None
        };
        let mut buf = [0u8; CLIENT_HELLO_BUF];
        let mut w = Writer::new(&mut buf);
        w.bytes(prefix).unwrap();
        w.vec16(|w| {
            let mut r = Reader::new(extensions);
            while !r.is_empty() {
                let kind = r.u16().unwrap();
                let data = r.vec16().unwrap();
                match kind {
                    ext::SERVER_CERT_TYPE | ext::CLIENT_CERT_TYPE => {}
                    _ => {
                        w.u16(kind)?;
                        w.vec16(|w| w.bytes(data))?;
                    }
                }
            }
            for (kind, offer) in [
                (ext::SERVER_CERT_TYPE, server_offer),
                (ext::CLIENT_CERT_TYPE, client_offer),
            ] {
                if let Some(ty) = offer {
                    w.u16(kind)?;
                    w.vec16(|w| w.vec8(|w| w.u8(ty)))?;
                }
            }
            Ok(())
        })
        .unwrap();
        let server = Tls::EMPTY;
        let result = server.negotiate_client_hello(&cfg, w.written());
        match (result, expected_alert) {
            (
                Ok(super::server::ClientHelloAction::Accept {
                    want_client_auth, ..
                }),
                None,
            ) => assert_eq!(want_client_auth, mutual),
            (Err(err), Some(alert)) => assert_eq!(
                err.code,
                crate::types::code::CRYPTO_ERROR + u64::from(alert)
            ),
            _ => panic!("unexpected certificate negotiation result"),
        }
    }
}

/// Even an insecure client accepts only one correctly framed raw key.
#[test]
fn raw_public_key_certificate_rejects_multiple_entries() {
    let identity = crate::auth::test_identity(1);
    let mut cfg = Config::new(&[b"test"]);
    cfg.peer_auth = PeerAuth::InsecureAcceptAnyServer;
    let mut tls = Tls::EMPTY;
    tls.is_client = true;
    tls.state = State::WaitServerCert;
    tls.suite = Some(CIPHER_SUITES[0]);
    tls.transcript = Some(Transcript::new());
    let mut buf = [0u8; 2 * auth::MAX_SPKI_LEN + 32];
    let mut w = Writer::new(&mut buf);
    w.u8(hs::CERTIFICATE).unwrap();
    w.vec24(|w| {
        w.u8(0)?;
        w.vec24(|w| {
            for _ in 0..2 {
                w.vec24(|w| w.bytes(identity.spki_der()))?;
                w.u16(0)?;
            }
            Ok(())
        })
    })
    .unwrap();
    let err = tls
        .read_message(&cfg, Level::Handshake, w.written(), &[], &mut NoOutput)
        .unwrap_err();
    assert_eq!(
        err.code,
        crate::types::code::CRYPTO_ERROR + u64::from(alert::BAD_CERTIFICATE)
    );
    assert!(tls.peer_key.is_none());
    assert!(tls.peer_spki_sha256().is_none());
}

/// A valid signature under a scheme that does not belong to the peer's
/// key type is refused before any verification.
#[test]
fn certificate_verify_scheme_must_match_key_type() {
    for identity in crate::auth::test_identities(1) {
        let mut tls = Tls::EMPTY;
        tls.is_client = true;
        tls.state = State::WaitServerCertVerify;
        tls.suite = Some(CIPHER_SUITES[0]);
        tls.transcript = Some(Transcript::new());
        tls.peer_key = Some(PeerKey::from_spki(identity.spki_der()).ok().unwrap());
        let mut content = [0u8; VERIFY_INPUT_LEN];
        let n = signed_content(
            &mut content,
            SERVER_VERIFY_CONTEXT,
            tls.transcript_hash().as_slice(),
        );
        let mut sig = [0u8; MAX_SIG_LEN];
        let len = identity.sign(&content[..n], &mut sig).unwrap();
        let wrong = SCHEMES
            .iter()
            .copied()
            .find(|&scheme| scheme != identity.scheme())
            .unwrap_or(0x0804);
        for (scheme, ok) in [(wrong, false), (identity.scheme(), true)] {
            let mut buf = [0u8; 8 + MAX_SIG_LEN];
            let mut w = Writer::new(&mut buf);
            w.u8(hs::CERTIFICATE_VERIFY).unwrap();
            w.vec24(|w| {
                w.u16(scheme)?;
                w.vec16(|w| w.bytes(&sig[..len]))
            })
            .unwrap();
            let mut probe = Tls::EMPTY;
            probe.is_client = true;
            probe.state = State::WaitServerCertVerify;
            probe.suite = Some(CIPHER_SUITES[0]);
            probe.transcript = Some(Transcript::new());
            probe.peer_key = Some(PeerKey::from_spki(identity.spki_der()).ok().unwrap());
            let cfg = Config::new(&[b"test"]);
            let r = probe.read_message(&cfg, Level::Handshake, w.written(), &[], &mut NoOutput);
            match r {
                Ok(()) => assert!(ok),
                Err(e) => {
                    assert!(!ok);
                    assert_eq!(e.reason, "tls: unoffered signature scheme");
                }
            }
        }
    }
}

/// A CertificateRequest that omits our identity's scheme makes the client
/// send an empty Certificate (RFC 8446 §4.4.2).
#[test]
fn certificate_request_without_our_scheme_skips_signature() {
    for identity in crate::auth::test_identities(1) {
        let mut cfg = Config::new(&[b"test"]);
        cfg.identity = Some(&identity);
        for (scheme, no_sig) in [(identity.scheme(), false), (0x0804, true)] {
            let mut tls = Tls::EMPTY;
            tls.is_client = true;
            tls.state = State::WaitCertOrCertReq;
            tls.suite = Some(CIPHER_SUITES[0]);
            tls.transcript = Some(Transcript::new());
            let mut buf = [0u8; 32];
            let mut w = Writer::new(&mut buf);
            w.u8(hs::CERTIFICATE_REQUEST).unwrap();
            w.vec24(|w| {
                w.u8(0)?;
                w.vec16(|w| {
                    w.u16(ext::SIGNATURE_ALGORITHMS)?;
                    w.vec16(|w| w.vec16(|w| w.u16(scheme)))
                })
            })
            .unwrap();
            tls.read_message(&cfg, Level::Handshake, w.written(), &[], &mut NoOutput)
                .unwrap();
            assert!(tls.client_auth);
            assert_eq!(tls.client_auth_no_sig, no_sig);
        }
    }
}

#[test]
fn client_certificate_is_empty_without_rpk_negotiation() {
    struct Capture {
        cert_len: Option<usize>,
        verify: bool,
    }
    impl Capture {
        fn record(&mut self, stream: &[u8]) {
            let mut r = Reader::new(stream);
            while !r.is_empty() {
                let ty = r.u8().unwrap();
                let len = r.vec24().unwrap().len();
                match ty {
                    hs::CERTIFICATE => self.cert_len = Some(4 + len),
                    hs::CERTIFICATE_VERIFY => self.verify = true,
                    _ => {}
                }
            }
        }
    }
    // The handshake stream, reassembled across writes.
    struct Stream(crate::auth::std::vec::Vec<u8>);
    impl HandshakeSink for Stream {
        fn write(&mut self, _: Level, data: &[u8]) -> Result<(), TransportError> {
            self.0.extend_from_slice(data);
            Ok(())
        }
    }
    let identity = crate::auth::test_identity(1);
    let mut cfg = Config::new(&[b"test"]);
    cfg.identity = Some(&identity);
    for negotiated in [false, true] {
        let mut tls = Tls::EMPTY;
        tls.is_client = true;
        tls.state = State::WaitServerFinished;
        tls.suite = Some(CIPHER_SUITES[0]);
        tls.transcript = Some(Transcript::new());
        tls.client_auth = true;
        tls.client_rpk_negotiated = negotiated;
        let mac = tls.s_hs.finished(tls.transcript_hash().as_slice());
        let len = mac.as_slice().len();
        let mut msg = [0u8; 4 + MAX_HASH_LEN];
        msg[..4].copy_from_slice(&[hs::FINISHED, 0, 0, len as u8]);
        msg[4..4 + len].copy_from_slice(mac.as_slice());
        let mut stream = Stream(crate::auth::std::vec::Vec::new());
        tls.read_message(&cfg, Level::Handshake, &msg[..4 + len], &[], &mut stream)
            .unwrap();
        let mut capture = Capture {
            cert_len: None,
            verify: false,
        };
        capture.record(&stream.0);
        assert_eq!(capture.verify, negotiated);
        assert_eq!(capture.cert_len == Some(8), !negotiated);
        assert!(tls.is_complete());
    }
}

#[test]
fn client_hello_offers_only_enabled_algorithms() {
    struct Capture<'a>(&'a mut [u8]);
    impl HandshakeSink for Capture<'_> {
        fn write(&mut self, level: Level, data: &[u8]) -> Result<(), TransportError> {
            assert_eq!(level, Level::Initial);
            self.0[..data.len()].copy_from_slice(data);
            Ok(())
        }
    }
    let mut buf = [0; CLIENT_HELLO_BUF];
    let mut tls = Tls::EMPTY;
    let cfg = Config::new(&[b"test"]);
    tls.start_client(&cfg, [1; 32], [2; 32], &[], &mut Capture(&mut buf))
        .unwrap();
    let mut msg = Reader::new(&buf);
    assert_eq!(msg.u8().unwrap(), hs::CLIENT_HELLO);
    let mut body = Reader::new(msg.vec24().unwrap());
    body.bytes(34).unwrap(); // legacy version and random
    body.vec8().unwrap(); // session ID
    let mut suites = Reader::new(body.vec16().unwrap());
    let expected: &[u16] = &[
        #[cfg(feature = "aes-256-gcm")]
        0x1302,
        #[cfg(feature = "chacha20-poly1305")]
        0x1303,
        #[cfg(feature = "aes-128-gcm")]
        0x1301,
    ];
    for &id in expected {
        assert_eq!(suites.u16().unwrap(), id);
    }
    assert!(suites.is_empty());
    for id in [0x1301, 0x1302, 0x1303, 0x1304, 0x1305] {
        assert_eq!(CipherSuite::from_wire(id).is_some(), expected.contains(&id));
    }
    body.vec8().unwrap(); // compression
    let mut exts = Reader::new(body.vec16().unwrap());
    let mut groups_seen = false;
    let mut shares_seen = false;
    while !exts.is_empty() {
        let kind = exts.u16().unwrap();
        let mut data = Reader::new(exts.vec16().unwrap());
        // Wire values are spelled out to catch a wrong constant.
        let expected: &[(u16, usize)] = &[
            #[cfg(feature = "secp384r1mlkem1024")]
            (0x11ed, 1665),
            #[cfg(feature = "x25519mlkem768")]
            (0x11ec, 1184 + 32),
            #[cfg(feature = "secp256r1mlkem768")]
            (0x11eb, 1249),
            #[cfg(feature = "ml-kem-1024")]
            (0x0202, 1568),
            #[cfg(feature = "ml-kem-768")]
            (0x0201, 1184),
            #[cfg(feature = "secp384r1")]
            (0x0018, 97),
            #[cfg(feature = "x25519")]
            (0x001d, 32),
            #[cfg(feature = "secp256r1")]
            (0x0017, 65),
        ];
        if kind == ext::SUPPORTED_GROUPS {
            let mut groups = Reader::new(data.vec16().unwrap());
            for &(group, _) in expected {
                assert_eq!(groups.u16().unwrap(), group);
            }
            assert!(groups.is_empty());
            groups_seen = true;
        } else if kind == ext::KEY_SHARE {
            // Only the most preferred group gets a share.
            let mut shares = Reader::new(data.vec16().unwrap());
            let (group, len) = expected[0];
            assert_eq!(shares.u16().unwrap(), group);
            assert_eq!(shares.vec16().unwrap().len(), len);
            assert!(shares.is_empty());
            shares_seen = true;
        }
    }
    assert!(groups_seen && shares_seen);
}

#[cfg(not(feature = "aes-128-gcm"))]
#[test]
fn rejects_disabled_aes128_cipher_suite_in_both_roles() {
    let mut body = [0u8; 39];
    body[..2].copy_from_slice(&LEGACY_HELLO_VERSION.to_be_bytes());
    // ClientHello: empty session ID, one cipher suite, TLS AES-128-GCM.
    body[35..39].copy_from_slice(&[0, 2, 0x13, 0x01]);
    let mut tls = Tls::EMPTY;
    let cfg = Config::new(&[b"test"]);
    assert!(matches!(
        tls.negotiate_client_hello(&cfg, &body),
        Err(e) if e.reason == "tls: no common cipher suite"
    ));
    // ServerHello: empty session ID, selected TLS AES-128-GCM.
    body[35..37].copy_from_slice(&[0x13, 0x01]);
    assert!(matches!(
        tls.on_server_hello(&cfg, &[], &body[..37], &[], &mut NoOutput),
        Err(e) if e.reason == "tls: unoffered cipher suite"
    ));
}

// Fixtures generated with OpenSSL 3.5.5 using genpkey -pkeyopt hexseed
// and pkeyutl -encap -pkeyopt hexikme. The two HKDF inputs are [3; 32]
// and [7; 32]; fixtures contain raw public key, ciphertext, shared secret.
#[cfg(pure_mlkem)]
#[test]
fn standalone_mlkem_matches_openssl() {
    let cases: &[(u16, &str)] = &[
        #[cfg(feature = "ml-kem-768")]
        (MLKEM768, include_str!("../testdata/ml-kem-768-openssl.hex")),
        #[cfg(feature = "ml-kem-1024")]
        (
            MLKEM1024,
            include_str!("../testdata/ml-kem-1024-openssl.hex"),
        ),
    ];
    for &(group, fixture) in cases {
        let mut lines = fixture.lines();
        let ek = hex::decode(lines.next().unwrap()).unwrap();
        let ct = hex::decode(lines.next().unwrap()).unwrap();
        let ss = hex::decode(lines.next().unwrap()).unwrap();
        let offer = KeyShare::client_offer(group, &[3; 32]).unwrap();
        let mut buf = [0u8; 1572];
        let mut w = Writer::new(&mut buf);
        offer.write(&mut w).unwrap();
        assert_eq!(&w.written()[4..], ek.as_slice());
        let peer = KeyShare::parse(group, &ek, true).unwrap();
        let (reply, shared) = KeyShare::server_agree(&peer, &[7; 32]).unwrap();
        let mut w = Writer::new(&mut buf);
        reply.write(&mut w).unwrap();
        assert_eq!(&w.written()[4..], ct.as_slice());
        assert_eq!(shared.as_slice(), ss.as_slice());
        let peer = KeyShare::parse(group, &ct, false).unwrap();
        let shared = KeyShare::client_agree(&peer, &[3; 32]).unwrap();
        assert_eq!(shared.as_slice(), ss.as_slice());
    }
}

// Independent OpenSSL ML-KEM and cryptography ECDH fixtures. Each line
// contains the full client share, server share, or combined shared secret.
#[cfg(nist_hybrid)]
#[test]
fn nist_hybrids_match_openssl() {
    let cases: &[(u16, &str, usize, usize, usize)] = &[
        #[cfg(feature = "secp256r1mlkem768")]
        (
            0x11eb,
            include_str!("../testdata/secp256r1mlkem768-openssl.hex"),
            65,
            1249,
            1153,
        ),
        #[cfg(feature = "secp384r1mlkem1024")]
        (
            0x11ed,
            include_str!("../testdata/secp384r1mlkem1024-openssl.hex"),
            97,
            1665,
            1665,
        ),
    ];
    for &(group, fixture, point_len, offer_len, reply_len) in cases {
        let mut lines = fixture.lines();
        let offer = hex::decode(lines.next().unwrap()).unwrap();
        let reply = hex::decode(lines.next().unwrap()).unwrap();
        let secret = hex::decode(lines.next().unwrap()).unwrap();
        assert_eq!(offer.len(), offer_len);
        assert_eq!(reply.len(), reply_len);
        assert_eq!(secret.len(), (point_len - 1) / 2 + 32);
        assert_eq!(offer[0], 4);
        assert_eq!(reply[0], 4);
        let client_seed = [3; 32];
        let server_seed = [7; 32];
        let mut buf = [0; 1669];
        let mut w = Writer::new(&mut buf);
        KeyShare::client_offer(group, &client_seed)
            .unwrap()
            .write(&mut w)
            .unwrap();
        assert_eq!(&w.written()[4..], offer.as_slice());
        let parsed = KeyShare::parse(group, &offer, true).unwrap();
        let (response, shared) = KeyShare::server_agree(&parsed, &server_seed).unwrap();
        let mut w = Writer::new(&mut buf);
        response.write(&mut w).unwrap();
        assert_eq!(&w.written()[4..], reply.as_slice());
        assert_eq!(shared.as_slice(), secret.as_slice());
        let parsed = KeyShare::parse(group, &reply, false).unwrap();
        assert_eq!(
            KeyShare::client_agree(&parsed, &client_seed)
                .unwrap()
                .as_slice(),
            secret.as_slice()
        );

        // Wrong lengths, wrong role, compressed and off-curve points,
        // noncanonical KEM keys, and implicit rejection of corrupt ct.
        for (bytes, from_client) in [(offer.as_slice(), true), (reply.as_slice(), false)] {
            assert!(KeyShare::parse(group, &bytes[..bytes.len() - 1], from_client).is_err());
            let mut too_long = [0u8; 1666];
            too_long[..bytes.len()].copy_from_slice(bytes);
            assert!(KeyShare::parse(group, &too_long[..bytes.len() + 1], from_client).is_err());
            for invalid_prefix in [2, 4] {
                let mut malformed = [0u8; 1665];
                malformed[..bytes.len()].copy_from_slice(bytes);
                malformed[..point_len].fill(0);
                malformed[0] = invalid_prefix;
                let peer = KeyShare::parse(group, &malformed[..bytes.len()], from_client).unwrap();
                if from_client {
                    assert!(matches!(KeyShare::server_agree(&peer, &server_seed), Err(e)
                        if e.code == crate::types::code::CRYPTO_ERROR + alert::ILLEGAL_PARAMETER as u64));
                } else {
                    assert!(matches!(KeyShare::client_agree(&peer, &client_seed), Err(e)
                        if e.code == crate::types::code::CRYPTO_ERROR + alert::ILLEGAL_PARAMETER as u64));
                }
            }
        }
        let wrong_role = KeyShare::parse(group, &offer, true).unwrap();
        assert!(KeyShare::client_agree(&wrong_role, &client_seed).is_err());
        let wrong_role = KeyShare::parse(group, &reply, false).unwrap();
        assert!(KeyShare::server_agree(&wrong_role, &server_seed).is_err());
        let mut bad_offer = offer.clone();
        bad_offer[point_len..].fill(0xff);
        let peer = KeyShare::parse(group, &bad_offer, true).unwrap();
        assert!(matches!(KeyShare::server_agree(&peer, &server_seed), Err(e)
            if e.code == crate::types::code::CRYPTO_ERROR + alert::ILLEGAL_PARAMETER as u64));
        let mut bad_reply = reply.clone();
        bad_reply[point_len] ^= 1;
        let peer = KeyShare::parse(group, &bad_reply, false).unwrap();
        let rejected = KeyShare::client_agree(&peer, &client_seed).unwrap();
        let ecdh_len = (point_len - 1) / 2;
        assert_eq!(&rejected.as_slice()[..ecdh_len], &secret[..ecdh_len]);
        assert_ne!(&rejected.as_slice()[ecdh_len..], &secret[ecdh_len..]);
    }
}

#[test]
fn disabled_nist_hybrid_groups_are_not_negotiable() {
    for (group, offer_len, reply_len, enabled) in [
        (0x11eb, 1249, 1153, cfg!(feature = "secp256r1mlkem768")),
        (0x11ed, 1665, 1665, cfg!(feature = "secp384r1mlkem1024")),
    ] {
        if !enabled {
            assert!(group_index(group).is_none());
            assert!(KeyShare::client_offer(group, &[3; 32]).is_err());
            assert!(
                matches!(KeyShare::parse(group, &[0; 1665][..offer_len], true),
                Err(e) if e.reason == "tls: unoffered group")
            );
            assert!(
                matches!(KeyShare::parse(group, &[0; 1665][..reply_len], false),
                Err(e) if e.reason == "tls: unoffered group")
            );
        } else {
            assert!(group_index(group).is_some());
        }
    }
}

#[test]
fn rejects_removed_mlkem512_group() {
    // MLKEM512 (0x0200) is not supported, even with all features enabled.
    assert!(group_index(0x0200).is_none());
    assert!(matches!(KeyShare::parse(0x0200, &[0; 800], true),
        Err(e) if e.reason == "tls: unoffered group"));
    assert!(matches!(KeyShare::parse(0x0200, &[0; 768], false),
        Err(e) if e.reason == "tls: unoffered group"));
    assert!(KeyShare::client_offer(0x0200, &[3; 32]).is_err());
}

#[test]
fn standalone_mlkem_key_shares() {
    fn encode(share: &OwnedShare, buf: &mut [u8]) -> usize {
        let mut w = Writer::new(buf);
        share.write(&mut w).unwrap();
        w.len()
    }
    let variants = [
        (0x0201, 1184, 1088, cfg!(feature = "ml-kem-768")),
        (0x0202, 1568, 1568, cfg!(feature = "ml-kem-1024")),
    ];
    for (group, ek_len, ct_len, enabled) in variants {
        let mut offer_buf = [0u8; 1573];
        let mut reply_buf = [0u8; 1573];
        if !enabled {
            assert!(matches!(KeyShare::parse(group, &offer_buf[..ek_len], true),
                Err(e) if e.reason == "tls: unoffered group"));
            assert!(
                matches!(KeyShare::parse(group, &reply_buf[..ct_len], false),
                Err(e) if e.reason == "tls: unoffered group")
            );
            continue;
        }
        let client_seed = [3; 32];
        let server_seed = [7; 32];
        let offer = KeyShare::client_offer(group, &client_seed).unwrap();
        let n = encode(&offer, &mut offer_buf);
        assert_eq!(n, ek_len + 4);
        let mut r = Reader::new(&offer_buf[..n]);
        assert_eq!(r.u16().unwrap(), group);
        let ek = r.vec16().unwrap();
        let parsed = KeyShare::parse(group, ek, true).unwrap();
        let (reply, server_shared) = KeyShare::server_agree(&parsed, &server_seed).unwrap();
        let n = encode(&reply, &mut reply_buf);
        assert_eq!(n, ct_len + 4);
        let mut r = Reader::new(&reply_buf[..n]);
        assert_eq!(r.u16().unwrap(), group);
        let ct = r.vec16().unwrap();
        let parsed = KeyShare::parse(group, ct, false).unwrap();
        let client_shared = KeyShare::client_agree(&parsed, &client_seed).unwrap();
        assert_eq!(server_shared.as_slice().len(), 32);
        assert_eq!(server_shared.as_slice(), client_shared.as_slice());
        // Incorrectly sized shares must fail before invoking ML-KEM.
        for (len, from_client) in [(ek_len, true), (ct_len, false)] {
            for bad_len in [0, len - 1, len + 1] {
                assert!(
                    matches!(KeyShare::parse(group, &offer_buf[..bad_len], from_client),
                    Err(e) if e.code == crate::types::code::CRYPTO_ERROR + alert::ILLEGAL_PARAMETER as u64)
                );
            }
        }
        // 0xff coefficients are not canonically encoded modulo q=3329.
        let invalid = KeyShare::parse(group, &[0xff; 1568][..ek_len], true).unwrap();
        assert!(matches!(KeyShare::server_agree(&invalid, &server_seed),
            Err(e) if e.code == crate::types::code::CRYPTO_ERROR + alert::ILLEGAL_PARAMETER as u64));
        // A correct-length corrupted ciphertext uses implicit rejection.
        reply_buf[4] ^= 1;
        let corrupt = KeyShare::parse(group, &reply_buf[4..n], false).unwrap();
        let rejected = KeyShare::client_agree(&corrupt, &client_seed).unwrap();
        assert_ne!(rejected.as_slice(), server_shared.as_slice());
    }
}

#[cfg(not(feature = "x25519"))]
#[test]
fn rejects_unoffered_x25519_server_share() {
    // ServerHello uses KeyShare::parse; an unadvertised group is illegal.
    assert!(matches!(KeyShare::parse(0x001d, &[7; 32], false),
        Err(e) if e.reason == "tls: unoffered group"));
}

#[cfg(feature = "secp384r1")]
#[test]
fn p384_key_share_known_answer_and_invalid_points() {
    // Independent HKDF-SHA256 and OpenSSL P-384 ECDH known answers.
    let mut vectors = include_str!("../testdata/secp384r1-openssl.hex").lines();
    let client_seed = [3; 32];
    let server_seed = [7; 32];
    let offer = KeyShare::client_offer(0x0018, &client_seed).unwrap();
    let mut offer_buf = [0; 101];
    let mut w = Writer::new(&mut offer_buf);
    offer.write(&mut w).unwrap();
    assert_eq!(w.len(), 101);
    let mut r = Reader::new(&offer_buf);
    assert_eq!(r.u16().unwrap(), 0x0018);
    let bytes = r.vec16().unwrap();
    assert_eq!(
        bytes,
        hex::decode(vectors.next().unwrap()).unwrap().as_slice()
    );
    let offer = KeyShare::parse(0x0018, bytes, true).unwrap();
    let (reply, server_shared) = KeyShare::server_agree(&offer, &server_seed).unwrap();
    let mut reply_buf = [0; 101];
    let mut w = Writer::new(&mut reply_buf);
    reply.write(&mut w).unwrap();
    assert_eq!(w.len(), 101);
    let mut r = Reader::new(&reply_buf);
    assert_eq!(r.u16().unwrap(), 0x0018);
    let bytes = r.vec16().unwrap();
    assert_eq!(
        bytes,
        hex::decode(vectors.next().unwrap()).unwrap().as_slice()
    );
    let reply = KeyShare::parse(0x0018, bytes, false).unwrap();
    let client_shared = KeyShare::client_agree(&reply, &client_seed).unwrap();
    assert_eq!(client_shared.as_slice(), server_shared.as_slice());
    assert_eq!(client_shared.as_slice().len(), 48);
    assert_eq!(
        client_shared.as_slice(),
        hex::decode(vectors.next().unwrap()).unwrap().as_slice()
    );

    // The shared secret must retain a leading zero octet.
    let mut leading_seed = [182; 32];
    leading_seed[0] = 1;
    let (_, leading_zero) = KeyShare::server_agree(&offer, &leading_seed).unwrap();
    assert_eq!(leading_zero.as_slice().len(), 48);
    assert_eq!(leading_zero.as_slice()[0], 0);
    assert_eq!(
        leading_zero.as_slice(),
        hex::decode(vectors.next().unwrap()).unwrap().as_slice()
    );
    assert!(vectors.next().is_none());

    let illegal_parameter = crate::types::code::CRYPTO_ERROR + alert::ILLEGAL_PARAMETER as u64;
    for from_client in [true, false] {
        for len in [0, 49, 96, 98] {
            assert!(
                matches!(KeyShare::parse(0x0018, &[0; 98][..len], from_client),
                Err(e) if e.code == illegal_parameter)
            );
        }
    }
    // Wrong point format, point at infinity, and off-curve coordinates.
    for prefix in [0, 2, 3, 4] {
        let mut bad = [0; 97];
        bad[0] = prefix;
        let peer = KeyShare::parse(0x0018, &bad, true).unwrap();
        assert!(matches!(KeyShare::server_agree(&peer, &server_seed),
            Err(e) if e.code == illegal_parameter));
        let peer = KeyShare::parse(0x0018, &bad, false).unwrap();
        assert!(matches!(KeyShare::client_agree(&peer, &client_seed),
            Err(e) if e.code == illegal_parameter));
    }
}

#[cfg(all(feature = "secp384r1", feature = "secp384r1mlkem1024"))]
#[test]
fn p384_standalone_and_hybrid_use_distinct_keys() {
    let seed = [3; 32];
    let standalone = p384_public(&seed).unwrap();
    let hybrid = test_p384_hybrid_offer(&seed).unwrap();
    assert_ne!(&standalone[..], &hybrid[..97]);
}

#[cfg(not(feature = "secp384r1"))]
#[test]
fn rejects_unoffered_p384_share() {
    for from_client in [true, false] {
        assert!(matches!(KeyShare::parse(0x0018, &[4; 97], from_client),
            Err(e) if e.reason == "tls: unoffered group"));
    }
    assert!(KeyShare::client_offer(0x0018, &[3; 32]).is_err());
}

#[cfg(not(feature = "secp256r1"))]
#[test]
fn rejects_unoffered_p256_server_share() {
    let mut share = [7; 65];
    share[0] = 4;
    assert!(matches!(KeyShare::parse(0x0017, &share, false),
        Err(e) if e.reason == "tls: unoffered group"));
}

#[cfg(not(feature = "x25519mlkem768"))]
#[test]
fn rejects_unoffered_hybrid_server_share() {
    assert!(matches!(KeyShare::parse(0x11ec, &[7; 1120], false),
        Err(e) if e.reason == "tls: unoffered group"));
}

/// The server uses local preference rather than wire share order.
#[test]
fn server_prefers_strongest_enabled_share() {
    extern crate std;
    use std::vec::Vec;
    struct Capture(Vec<Vec<u8>>);
    impl HandshakeSink for Capture {
        fn write(&mut self, _: Level, data: &[u8]) -> Result<(), TransportError> {
            self.0.push(data.to_vec());
            Ok(())
        }
    }
    let cfg = Config::new(&[b"test"]);
    let mut hello = Capture(Vec::new());
    // The server requires initial_source_connection_id (here empty).
    let mut client = Tls::EMPTY;
    client
        .start_client(&cfg, [1; 32], [2; 32], &[0x0f, 0], &mut hello)
        .unwrap();
    let ch = &hello.0[0];

    // Re-encode the ClientHello with a share for every group, in reverse
    // order. Our own client sends only one share; other clients send several.
    let mut body = Reader::new(&ch[HANDSHAKE_HEADER_LEN..]);
    body.bytes(34).unwrap(); // legacy version and random
    body.vec8().unwrap(); // session ID
    body.vec16().unwrap(); // cipher suites
    body.vec8().unwrap(); // compression
    let prefix = &ch[HANDSHAKE_HEADER_LEN..HANDSHAKE_HEADER_LEN + body.position()];
    let mut exts = Reader::new(body.vec16().unwrap());
    // Larger than our own ClientHello budget, which holds one share.
    let mut buf = std::vec![0u8; 16 * 1024];
    let mut w = Writer::new(&mut buf);
    w.u8(hs::CLIENT_HELLO).unwrap();
    w.vec24(|w| {
        w.bytes(prefix)?;
        w.vec16(|w| {
            while !exts.is_empty() {
                let kind = exts.u16().unwrap();
                let data = exts.vec16().unwrap();
                w.u16(kind)?;
                if kind != ext::KEY_SHARE {
                    w.vec16(|w| w.bytes(data))?;
                    continue;
                }
                let mut list = Reader::new(Reader::new(data).vec16().unwrap());
                assert_eq!(list.u16().unwrap(), GROUPS[0].id);
                w.vec16(|w| {
                    w.vec16(|w| {
                        for group in GROUPS.iter().rev() {
                            KeyShare::client_offer(group.id, &[2; 32])
                                .unwrap()
                                .write(w)?;
                        }
                        Ok(())
                    })
                })?;
            }
            Ok(())
        })
    })
    .unwrap();

    let identity = crate::auth::test_identity(1);
    let mut server_cfg = Config::new(&[b"test"]);
    crate::auth::test_serve(&mut server_cfg, &identity);
    let mut server = Tls::EMPTY;
    server.start_server([3; 32], [4; 32]);
    let mut flight = Capture(Vec::new());
    server
        .read_message(&server_cfg, Level::Initial, w.written(), &[], &mut flight)
        .unwrap();
    let sh = &flight.0[0];
    assert_eq!(sh[0], hs::SERVER_HELLO);
    let mut body = Reader::new(&sh[HANDSHAKE_HEADER_LEN..]);
    body.bytes(2 + 32).unwrap();
    body.vec8().unwrap();
    body.bytes(3).unwrap(); // cipher suite and compression
    let mut exts = Reader::new(body.vec16().unwrap());
    let mut group = None;
    while !exts.is_empty() {
        let kind = exts.u16().unwrap();
        let mut data = Reader::new(exts.vec16().unwrap());
        if kind == ext::KEY_SHARE {
            group = Some(data.u16().unwrap());
        }
    }
    assert_eq!(group, Some(GROUPS[0].id));
}

/// The server signs with its single identity, so a client whose
/// signature_algorithms omits that scheme gets handshake_failure.
#[test]
fn server_requires_client_to_accept_its_signature_scheme() {
    extern crate std;
    use std::vec::Vec;
    struct Capture(Vec<u8>);
    impl HandshakeSink for Capture {
        fn write(&mut self, _: Level, data: &[u8]) -> Result<(), TransportError> {
            self.0.extend_from_slice(data);
            Ok(())
        }
    }
    let mut hello = Capture(Vec::new());
    let mut client = Tls::EMPTY;
    client
        .start_client(
            &Config::new(&[b"test"]),
            [1; 32],
            [2; 32],
            &[0x0f, 0],
            &mut hello,
        )
        .unwrap();
    for identity in crate::auth::test_identities(1) {
        let mut server_cfg = Config::new(&[b"test"]);
        crate::auth::test_serve(&mut server_cfg, &identity);
        // Offer only our scheme (accepted), or only rsa_pss_rsae_sha256.
        for (scheme, ok) in [(identity.scheme(), true), (0x0804, false)] {
            let ch = with_signature_algorithms(&hello.0, scheme);
            let mut server = Tls::EMPTY;
            server.start_server([3; 32], [4; 32]);
            let r = server.read_message(
                &server_cfg,
                Level::Initial,
                &ch,
                &[],
                &mut Capture(Vec::new()),
            );
            match r {
                Ok(()) => assert!(ok),
                Err(e) => {
                    assert!(!ok, "{e:?}");
                    assert_eq!(
                        e.code,
                        crate::types::code::CRYPTO_ERROR + alert::HANDSHAKE_FAILURE as u64
                    );
                }
            }
        }
    }
}

/// Re-encode a ClientHello with signature_algorithms = [scheme].
fn with_signature_algorithms(ch: &[u8], scheme: u16) -> crate::auth::std::vec::Vec<u8> {
    let mut body = Reader::new(&ch[HANDSHAKE_HEADER_LEN..]);
    body.bytes(34).unwrap();
    body.vec8().unwrap();
    body.vec16().unwrap();
    body.vec8().unwrap();
    let prefix = &ch[HANDSHAKE_HEADER_LEN..HANDSHAKE_HEADER_LEN + body.position()];
    let mut exts = Reader::new(body.vec16().unwrap());
    let mut buf = [0u8; CLIENT_HELLO_BUF];
    let mut w = Writer::new(&mut buf);
    w.u8(hs::CLIENT_HELLO).unwrap();
    w.vec24(|w| {
        w.bytes(prefix)?;
        w.vec16(|w| {
            while !exts.is_empty() {
                let kind = exts.u16().unwrap();
                let data = exts.vec16().unwrap();
                w.u16(kind)?;
                if kind == ext::SIGNATURE_ALGORITHMS {
                    w.vec16(|w| w.vec16(|w| w.u16(scheme)))?;
                } else {
                    w.vec16(|w| w.bytes(data))?;
                }
            }
            Ok(())
        })
    })
    .unwrap();
    w.written().to_vec()
}

#[test]
fn public_message_api_rejects_bad_headers() {
    let mut tls = Tls::EMPTY;
    let cfg = Config::new(&[b"test"]);
    let mut sink = NoOutput;
    let decode_error = crate::types::code::CRYPTO_ERROR + alert::DECODE_ERROR as u64;
    let raw = [hs::CLIENT_HELLO, 0, 0, 1];
    for n in 0..=4 {
        let err = tls
            .read_message(&cfg, Level::Initial, &raw[..n], &[], &mut sink)
            .unwrap_err();
        assert_eq!(err.code, decode_error);
    }
    for raw in [
        [hs::CLIENT_HELLO, 0, 0, 0, 7],
        [hs::CLIENT_HELLO, 0, 0, 2, 7],
    ] {
        assert_eq!(
            tls.read_message(&cfg, Level::Initial, &raw, &[], &mut sink)
                .unwrap_err()
                .code,
            decode_error
        );
    }
    assert_eq!(tls.expected_level(), Level::Initial);
}

#[test]
fn pin_matching_first_middle_last_absent_and_empty() {
    let pins = [[1u8; 32], [2u8; 32], [3u8; 32]];
    for pin in &pins {
        assert!(pin_matches(&pins, pin));
    }
    assert!(!pin_matches(&pins, &[4u8; 32]));
    assert!(!pin_matches(&[], &pins[0]));
    assert!(pin_matches(&[pins[0], pins[0]], &pins[0]));
}

#[test]
fn negotiated_alpn_preserves_capacity() {
    let mut tls = Tls::EMPTY;
    let max = [b'a'; MAX_ALPN_LEN];
    tls.set_alpn(&max).unwrap();
    assert_eq!(tls.alpn(), &max);
    assert!(tls.set_alpn(&[b'b'; MAX_ALPN_LEN + 1]).is_err());
    assert_eq!(tls.alpn(), &max);
    tls.set_alpn(b"test").unwrap();
    assert_eq!(tls.alpn(), b"test");
}

#[test]
fn extension_limit_includes_unknown_types() {
    let mut data = [0u8; 4 * (MAX_EXTENSIONS + 1)];
    for (i, entry) in data.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        entry[..2].copy_from_slice(&(0xfa00 + i as u16).to_be_bytes());
    }
    let mut r = Reader::new(&data);
    let mut seen = Vec::new();
    for i in 0..MAX_EXTENSIONS {
        assert_eq!(
            next_extension(&mut r, &mut seen).unwrap().0,
            0xfa00 + i as u16
        );
    }
    assert_eq!(
        next_extension(&mut r, &mut seen).unwrap_err().reason,
        "tls: too many extensions"
    );
}

#[test]
fn discarded_ticket_is_validated() {
    // lifetime, age_add, empty nonce, one-byte ticket, empty extensions
    let body = [0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0];
    assert!(discard_session_ticket(&body).is_ok());
    for n in 0..body.len() {
        assert!(discard_session_ticket(&body[..n]).is_err());
    }
    let mut extended = [0u8; 22];
    extended[..14].copy_from_slice(&body);
    extended[13] = 8; // extension vector length
    extended[14..18].copy_from_slice(&[0, 42, 0, 4]);
    assert_eq!(
        discard_session_ticket(&extended).unwrap_err().code,
        crate::types::code::PROTOCOL_VIOLATION
    );
    extended[18..].fill(0xff);
    assert!(discard_session_ticket(&extended).is_ok());
}

#[test]
fn direct_tls_client_rejects_invalid_sni() {
    let mut tls = Tls::EMPTY;
    let mut cfg = Config::new(&[b"test"]);
    cfg.server_name = Some("");
    let err = tls
        .start_client(&cfg, [1; 32], [2; 32], &[], &mut NoOutput)
        .unwrap_err();
    assert_eq!(err.reason, "tls: invalid SNI hostname");
}

#[test]
fn duplicate_high_numbered_extension_rejected() {
    let data = [0xfa, 0xfa, 0, 0, 0xfa, 0xfa, 0, 0];
    let mut r = Reader::new(&data);
    let mut seen = Vec::new();
    assert_eq!(next_extension(&mut r, &mut seen).unwrap().0, 0xfafa);
    assert!(next_extension(&mut r, &mut seen).is_err());
}

#[test]
fn malformed_extension_length_rejected() {
    let data = [0, 43, 0, 2, 3];
    let mut r = Reader::new(&data);
    assert!(next_extension(&mut r, &mut Vec::new()).is_err());
}

// ---------------------------------------------------------------------------
// Client-side HelloRetryRequest (RFC 8446 §4.1.4)

extern crate std;

/// Records every handshake message, split at message boundaries, with its
/// level, and counts `release` calls.
#[derive(Default)]
struct Flight {
    bytes: [std::vec::Vec<u8>; 3],
    released: usize,
}

impl HandshakeSink for Flight {
    fn write(&mut self, level: Level, data: &[u8]) -> Result<(), TransportError> {
        self.bytes[level as usize].extend_from_slice(data);
        Ok(())
    }
    fn release(&mut self, level: Level) {
        assert_eq!(level, Level::Initial);
        self.released += 1;
    }
}

impl Flight {
    /// Remove and return complete messages, in level order.
    fn take(&mut self) -> std::vec::Vec<(Level, std::vec::Vec<u8>)> {
        let mut out = std::vec::Vec::new();
        for (i, level) in [Level::Initial, Level::Handshake, Level::OneRtt]
            .into_iter()
            .enumerate()
        {
            let b = core::mem::take(&mut self.bytes[i]);
            let mut rest = &b[..];
            while !rest.is_empty() {
                let len = 4
                    + (usize::from(rest[1]) << 16
                        | usize::from(rest[2]) << 8
                        | usize::from(rest[3]));
                out.push((level, rest[..len].to_vec()));
                rest = &rest[len..];
            }
        }
        out
    }
}

fn alert_of(e: TransportError) -> u8 {
    (e.code - crate::types::code::CRYPTO_ERROR) as u8
}

/// A client whose first share is for `first`, and its ClientHello.
fn retry_client(cfg: &Config, first: u16) -> (Tls, std::vec::Vec<u8>) {
    let mut tls = Tls::EMPTY;
    tls.first_share_for_test = Some(first);
    let mut out = Flight::default();
    tls.start_client(cfg, [1; 32], [2; 32], &[0x0f, 0], &mut out)
        .unwrap();
    let mut msgs = out.take();
    assert_eq!(msgs.len(), 1);
    (tls, msgs.remove(0).1)
}

/// The group of the single key share in a ClientHello, and its cookie.
fn hello_share_and_cookie(ch: &[u8]) -> (u16, Option<std::vec::Vec<u8>>) {
    let mut body = Reader::new(&ch[HANDSHAKE_HEADER_LEN..]);
    body.bytes(34).unwrap();
    body.vec8().unwrap();
    body.vec16().unwrap();
    body.vec8().unwrap();
    let mut exts = Reader::new(body.vec16().unwrap());
    let (mut share, mut cookie) = (None, None);
    while !exts.is_empty() {
        let kind = exts.u16().unwrap();
        let mut data = Reader::new(exts.vec16().unwrap());
        match kind {
            ext::KEY_SHARE => {
                let mut list = Reader::new(data.vec16().unwrap());
                share = Some(list.u16().unwrap());
                list.vec16().unwrap();
                assert!(list.is_empty(), "one key share per ClientHello");
            }
            ext::COOKIE => cookie = Some(data.vec16().unwrap().to_vec()),
            _ => {}
        }
    }
    (share.unwrap(), cookie)
}

/// Encode a HelloRetryRequest with the given extensions.
fn hrr(suite: u16, extensions: &[(u16, &[u8])]) -> std::vec::Vec<u8> {
    let mut buf = [0u8; 2048];
    let mut w = Writer::new(&mut buf);
    w.u8(hs::SERVER_HELLO).unwrap();
    w.vec24(|w| {
        w.u16(LEGACY_HELLO_VERSION)?;
        w.bytes(&HRR_RANDOM)?;
        w.u8(0)?;
        w.u16(suite)?;
        w.u8(0)?;
        w.vec16(|w| {
            for (kind, data) in extensions {
                w.u16(*kind)?;
                w.vec16(|w| w.bytes(data))?;
            }
            Ok(())
        })
    })
    .unwrap();
    w.written().to_vec()
}

const TLS13_EXT: (u16, &[u8]) = (ext::SUPPORTED_VERSIONS, &[0x03, 0x04]);

/// Our client starts with a less preferred share; our server, which insists
/// on its strongest mutual group, retries. The handshake then completes
/// with the retried group, and both Finished messages verify, so both sides
/// agree on the transcript including the synthetic message_hash.
#[test]
fn client_completes_handshake_after_hello_retry_request() {
    if GROUPS.len() < 2 {
        return; // A single-group build never needs a retry for its group.
    }
    let identity = crate::auth::test_identity(1);
    let mut server_cfg = Config::new(&[b"test"]);
    crate::auth::test_serve(&mut server_cfg, &identity);
    let mut client_cfg = Config::new(&[b"test"]);
    crate::auth::test_trust(&mut client_cfg, &identity);
    // initial_source_connection_id, plus original_destination_connection_id
    // from the server (both empty here).
    let tp: &[u8] = &[0x0f, 0];
    let server_tp: &[u8] = &[0x0f, 0, 0x00, 0];

    let (mut client, ch1) = retry_client(&client_cfg, GROUPS[GROUPS.len() - 1].id);
    let mut server = Tls::EMPTY;
    server.start_server([3; 32], [4; 32]);
    let mut to_client = Flight::default();
    server
        .read_message(&server_cfg, Level::Initial, &ch1, server_tp, &mut to_client)
        .unwrap();
    let retry = to_client.take();
    assert_eq!(retry.len(), 1);
    assert_eq!(retry[0].1[HANDSHAKE_HEADER_LEN + 2..][..32], HRR_RANDOM);

    let mut to_server = Flight::default();
    client
        .read_message(&client_cfg, Level::Initial, &retry[0].1, tp, &mut to_server)
        .unwrap();
    assert_eq!(to_server.released, 1);
    let ch2 = to_server.take();
    assert_eq!(ch2.len(), 1);
    assert_eq!(hello_share_and_cookie(&ch2[0].1), (GROUPS[0].id, None));
    assert_eq!(client.state, State::WaitServerHello);

    server
        .read_message(
            &server_cfg,
            Level::Initial,
            &ch2[0].1,
            server_tp,
            &mut to_client,
        )
        .unwrap();
    for (level, msg) in to_client.take() {
        client
            .read_message(&client_cfg, level, &msg, tp, &mut to_server)
            .unwrap();
    }
    assert!(client.is_complete());
    for (level, msg) in to_server.take() {
        server
            .read_message(&server_cfg, level, &msg, server_tp, &mut to_client)
            .unwrap();
    }
    assert!(server.is_complete());
    assert_eq!(client.peer_spki_sha256(), Some(&identity.spki_sha256()));
    // Matching traffic secrets: the client's write key is the server's read key.
    let (c_rx, c_tx) = client.take_1rtt_secrets().unwrap();
    let (s_rx, s_tx) = server.take_1rtt_secrets().unwrap();
    assert_eq!(c_tx.as_slice(), s_rx.as_slice());
    assert_eq!(c_rx.as_slice(), s_tx.as_slice());
}

/// A cookie-only retry (no group change) is answered with the same share
/// and the cookie echoed verbatim.
#[test]
fn client_echoes_hello_retry_cookie() {
    let cfg = Config::new(&[b"test"]);
    let (mut client, ch1) = retry_client(&cfg, GROUPS[0].id);
    let cookie: &[u8] = &[0, 5, 1, 2, 3, 4, 5];
    let msg = hrr(CIPHER_SUITES[0] as u16, &[TLS13_EXT, (ext::COOKIE, cookie)]);
    let mut out = Flight::default();
    client
        .read_message(&cfg, Level::Initial, &msg, &[0x0f, 0], &mut out)
        .unwrap();
    let ch2 = out.take();
    assert_eq!(
        hello_share_and_cookie(&ch2[0].1),
        (GROUPS[0].id, Some(cookie[2..].to_vec()))
    );
    // Apart from the cookie, the second ClientHello repeats the first.
    assert_eq!(ch2[0].1.len(), ch1.len() + 4 + cookie.len());
    assert_eq!(ch2[0].1[4..40], ch1[4..40]);
}

#[test]
fn client_rejects_invalid_hello_retry_requests() {
    let cfg = Config::new(&[b"test"]);
    let suite = CIPHER_SUITES[0] as u16;
    let offered = GROUPS[0].id.to_be_bytes();
    let big_cookie = {
        let mut c = std::vec![0u8; 2 + MAX_HRR_COOKIE + 1];
        c[..2].copy_from_slice(&((MAX_HRR_COOKIE + 1) as u16).to_be_bytes());
        c
    };
    let cases: &[(std::vec::Vec<u8>, u8)] = &[
        // Selecting the group we already sent a share for changes nothing.
        (
            hrr(suite, &[TLS13_EXT, (ext::KEY_SHARE, &offered)]),
            alert::ILLEGAL_PARAMETER,
        ),
        // A group we never listed.
        (
            hrr(suite, &[TLS13_EXT, (ext::KEY_SHARE, &[0x99, 0x99])]),
            alert::ILLEGAL_PARAMETER,
        ),
        // Neither a new group nor a cookie.
        (hrr(suite, &[TLS13_EXT]), alert::ILLEGAL_PARAMETER),
        // TLS_AES_128_CCM_SHA256 is never offered.
        (
            hrr(0x1304, &[TLS13_EXT, (ext::COOKIE, &[0, 1, 7])]),
            alert::ILLEGAL_PARAMETER,
        ),
        (
            hrr(suite, &[(ext::COOKIE, &[0, 1, 7])]),
            alert::PROTOCOL_VERSION,
        ),
        (
            hrr(suite, &[TLS13_EXT, (ext::ALPN, &[])]),
            alert::UNSUPPORTED_EXTENSION,
        ),
        (
            hrr(suite, &[TLS13_EXT, (ext::COOKIE, &[0, 0])]),
            alert::DECODE_ERROR,
        ),
        (
            hrr(suite, &[TLS13_EXT, (ext::COOKIE, &big_cookie)]),
            alert::HANDSHAKE_FAILURE,
        ),
    ];
    for (msg, expected) in cases {
        let (mut client, _) = retry_client(&cfg, GROUPS[0].id);
        let mut out = Flight::default();
        let err = client
            .read_message(&cfg, Level::Initial, msg, &[0x0f, 0], &mut out)
            .unwrap_err();
        assert_eq!(alert_of(err), *expected, "{}", err.reason);
        assert!(out.take().is_empty());
        assert_eq!(out.released, 0);
    }
}

#[test]
fn client_rejects_second_hello_retry_request() {
    let cfg = Config::new(&[b"test"]);
    let (mut client, _) = retry_client(&cfg, GROUPS[0].id);
    let msg = hrr(
        CIPHER_SUITES[0] as u16,
        &[TLS13_EXT, (ext::COOKIE, &[0, 1, 7])],
    );
    let mut out = Flight::default();
    client
        .read_message(&cfg, Level::Initial, &msg, &[0x0f, 0], &mut out)
        .unwrap();
    let err = client
        .read_message(&cfg, Level::Initial, &msg, &[0x0f, 0], &mut out)
        .unwrap_err();
    assert_eq!(alert_of(err), alert::UNEXPECTED_MESSAGE);
}

/// Encode a ServerHello with one key share entry.
fn server_hello(suite: u16, group: u16, key: &[u8]) -> std::vec::Vec<u8> {
    let mut buf = [0u8; SERVER_HELLO_BUF];
    let mut w = Writer::new(&mut buf);
    w.u8(hs::SERVER_HELLO).unwrap();
    w.vec24(|w| {
        w.u16(LEGACY_HELLO_VERSION)?;
        w.bytes(&[9; 32])?;
        w.u8(0)?;
        w.u16(suite)?;
        w.u8(0)?;
        w.vec16(|w| {
            w.u16(ext::SUPPORTED_VERSIONS)?;
            w.vec16(|w| w.u16(TLS13))?;
            w.u16(ext::KEY_SHARE)?;
            w.vec16(|w| {
                w.u16(group)?;
                w.vec16(|w| w.bytes(key))
            })
        })
    })
    .unwrap();
    w.written().to_vec()
}

/// The ServerHello share must be in the group we sent a share for, and
/// after a retry the ServerHello must keep the retry's cipher suite.
#[test]
fn client_checks_server_hello_against_offer_and_retry() {
    let cfg = Config::new(&[b"test"]);
    if GROUPS.len() > 1 {
        let other = GROUPS[1];
        let (mut client, _) = retry_client(&cfg, GROUPS[0].id);
        let key = std::vec![0u8; other.server_share_len];
        let msg = server_hello(CIPHER_SUITES[0] as u16, other.id, &key);
        let err = client
            .read_message(&cfg, Level::Initial, &msg, &[], &mut Flight::default())
            .unwrap_err();
        assert_eq!(err.reason, "tls: server share for an unoffered group");
    }
    if CIPHER_SUITES.len() > 1 {
        let (mut client, _) = retry_client(&cfg, GROUPS[0].id);
        let retry = hrr(
            CIPHER_SUITES[0] as u16,
            &[TLS13_EXT, (ext::COOKIE, &[0, 1, 7])],
        );
        let mut out = Flight::default();
        client
            .read_message(&cfg, Level::Initial, &retry, &[0x0f, 0], &mut out)
            .unwrap();
        let key = std::vec![0u8; GROUPS[0].server_share_len];
        let msg = server_hello(CIPHER_SUITES[1] as u16, GROUPS[0].id, &key);
        let err = client
            .read_message(&cfg, Level::Initial, &msg, &[], &mut out)
            .unwrap_err();
        assert_eq!(
            err.reason,
            "tls: cipher suite changed after HelloRetryRequest"
        );
    }
}
