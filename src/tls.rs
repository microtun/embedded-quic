//! Minimal TLS 1.3 handshake for QUIC (RFC 8446 + RFC 9001), both roles.
//!
//! Supported: TLS_AES_128_GCM_SHA256, secp256r1 (P-256) and optional X25519 ECDHE, ecdsa_secp256r1_sha256,
//! raw public keys (RFC 7250) for server and (optionally) client
//! authentication, ALPN, QUIC transport parameters.
//! Raw public key negotiation follows [RFC 7250 §4](https://www.rfc-editor.org/rfc/rfc7250#section-4).
//! Transcript rules and key derivation follow [RFC 8446 §4.4.1](https://www.rfc-editor.org/rfc/rfc8446#section-4.4.1)
//! and [§7.1](https://www.rfc-editor.org/rfc/rfc8446#section-7.1).
//!
//! Not supported: PSK/resumption, 0-RTT, client-side HelloRetryRequest, X.509.

//! QUIC reassembles CRYPTO stream bytes into complete handshake messages.
//! [TLS message order](https://www.rfc-editor.org/rfc/rfc8446#section-2) is
//! enforced by `read_message`. The connection installs the traffic secrets
//! produced here at the corresponding [QUIC encryption level](https://www.rfc-editor.org/rfc/rfc9001#section-4).

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
#[cfg(feature = "curve25519")]
use curve25519_dalek::montgomery::MontgomeryPoint;
#[cfg(not(feature = "alloc"))]
use heapless::Vec;
use hmac::{Hmac, KeyInit, Mac};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;
#[cfg(feature = "curve25519")]
use zeroize::Zeroizing;

use crate::codec::{BufferFull, Reader, Writer};
use crate::config::{Config, Identity, PeerAuth};
use crate::crypto::{Secret, hkdf_expand_label, hkdf_extract};
use crate::transport_params::TransportParams;
use crate::types::TransportError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Initial = 0,
    Handshake = 1,
    OneRtt = 2,
}

/// Receives handshake bytes produced by TLS.
pub trait HandshakeSink {
    fn write(&mut self, level: Level, data: &[u8]) -> Result<(), TransportError>;
}

/// TLS AlertDescription values (RFC 8446 §6). QUIC carries a TLS alert as
/// transport error 0x100 + its alert number (RFC 9001 §4.8).
pub mod alert {
    pub const UNEXPECTED_MESSAGE: u8 = 10;
    pub const HANDSHAKE_FAILURE: u8 = 40;
    pub const BAD_CERTIFICATE: u8 = 42;
    pub const UNSUPPORTED_CERTIFICATE: u8 = 43;
    pub const ILLEGAL_PARAMETER: u8 = 47;
    pub const DECODE_ERROR: u8 = 50;
    pub const DECRYPT_ERROR: u8 = 51;
    pub const PROTOCOL_VERSION: u8 = 70;
    pub const INTERNAL_ERROR: u8 = 80;
    pub const MISSING_EXTENSION: u8 = 109;
    pub const UNSUPPORTED_EXTENSION: u8 = 110;
    pub const CERTIFICATE_REQUIRED: u8 = 116;
    pub const NO_APPLICATION_PROTOCOL: u8 = 120;
}

// HandshakeType is the first byte of every handshake message (RFC 8446 §4).
// MESSAGE_HASH is synthesized locally during a retry.
mod hs {
    pub const CLIENT_HELLO: u8 = 1;
    pub const SERVER_HELLO: u8 = 2;
    pub const NEW_SESSION_TICKET: u8 = 4;
    pub const ENCRYPTED_EXTENSIONS: u8 = 8;
    pub const CERTIFICATE: u8 = 11;
    pub const CERTIFICATE_REQUEST: u8 = 13;
    pub const CERTIFICATE_VERIFY: u8 = 15;
    pub const FINISHED: u8 = 20;
    pub const MESSAGE_HASH: u8 = 254;
}

// IANA TLS ExtensionType values. Each ID is followed by a uint16 byte
// length, so even an unrecognized extension has a definite boundary.
mod ext {
    pub const SERVER_NAME: u16 = 0;
    pub const SUPPORTED_GROUPS: u16 = 10;
    pub const SIGNATURE_ALGORITHMS: u16 = 13;
    pub const ALPN: u16 = 16;
    pub const CLIENT_CERT_TYPE: u16 = 19;
    pub const SERVER_CERT_TYPE: u16 = 20;
    pub const PADDING: u16 = 21;
    pub const PRE_SHARED_KEY: u16 = 41;
    pub const EARLY_DATA: u16 = 42;
    pub const COOKIE: u16 = 44;
    pub const SUPPORTED_VERSIONS: u16 = 43;
    pub const KEY_SHARE: u16 = 51;
    // QUIC transport parameters extension (RFC 9001 §8.2).
    pub const QUIC_TRANSPORT_PARAMETERS: u16 = 57;
}

/// Longest ALPN protocol name a [`Config`] may list.
pub const MAX_ALPN_LEN: usize = 32;
/// Local maximum number of extensions in one TLS extension block.
/// Bounds parsing work even for unknown extension IDs.
pub const MAX_EXTENSIONS: usize = 32;
// Both hellos carry the TLS 1.2 legacy version. The supported_versions
// extension carries the negotiated TLS 1.3 value (RFC 8446 §§4.1.2–4.1.3).
const LEGACY_HELLO_VERSION: u16 = 0x0303;
const TLS13: u16 = 0x0304;
// TLS cipher suite and signature scheme identifiers (RFC 8446 §B.4).
const AES128_GCM_SHA256: u16 = 0x1301;
const ECDSA_P256_SHA256: u16 = 0x0403;
// RFC 7250 §7.2 assigns certificate type 2 to RawPublicKey. Certificate
// entries contain DER SubjectPublicKeyInfo for this negotiated type.
const CERT_TYPE_RPK: u8 = 2;

// RFC 8446 §4.4.3 assigns these exact strings to the two signing roles.
const SERVER_VERIFY_CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify";
const CLIENT_VERIFY_CONTEXT: &[u8] = b"TLS 1.3, client CertificateVerify";

// SHA-256 of the ASCII string "HelloRetryRequest" (RFC 8446 §4.1.3).
// A retry uses the ServerHello message type, so the random field identifies it.
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// DER SubjectPublicKeyInfo prefix for id-ecPublicKey and secp256r1 (RFC 5480 §2).
pub(crate) const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, // SubjectPublicKeyInfo SEQUENCE, 89 content bytes
    0x30, 0x13, // AlgorithmIdentifier SEQUENCE, 19 content bytes
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, // id-ecPublicKey (1.2.840.10045.2.1)
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01,
    0x07, // secp256r1 (1.2.840.10045.3.1.7)
    0x03, 0x42,
    0x00, // BIT STRING, 66 content bytes: unused-bit count 0, then the 65-byte point
];

/// Server handshake encoding budget. ClientHello also reserves space for the second share.
const MSG_BUF: usize = 640;

// Local encoding budgets. The hello encoder adds an X25519 group ID (2),
// a KeyShareEntry group and length (2 + 2), and the public key (32).
#[cfg(feature = "curve25519")]
const EXTRA_X25519_OFFER_LEN: usize = 2 + 2 + 2 + 32;
#[cfg(not(feature = "curve25519"))]
const EXTRA_X25519_OFFER_LEN: usize = 0;
const HANDSHAKE_HEADER_LEN: usize = 4; // HandshakeType + uint24 body length
const SHA256_LEN: usize = 32;
const VERIFY_PADDING_LEN: usize = 64; // ASCII spaces mandated by RFC 8446 §4.4.3
// Both role-specific context strings have equal length. One zero byte
// separates that string from the SHA-256 transcript digest.
const VERIFY_INPUT_LEN: usize = VERIFY_PADDING_LEN + SERVER_VERIFY_CONTEXT.len() + 1 + SHA256_LEN;
// A DER ECDSA signature is a SEQUENCE of two INTEGERs. Each 32-byte
// magnitude may need a leading zero to keep its DER representation positive.
const MAX_P256_DER_SIG_LEN: usize = 2 + 2 * (2 + 1 + 32);
const P256_POINT_LEN: usize = 65; // SEC1 tag 0x04, then two 32-byte coordinates
const P256_SPKI_LEN: usize = P256_SPKI_PREFIX.len() + P256_POINT_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    // client
    WaitServerHello,
    WaitEncryptedExtensions,
    WaitCertOrCertReq,
    WaitServerCert,
    WaitServerCertVerify,
    WaitServerFinished,
    // server
    WaitClientHello,
    WaitClientCert,
    WaitClientCertVerify,
    WaitClientFinished,
    // both
    Complete,
}

fn dec(_: crate::codec::Truncated) -> TransportError {
    TransportError::tls(alert::DECODE_ERROR, "tls: truncated")
}
fn full(_: BufferFull) -> TransportError {
    TransportError::tls(alert::INTERNAL_ERROR, "tls: message buffer too small")
}
fn illegal(r: &'static str) -> TransportError {
    TransportError::tls(alert::ILLEGAL_PARAMETER, r)
}
fn unexpected(r: &'static str) -> TransportError {
    TransportError::tls(alert::UNEXPECTED_MESSAGE, r)
}

pub struct Tls {
    is_client: bool,
    state: State,
    // Initialized at handshake start, discarded on completion or cleanup.
    // Handlers hash complete handshake messages including their four-byte headers.
    transcript: Option<Sha256>,
    ecdhe: [u8; 32],
    random: [u8; 32],
    hs_secret: Secret,
    c_hs: Secret,
    s_hs: Secret,
    master: Secret,
    /// Server: we sent CertificateRequest. Client: server sent CertificateRequest.
    client_auth: bool,
    // A client receiving a request without its signing scheme sends an empty
    // Certificate and skips CertificateVerify (RFC 8446 §4.4.2).
    client_auth_no_sig: bool,
    client_rpk_negotiated: bool,
    // Zero until this server requests a group. A retry binds ClientHello2
    // to that group and to the digest of the invariant fields below.
    hrr_group: u16,
    hrr_invariants: [u8; 32],
    peer_key: Option<[u8; 65]>,
    peer_params: Option<TransportParams>,
    #[cfg(not(feature = "alloc"))]
    alpn: Vec<u8, MAX_ALPN_LEN, u8>,
    #[cfg(feature = "alloc")]
    alpn: Vec<u8>,
    pending_hs: Option<(Secret, Secret)>,
    pending_app: Option<(Secret, Secret)>,
}

impl Drop for Tls {
    fn drop(&mut self) {
        self.clear_secrets();
    }
}

impl Tls {
    pub const EMPTY: Self = Self {
        is_client: false,
        state: State::Idle,
        transcript: None,
        ecdhe: [0; 32],
        random: [0; 32],
        hs_secret: [0; 32],
        c_hs: [0; 32],
        s_hs: [0; 32],
        master: [0; 32],
        client_auth: false,
        client_auth_no_sig: false,
        client_rpk_negotiated: false,
        hrr_group: 0,
        hrr_invariants: [0; 32],
        peer_key: None,
        peer_params: None,
        alpn: Vec::new(),
        pending_hs: None,
        pending_app: None,
    };

    pub(crate) fn clear_secrets(&mut self) {
        self.ecdhe.zeroize();
        self.hs_secret.zeroize();
        self.c_hs.zeroize();
        self.s_hs.zeroize();
        self.master.zeroize();
        wipe_pending(&mut self.pending_hs);
        wipe_pending(&mut self.pending_app);
        self.transcript = None;
    }

    pub fn is_complete(&self) -> bool {
        self.state == State::Complete
    }

    #[cfg(test)]
    pub(crate) fn set_complete_for_test(&mut self, is_client: bool) {
        self.is_client = is_client;
        self.state = State::Complete;
    }
    pub fn peer_key(&self) -> Option<&[u8; 65]> {
        if self.is_complete() {
            self.peer_key.as_ref()
        } else {
            None
        }
    }
    /// The peer's transport parameters, once received.
    pub fn peer_params(&self) -> Option<TransportParams> {
        self.peer_params
    }
    pub fn alpn(&self) -> &[u8] {
        self.alpn.as_slice()
    }
    /// (read, write) handshake secrets, once available.
    pub fn take_handshake_secrets(&mut self) -> Option<(Secret, Secret)> {
        let secrets = self.pending_hs;
        wipe_pending(&mut self.pending_hs);
        secrets
    }
    /// (read, write) 1-RTT secrets, once available.
    pub fn take_1rtt_secrets(&mut self) -> Option<(Secret, Secret)> {
        let secrets = self.pending_app;
        wipe_pending(&mut self.pending_app);
        secrets
    }
    /// The level at which the next handshake message is expected.
    pub fn expected_level(&self) -> Level {
        match self.state {
            State::Idle | State::WaitServerHello | State::WaitClientHello => Level::Initial,
            State::Complete => Level::OneRtt,
            _ => Level::Handshake,
        }
    }

    fn record_handshake(&mut self, msg: &[u8]) {
        self.transcript.as_mut().expect("transcript").update(msg);
    }
    // Finalize a snapshot so later messages continue the same running hash.
    fn transcript_hash(&self) -> [u8; 32] {
        self.transcript
            .as_ref()
            .expect("transcript")
            .clone()
            .finalize()
            .into()
    }

    fn emit(
        &mut self,
        sink: &mut dyn HandshakeSink,
        level: Level,
        msg: &[u8],
    ) -> Result<(), TransportError> {
        self.record_handshake(msg);
        sink.write(level, msg)
    }

    // ------------------------------------------------------------------
    // Client

    pub fn start_client(
        &mut self,
        cfg: &Config,
        random: [u8; 32],
        mut ecdhe_secret: [u8; 32],
        local_tp: &[u8],
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        if cfg
            .server_name
            .is_some_and(|name| !crate::config::valid_server_name(name))
        {
            ecdhe_secret.zeroize();
            return Err(TransportError::internal("tls: invalid SNI hostname"));
        }
        self.clear_secrets();
        *self = Self::EMPTY;
        self.is_client = true;
        self.random = random;
        self.ecdhe = ecdhe_secret;
        ecdhe_secret.zeroize();
        self.transcript = Some(Sha256::new());
        let public = KeyShare::P256(p256_public(&self.ecdhe)?);
        #[cfg(feature = "curve25519")]
        let x_public = x25519_public(&self.ecdhe);

        // When enabled, the second group adds a two-byte ID and a 36-byte KeyShareEntry.
        let mut buf = [0u8; MSG_BUF + EXTRA_X25519_OFFER_LEN];
        let mut w = Writer::new(&mut buf);
        (|| -> Result<(), BufferFull> {
            w.u8(hs::CLIENT_HELLO)?;
            w.vec24(|w| {
                w.u16(LEGACY_HELLO_VERSION)?;
                w.bytes(&self.random)?;
                w.u8(0)?; // QUIC disables TLS middlebox compatibility (RFC 9001 §8.4)
                w.vec16(|w| w.u16(AES128_GCM_SHA256))?;
                w.vec8(|w| w.u8(0))?; // legacy_compression_methods contains only null
                w.vec16(|w| {
                    if let Some(name) = cfg.server_name {
                        w.u16(ext::SERVER_NAME)?;
                        w.vec16(|w| {
                            w.vec16(|w| {
                                w.u8(0)?; // SNI NameType host_name (RFC 6066 §3)
                                w.vec16(|w| w.bytes(name.as_bytes()))
                            })
                        })?;
                    }
                    // vec16 writes a byte count and backfills it after the closure.
                    // The outer length frames extension_data, the inner one frames
                    // the NamedGroup list. Each group ID occupies two bytes.
                    w.u16(ext::SUPPORTED_GROUPS)?;
                    w.vec16(|w| {
                        w.vec16(|w| {
                            #[cfg(feature = "curve25519")]
                            w.u16(X25519)?;
                            w.u16(SECP256R1)
                        })
                    })?;
                    w.u16(ext::SIGNATURE_ALGORITHMS)?;
                    w.vec16(|w| w.vec16(|w| w.u16(ECDSA_P256_SHA256)))?;
                    w.u16(ext::ALPN)?;
                    w.vec16(|w| {
                        w.vec16(|w| {
                            for p in cfg.alpn {
                                w.vec8(|w| w.bytes(p))?;
                            }
                            Ok(())
                        })
                    })?;
                    if cfg.identity.is_some() {
                        w.u16(ext::CLIENT_CERT_TYPE)?;
                        w.vec16(|w| w.vec8(|w| w.u8(CERT_TYPE_RPK)))?;
                    }
                    w.u16(ext::SERVER_CERT_TYPE)?;
                    w.vec16(|w| w.vec8(|w| w.u8(CERT_TYPE_RPK)))?;
                    w.u16(ext::SUPPORTED_VERSIONS)?;
                    w.vec16(|w| w.vec8(|w| w.u16(TLS13)))?;
                    w.u16(ext::KEY_SHARE)?;
                    w.vec16(|w| {
                        w.vec16(|w| {
                            #[cfg(feature = "curve25519")]
                            x_public.write(w)?;
                            public.write(w)
                        })
                    })?;
                    w.u16(ext::QUIC_TRANSPORT_PARAMETERS)?;
                    w.vec16(|w| w.bytes(local_tp))
                })
            })
        })()
        .map_err(full)?;
        let n = w.len();
        self.emit(sink, Level::Initial, &buf[..n])?;
        self.state = State::WaitServerHello;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Server

    pub fn start_server(&mut self, random: [u8; 32], mut ecdhe_secret: [u8; 32]) {
        self.clear_secrets();
        *self = Self::EMPTY;
        self.is_client = false;
        self.random = random;
        self.ecdhe = ecdhe_secret;
        ecdhe_secret.zeroize();
        self.transcript = Some(Sha256::new());
        self.state = State::WaitClientHello;
    }

    /// Process one complete handshake message (including its 4-byte header)
    /// received at `level`. The QUIC CRYPTO stream reassembler buffers the
    /// complete declared body before calling this method. The public API also
    /// validates the header and exact body length for direct callers.
    pub fn read_message(
        &mut self,
        cfg: &Config,
        level: Level,
        msg: &[u8],
        local_tp: &[u8],
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        let mut r = Reader::new(msg);
        let ty = r.u8().map_err(dec)?;
        let declared_len = r.u24().map_err(dec)?;
        let body = r.rest();
        if usize::try_from(declared_len).ok() != Some(body.len()) {
            return Err(dec(crate::codec::Truncated));
        }
        if level == Level::OneRtt {
            // RFC 9001 §4.4 forbids post-handshake client authentication.
            if self.is_client && ty == hs::CERTIFICATE_REQUEST {
                return Err(TransportError::proto(
                    "tls: post-handshake CertificateRequest",
                ));
            }
            // RFC 9001 §6 maps TLS KeyUpdate to unexpected_message, as
            // for any other unsupported post-handshake TLS message.
            if self.is_client && ty == hs::NEW_SESSION_TICKET && self.state == State::Complete {
                return discard_session_ticket(body);
            }
            return Err(unexpected("tls: unexpected post-handshake message"));
        }
        if level != self.expected_level() {
            return Err(unexpected("tls: message at wrong encryption level"));
        }
        // The encryption level alone cannot establish message order. The current
        // state also determines which peer is speaking and whether it owes a signature.
        match (self.state, ty) {
            (State::WaitServerHello, hs::SERVER_HELLO) => self.on_server_hello(msg, body),
            (State::WaitEncryptedExtensions, hs::ENCRYPTED_EXTENSIONS) => {
                self.on_encrypted_extensions(cfg, msg, body)
            }
            (State::WaitCertOrCertReq, hs::CERTIFICATE_REQUEST) => {
                self.on_certificate_request(msg, body)
            }
            (State::WaitCertOrCertReq | State::WaitServerCert, hs::CERTIFICATE) => {
                self.on_certificate(cfg, msg, body)?;
                self.state = State::WaitServerCertVerify;
                Ok(())
            }
            (State::WaitServerCertVerify, hs::CERTIFICATE_VERIFY) => {
                self.on_certificate_verify(msg, body, SERVER_VERIFY_CONTEXT)?;
                self.state = State::WaitServerFinished;
                Ok(())
            }
            (State::WaitServerFinished, hs::FINISHED) => {
                self.on_server_finished(cfg, msg, body, sink)
            }
            (State::WaitClientHello, hs::CLIENT_HELLO) => {
                self.on_client_hello(cfg, msg, body, local_tp, sink)
            }
            (State::WaitClientCert, hs::CERTIFICATE) => {
                let got = self.on_certificate(cfg, msg, body)?;
                self.state = if got {
                    State::WaitClientCertVerify
                } else {
                    State::WaitClientFinished
                };
                Ok(())
            }
            (State::WaitClientCertVerify, hs::CERTIFICATE_VERIFY) => {
                self.on_certificate_verify(msg, body, CLIENT_VERIFY_CONTEXT)?;
                self.state = State::WaitClientFinished;
                Ok(())
            }
            (State::WaitClientFinished, hs::FINISHED) => self.on_client_finished(body),
            _ => Err(unexpected("tls: unexpected handshake message")),
        }
    }

    fn on_server_hello(&mut self, msg: &[u8], body: &[u8]) -> Result<(), TransportError> {
        let mut r = Reader::new(body);
        if r.u16().map_err(dec)? != LEGACY_HELLO_VERSION {
            return Err(TransportError::tls(
                alert::PROTOCOL_VERSION,
                "tls: bad legacy_version",
            ));
        }
        let random = r.bytes(32).map_err(dec)?;
        if random == HRR_RANDOM {
            return Err(TransportError::tls(
                alert::HANDSHAKE_FAILURE,
                "tls: HelloRetryRequest unsupported",
            ));
        }
        if !r.vec8().map_err(dec)?.is_empty() {
            return Err(illegal("tls: session id not echoed"));
        }
        if r.u16().map_err(dec)? != AES128_GCM_SHA256 {
            return Err(illegal("tls: unoffered cipher suite"));
        }
        if r.u8().map_err(dec)? != 0 {
            return Err(illegal("tls: bad compression"));
        }
        let mut exts = Reader::new(r.vec16().map_err(dec)?);
        if !r.is_empty() {
            return Err(illegal("tls: trailing message data"));
        }
        let mut seen = Vec::new();
        let mut version_ok = false;
        let mut peer_pub = None;
        while !exts.is_empty() {
            let (t, data) = next_extension(&mut exts, &mut seen)?;
            let mut d = Reader::new(data);
            match t {
                ext::SUPPORTED_VERSIONS => version_ok = d.u16().map_err(dec)? == TLS13,
                ext::KEY_SHARE => {
                    let group = d.u16().map_err(dec)?;
                    peer_pub = Some(KeyShare::parse(group, d.vec16().map_err(dec)?)?);
                }
                _ => {
                    return Err(TransportError::tls(
                        alert::UNSUPPORTED_EXTENSION,
                        "tls: unexpected SH extension",
                    ));
                }
            }
            if !d.is_empty() {
                return Err(illegal("tls: trailing extension data"));
            }
        }
        if !version_ok {
            return Err(TransportError::tls(
                alert::PROTOCOL_VERSION,
                "tls: not TLS 1.3",
            ));
        }
        let peer_pub = peer_pub.ok_or(TransportError::tls(
            alert::MISSING_EXTENSION,
            "tls: no key_share",
        ))?;
        self.record_handshake(msg);
        self.derive_handshake(&peer_pub)?;
        self.state = State::WaitEncryptedExtensions;
        Ok(())
    }

    /// RFC 8446 §7.1 binds handshake traffic secrets to the transcript through ServerHello.
    fn derive_handshake(&mut self, peer_pub: &KeyShare) -> Result<(), TransportError> {
        let shared = peer_pub.shared_secret(&self.ecdhe);
        self.ecdhe.zeroize();
        let mut shared = shared?;
        // With no PSK, the Early Secret uses zero input. The first "derived" step
        // mixes in ECDHE to produce the Handshake Secret (RFC 8446 §7.1).
        let empty_hash: [u8; 32] = Sha256::digest([]).into();
        // The schedule distinguishes Hash(empty string) for Derive-Secret
        // from the Hash.length zero bytes supplied for an absent secret.
        let mut early = hkdf_extract(&[0; 32], &[0; 32]);
        let mut derived = [0u8; 32];
        hkdf_expand_label(&early, b"derived", &empty_hash, &mut derived);
        self.hs_secret = hkdf_extract(&derived, &shared);
        shared.zeroize();
        early.zeroize();
        let th = self.transcript_hash();
        hkdf_expand_label(&self.hs_secret, b"c hs traffic", &th, &mut self.c_hs);
        hkdf_expand_label(&self.hs_secret, b"s hs traffic", &th, &mut self.s_hs);
        hkdf_expand_label(&self.hs_secret, b"derived", &empty_hash, &mut derived);
        // After the handshake stage there is no further ECDHE input. Extract
        // the master secret now and retain it until server Finished is recorded.
        self.master = hkdf_extract(&derived, &[0; 32]);
        derived.zeroize();
        self.hs_secret.zeroize();
        // TLS labels identify the sender. The connection consumes secrets in
        // local (read, write) order, so the client reads with the server secret.
        self.pending_hs = Some(if self.is_client {
            (self.s_hs, self.c_hs)
        } else {
            (self.c_hs, self.s_hs)
        });
        Ok(())
    }

    /// Derive application secrets from the current transcript (must end at server Finished).
    fn derive_app(&mut self) {
        let th = self.transcript_hash();
        let mut c = [0u8; 32];
        let mut s = [0u8; 32];
        hkdf_expand_label(&self.master, b"c ap traffic", &th, &mut c);
        hkdf_expand_label(&self.master, b"s ap traffic", &th, &mut s);
        self.pending_app = Some(if self.is_client { (s, c) } else { (c, s) });
        self.master.zeroize();
        c.zeroize();
        s.zeroize();
    }

    fn on_encrypted_extensions(
        &mut self,
        cfg: &Config,
        msg: &[u8],
        body: &[u8],
    ) -> Result<(), TransportError> {
        let mut r = Reader::new(body);
        let mut exts = Reader::new(r.vec16().map_err(dec)?);
        if !r.is_empty() {
            return Err(illegal("tls: trailing message data"));
        }
        let mut seen = Vec::new();
        let mut got_tp = false;
        let mut got_alpn = false;
        let mut got_sct = false;
        while !exts.is_empty() {
            let (t, data) = next_extension(&mut exts, &mut seen)?;
            let mut d = Reader::new(data);
            match t {
                ext::ALPN => {
                    let list = d.vec16().map_err(dec)?;
                    let mut l = Reader::new(list);
                    let p = l.vec8().map_err(dec)?;
                    if p.is_empty() || !l.is_empty() || !cfg.alpn.contains(&p) {
                        return Err(illegal("tls: server chose unoffered ALPN"));
                    }
                    self.set_alpn(p)?;
                    got_alpn = true;
                }
                ext::QUIC_TRANSPORT_PARAMETERS => {
                    self.peer_params = Some(TransportParams::decode(data, true)?);
                    d.rest();
                    got_tp = true;
                }
                ext::SERVER_CERT_TYPE => {
                    if d.u8().map_err(dec)? != CERT_TYPE_RPK {
                        return Err(illegal("tls: server cert type not RPK"));
                    }
                    got_sct = true;
                }
                ext::CLIENT_CERT_TYPE if cfg.identity.is_some() => {
                    if d.u8().map_err(dec)? != CERT_TYPE_RPK {
                        return Err(illegal("tls: client cert type not RPK"));
                    }
                    self.client_rpk_negotiated = true;
                }
                ext::SERVER_NAME if cfg.server_name.is_some() && data.is_empty() => {}
                _ => {
                    return Err(TransportError::tls(
                        alert::UNSUPPORTED_EXTENSION,
                        "tls: unexpected EE extension",
                    ));
                }
            }
            if !d.is_empty() {
                return Err(illegal("tls: trailing extension data"));
            }
        }
        if !got_tp {
            return Err(TransportError::tls(
                alert::MISSING_EXTENSION,
                "tls: no quic_transport_parameters",
            ));
        }
        if !got_alpn {
            return Err(TransportError::tls(
                alert::NO_APPLICATION_PROTOCOL,
                "tls: no ALPN selected",
            ));
        }
        if !got_sct {
            return Err(TransportError::tls(
                alert::UNSUPPORTED_CERTIFICATE,
                "tls: server did not accept RPK",
            ));
        }
        self.record_handshake(msg);
        self.state = State::WaitCertOrCertReq;
        Ok(())
    }

    fn on_certificate_request(&mut self, msg: &[u8], body: &[u8]) -> Result<(), TransportError> {
        let mut r = Reader::new(body);
        if !r.vec8().map_err(dec)?.is_empty() {
            return Err(illegal("tls: non-empty certificate_request_context"));
        }
        let mut exts = Reader::new(r.vec16().map_err(dec)?);
        if !r.is_empty() {
            return Err(illegal("tls: trailing message data"));
        }
        let mut seen = Vec::new();
        let mut sig_ok = false;
        while !exts.is_empty() {
            let (t, data) = next_extension(&mut exts, &mut seen)?;
            let mut d = Reader::new(data);
            if t == ext::SIGNATURE_ALGORITHMS {
                let mut l = Reader::new(d.vec16().map_err(dec)?);
                while !l.is_empty() {
                    sig_ok |= l.u16().map_err(dec)? == ECDSA_P256_SHA256;
                }
                if !d.is_empty() {
                    return Err(illegal("tls: trailing signature algorithms"));
                }
            }
        }
        // If the server can't take our signature algorithm we send an empty Certificate.
        self.client_auth = true;
        if !sig_ok {
            self.client_auth_no_sig = true;
        }
        self.record_handshake(msg);
        self.state = State::WaitServerCert;
        Ok(())
    }

    /// Returns `true` if a certificate (key) was present.
    fn on_certificate(
        &mut self,
        cfg: &Config,
        msg: &[u8],
        body: &[u8],
    ) -> Result<bool, TransportError> {
        let mut r = Reader::new(body);
        if !r.vec8().map_err(dec)?.is_empty() {
            return Err(illegal("tls: non-empty certificate context"));
        }
        let mut list = Reader::new(r.vec24().map_err(dec)?);
        if !r.is_empty() {
            return Err(illegal("tls: trailing certificate data"));
        }
        if list.is_empty() {
            // Only a client may send an empty Certificate.
            if self.is_client {
                return Err(TransportError::tls(
                    alert::DECODE_ERROR,
                    "tls: empty server certificate",
                ));
            }
            if matches!(cfg.peer_auth, PeerAuth::Pinned(_)) {
                return Err(TransportError::tls(
                    alert::CERTIFICATE_REQUIRED,
                    "tls: client certificate required",
                ));
            }
            self.record_handshake(msg);
            return Ok(false);
        }
        let spki = list.vec24().map_err(dec)?;
        let mut exts = Reader::new(list.vec16().map_err(dec)?);
        let mut seen = Vec::new();
        while !exts.is_empty() {
            next_extension(&mut exts, &mut seen)?;
        }
        if !list.is_empty() {
            return Err(TransportError::tls(
                alert::BAD_CERTIFICATE,
                "tls: multiple RPK entries",
            ));
        }
        if spki.len() != P256_SPKI_LEN || spki[..P256_SPKI_PREFIX.len()] != P256_SPKI_PREFIX {
            return Err(TransportError::tls(
                alert::UNSUPPORTED_CERTIFICATE,
                "tls: RPK is not a P-256 key",
            ));
        }
        // The DER prefix fixes the algorithm and named curve. Validate the point
        // before checking its pin. CertificateVerify later proves key possession.
        let key: [u8; 65] = spki[P256_SPKI_PREFIX.len()..].try_into().unwrap();
        VerifyingKey::from_sec1_bytes(&key)
            .map_err(|_| TransportError::tls(alert::BAD_CERTIFICATE, "tls: invalid P-256 point"))?;
        if let PeerAuth::Pinned(keys) = cfg.peer_auth
            && !pin_matches(keys, &key)
        {
            return Err(TransportError::tls(
                alert::BAD_CERTIFICATE,
                "tls: peer key not trusted",
            ));
        }
        self.peer_key = Some(key);
        self.record_handshake(msg);
        Ok(true)
    }

    fn on_certificate_verify(
        &mut self,
        msg: &[u8],
        body: &[u8],
        context: &[u8],
    ) -> Result<(), TransportError> {
        let mut r = Reader::new(body);
        if r.u16().map_err(dec)? != ECDSA_P256_SHA256 {
            return Err(illegal("tls: unoffered signature scheme"));
        }
        let sig = r.vec16().map_err(dec)?;
        if !r.is_empty() {
            return Err(illegal("tls: trailing signature data"));
        }
        let sig = Signature::from_der(sig)
            .map_err(|_| TransportError::tls(alert::DECODE_ERROR, "tls: bad sig"))?;
        // Only a state reached through a nonempty, validated Certificate can
        // dispatch CertificateVerify. That transition stores peer_key.
        let key = VerifyingKey::from_sec1_bytes(self.peer_key.as_ref().expect("peer key"))
            .map_err(|_| TransportError::tls(alert::BAD_CERTIFICATE, "tls: bad key"))?;
        let mut content = [0u8; VERIFY_INPUT_LEN];
        let n = signed_content(&mut content, context, &self.transcript_hash());
        // The signature covers the transcript through Certificate. Append this
        // CertificateVerify only after the signature check succeeds (RFC 8446 §4.4.3).
        key.verify(&content[..n], &sig).map_err(|_| {
            TransportError::tls(alert::DECRYPT_ERROR, "tls: CertificateVerify failed")
        })?;
        self.record_handshake(msg);
        Ok(())
    }

    // RFC 8446 §4.4.4 authenticates the transcript preceding this Finished.
    fn finished_mac(base: &Secret, th: &[u8; 32]) -> Hmac<Sha256> {
        let mut fk = [0u8; 32];
        hkdf_expand_label(base, b"finished", &[], &mut fk);
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&fk).expect("hmac key");
        m.update(th);
        m
    }

    fn verify_finished(&self, base: &Secret, body: &[u8]) -> Result<(), TransportError> {
        Self::finished_mac(base, &self.transcript_hash())
            .verify_slice(body)
            .map_err(|_| TransportError::tls(alert::DECRYPT_ERROR, "tls: Finished mismatch"))
    }

    fn write_finished(
        &mut self,
        base: Secret,
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        let vd: [u8; 32] = Self::finished_mac(&base, &self.transcript_hash())
            .finalize()
            .into_bytes()
            .into();
        // The uint24 length is 00 00 20. The zero-filled header already
        // contains the high two bytes. verify_data is one SHA-256 HMAC.
        let mut m = [0u8; HANDSHAKE_HEADER_LEN + SHA256_LEN];
        m[0] = hs::FINISHED;
        m[3] = SHA256_LEN as u8;
        m[HANDSHAKE_HEADER_LEN..].copy_from_slice(&vd);
        self.emit(sink, Level::Handshake, &m)
    }

    fn on_server_finished(
        &mut self,
        cfg: &Config,
        msg: &[u8],
        body: &[u8],
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        // Finished authenticates the preceding transcript. Once verified, include
        // it before deriving application secrets, even when client auth follows.
        self.verify_finished(&self.s_hs, body)?;
        self.record_handshake(msg);
        self.derive_app();
        if self.client_auth {
            let id = if self.client_auth_no_sig || !self.client_rpk_negotiated {
                None
            } else {
                cfg.identity
            };
            self.write_certificate(id, sink)?;
            if let Some(id) = id {
                self.write_certificate_verify(id, CLIENT_VERIFY_CONTEXT, sink)?;
            }
        }
        self.write_finished(self.c_hs, sink)?;
        self.state = State::Complete;
        self.c_hs.zeroize();
        self.s_hs.zeroize();
        self.transcript = None;
        Ok(())
    }

    fn write_certificate(
        &mut self,
        id: Option<&Identity>,
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        // One raw key fits in 104 bytes: header (4), empty context (1),
        // list and entry lengths (3 each), SPKI (91), empty extensions (2).
        let mut buf = [0u8; 128];
        let mut w = Writer::new(&mut buf);
        (|| -> Result<(), BufferFull> {
            w.u8(hs::CERTIFICATE)?;
            w.vec24(|w| {
                w.u8(0)?; // empty certificate_request_context for the main handshake
                w.vec24(|w| {
                    if let Some(id) = id {
                        w.vec24(|w| w.bytes(&id.spki))?;
                        w.u16(0)?; // empty per-CertificateEntry extension vector
                    }
                    Ok(())
                })
            })
        })()
        .map_err(full)?;
        let n = w.len();
        self.emit(sink, Level::Handshake, &buf[..n])
    }

    fn write_certificate_verify(
        &mut self,
        id: &Identity,
        context: &[u8],
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        let mut content = [0u8; VERIFY_INPUT_LEN];
        let n = signed_content(&mut content, context, &self.transcript_hash());
        let sig: Signature = id
            .signing
            .try_sign(&content[..n])
            .map_err(|_| TransportError::internal("sign"))?;
        let der = sig.to_der();
        let der = der.as_bytes();
        // Two uint16 fields precede the signature: scheme and DER byte length.
        let mut buf = [0u8; HANDSHAKE_HEADER_LEN + 2 + 2 + MAX_P256_DER_SIG_LEN];
        let mut w = Writer::new(&mut buf);
        (|| -> Result<(), BufferFull> {
            w.u8(hs::CERTIFICATE_VERIFY)?;
            w.vec24(|w| {
                w.u16(ECDSA_P256_SHA256)?;
                w.vec16(|w| w.bytes(der))
            })
        })()
        .map_err(full)?;
        let n = w.len();
        self.emit(sink, Level::Handshake, &buf[..n])
    }

    fn set_alpn(&mut self, p: &[u8]) -> Result<(), TransportError> {
        // Connection validates Config, but Tls also has direct callers.
        if p.is_empty() || p.len() > MAX_ALPN_LEN {
            return Err(TransportError::internal(
                "tls: invalid configured ALPN name",
            ));
        }
        self.alpn.clear();
        #[cfg(not(feature = "alloc"))]
        self.alpn
            .extend_from_slice(p)
            .map_err(|_| full(BufferFull))?;
        #[cfg(feature = "alloc")]
        self.alpn.extend_from_slice(p);
        Ok(())
    }

    fn on_client_finished(&mut self, body: &[u8]) -> Result<(), TransportError> {
        self.verify_finished(&self.c_hs, body)?;
        self.state = State::Complete;
        self.c_hs.zeroize();
        self.s_hs.zeroize();
        self.transcript = None;
        Ok(())
    }
}

// Server negotiation and response flight

#[allow(clippy::large_enum_variant)]
enum ClientHelloAction<'a> {
    Retry {
        group: u16,
        invariants: [u8; 32],
    },
    Accept {
        share: KeyShare,
        alpn: &'a [u8],
        transport_params: TransportParams,
        request_client_auth: bool,
    },
}

impl Tls {
    fn on_client_hello(
        &mut self,
        cfg: &Config,
        msg: &[u8],
        body: &[u8],
        local_tp: &[u8],
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        let identity = cfg
            .identity
            .ok_or(TransportError::internal("server has no identity"))?;
        let (peer_share, alpn, want_client_auth) = match self.negotiate_client_hello(cfg, body)? {
            ClientHelloAction::Retry { group, invariants } => {
                self.hrr_group = group;
                self.hrr_invariants = invariants;
                return self.send_hello_retry(msg, sink);
            }
            ClientHelloAction::Accept {
                share,
                alpn,
                transport_params,
                request_client_auth,
            } => {
                self.set_alpn(alpn)?;
                self.peer_params = Some(transport_params);
                (share, alpn, request_client_auth)
            }
        };
        self.record_handshake(msg);

        // ServerHello goes out at Initial level. Recording it completes the
        // transcript needed to derive keys for the rest of the server flight.
        self.write_server_hello(&peer_share, sink)?;
        self.derive_handshake(&peer_share)?;
        self.write_encrypted_extensions(alpn, want_client_auth, local_tp, sink)?;
        if want_client_auth {
            self.write_certificate_request(sink)?;
            self.client_auth = true;
        }
        self.write_certificate(Some(identity), sink)?;
        self.write_certificate_verify(identity, SERVER_VERIFY_CONTEXT, sink)?;
        self.write_finished(self.s_hs, sink)?;
        self.derive_app();
        self.state = if want_client_auth {
            State::WaitClientCert
        } else {
            State::WaitClientFinished
        };
        Ok(())
    }

    /// RFC 8446 §4.1.4: ask the client for a mutually supported key share.
    fn send_hello_retry(
        &mut self,
        ch1: &[u8],
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        // RFC 8446 §4.4.1 replaces ClientHello1 with its synthetic message_hash.
        let h1: [u8; 32] = Sha256::digest(ch1).into();
        let mut t = Sha256::new();
        // Encode a synthetic Handshake header with a 32-byte digest body.
        // Hashing just h1 would omit the message type and uint24 length.
        t.update([hs::MESSAGE_HASH, 0, 0, SHA256_LEN as u8]);
        t.update(h1);
        self.transcript = Some(t);
        // Local retry buffer. The two extensions contain only the selected
        // version and group; the retry carries no ephemeral public key.
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        (|| -> Result<(), BufferFull> {
            w.u8(hs::SERVER_HELLO)?;
            w.vec24(|w| {
                w.u16(LEGACY_HELLO_VERSION)?;
                w.bytes(&HRR_RANDOM)?;
                w.u8(0)?; // echo the empty QUIC legacy_session_id
                w.u16(AES128_GCM_SHA256)?;
                w.u8(0)?; // legacy_compression_method = null
                w.vec16(|w| {
                    w.u16(ext::SUPPORTED_VERSIONS)?;
                    w.vec16(|w| w.u16(TLS13))?;
                    w.u16(ext::KEY_SHARE)?;
                    w.vec16(|w| w.u16(self.hrr_group))
                })
            })
        })()
        .map_err(full)?;
        let n = w.len();
        self.emit(sink, Level::Initial, &buf[..n])
    }

    /// RFC 8446 §§4.1.2, 4.1.4 and 4.2.8 govern the offer and retry checks.
    fn negotiate_client_hello<'a>(
        &self,
        cfg: &Config<'a>,
        body: &[u8],
    ) -> Result<ClientHelloAction<'a>, TransportError> {
        let mut r = Reader::new(body);
        if r.u16().map_err(dec)? != LEGACY_HELLO_VERSION {
            return Err(illegal("tls: bad legacy_version"));
        }
        r.bytes(32).map_err(dec)?; // random
        if !r.vec8().map_err(dec)?.is_empty() {
            return Err(TransportError::proto(
                "tls: non-empty legacy_session_id in QUIC",
            ));
        }
        let mut cipher_suites = Reader::new(r.vec16().map_err(dec)?);
        let mut supports_suite = false;
        while !cipher_suites.is_empty() {
            supports_suite |= cipher_suites.u16().map_err(dec)? == AES128_GCM_SHA256;
        }
        if r.vec8().map_err(dec)? != [0] {
            return Err(illegal("tls: null compression missing"));
        }
        let prefix_len = r.position();
        let mut extensions = Reader::new(r.vec16().map_err(dec)?);
        if !r.is_empty() {
            return Err(illegal("tls: trailing message data"));
        }
        let mut seen_extensions = Vec::new();
        let mut invariants = Sha256::new();
        invariants.update(&body[..prefix_len]);
        let mut offered_psk = false;
        let mut share_count = 0usize;
        let mut supports_tls13 = false;
        let mut supports_signature = false;
        let mut peer_share = None;
        let mut p256_seen = false;
        #[cfg(feature = "curve25519")]
        let mut x25519_seen = false;
        #[cfg(feature = "curve25519")]
        let mut x25519_supported = false;
        let mut p256_supported = false;
        let mut alpn: Option<&[u8]> = None;
        let mut accepts_server_rpk = false;
        let mut offers_client_rpk = false;
        let mut transport_params: Option<TransportParams> = None;
        while !extensions.is_empty() {
            let (extension_type, data) = next_extension(&mut extensions, &mut seen_extensions)?;
            // HRR may replace key_share, remove early_data, and change padding.
            // PSK/resumption is unsupported; HRR with PSK is rejected below.
            if !matches!(
                extension_type,
                ext::KEY_SHARE | ext::PADDING | ext::EARLY_DATA
            ) {
                invariants.update(extension_type.to_be_bytes());
                invariants.update((data.len() as u16).to_be_bytes());
                invariants.update(data);
            }
            if extension_type == ext::PRE_SHARED_KEY {
                offered_psk = true;
            }
            if self.hrr_group != 0 && matches!(extension_type, ext::EARLY_DATA | ext::COOKIE) {
                return Err(illegal("tls: unexpected early_data/cookie after HRR"));
            }
            let mut extension = Reader::new(data);
            match extension_type {
                ext::SUPPORTED_VERSIONS => {
                    let mut list = Reader::new(extension.vec8().map_err(dec)?);
                    while !list.is_empty() {
                        supports_tls13 |= list.u16().map_err(dec)? == TLS13;
                    }
                }
                ext::SUPPORTED_GROUPS => {
                    let mut list = Reader::new(extension.vec16().map_err(dec)?);
                    while !list.is_empty() {
                        let group = list.u16().map_err(dec)?;
                        p256_supported |= group == SECP256R1;
                        #[cfg(feature = "curve25519")]
                        {
                            x25519_supported |= group == X25519;
                        }
                    }
                }
                ext::SIGNATURE_ALGORITHMS => {
                    let mut list = Reader::new(extension.vec16().map_err(dec)?);
                    while !list.is_empty() {
                        supports_signature |= list.u16().map_err(dec)? == ECDSA_P256_SHA256;
                    }
                }
                ext::KEY_SHARE => {
                    let mut list = Reader::new(extension.vec16().map_err(dec)?);
                    while !list.is_empty() {
                        // Count every entry, including unknown groups. After a retry, the
                        // client must send exactly one share for the requested group.
                        share_count += 1;
                        let group = list.u16().map_err(dec)?;
                        let key = list.vec16().map_err(dec)?;
                        let seen = match group {
                            #[cfg(feature = "curve25519")]
                            X25519 => &mut x25519_seen,
                            SECP256R1 => &mut p256_seen,
                            _ => continue,
                        };
                        if *seen {
                            return Err(illegal("tls: duplicate key share"));
                        }
                        *seen = true;
                        let share = KeyShare::parse(group, key)?;
                        // Keep the first usable share in client order. Continue parsing
                        // to catch malformed lengths and duplicate supported shares.
                        peer_share.get_or_insert(share);
                    }
                }
                ext::ALPN => {
                    alpn = select_alpn(cfg.alpn, extension.vec16().map_err(dec)?)?;
                }
                ext::SERVER_CERT_TYPE => {
                    accepts_server_rpk = extension.vec8().map_err(dec)?.contains(&CERT_TYPE_RPK);
                }
                ext::CLIENT_CERT_TYPE => {
                    offers_client_rpk = extension.vec8().map_err(dec)?.contains(&CERT_TYPE_RPK);
                }
                // RFC 9001 §8.2 carries client transport parameters in ClientHello.
                ext::QUIC_TRANSPORT_PARAMETERS => {
                    transport_params = Some(TransportParams::decode(data, false)?);
                    extension.rest();
                }
                _ => {
                    extension.rest();
                }
            }
            if !extension.is_empty() {
                return Err(illegal("tls: trailing extension data"));
            }
        }
        // This digest checks the parts of ClientHello that must survive a retry.
        // The handshake transcript separately authenticates the full messages.
        let digest: [u8; 32] = invariants.finalize().into();
        if self.hrr_group != 0 && (digest != self.hrr_invariants || share_count != 1 || offered_psk)
        {
            return Err(illegal("tls: second ClientHello changed after HRR"));
        }
        #[cfg(feature = "curve25519")]
        if x25519_seen && !x25519_supported {
            return Err(illegal("tls: key share not in supported_groups"));
        }
        if p256_seen && !p256_supported {
            return Err(illegal("tls: key share not in supported_groups"));
        }
        if !supports_tls13 {
            return Err(TransportError::tls(
                alert::PROTOCOL_VERSION,
                "tls: client lacks TLS 1.3",
            ));
        }
        if !supports_suite || !supports_signature {
            return Err(TransportError::tls(
                alert::HANDSHAKE_FAILURE,
                "tls: no common suite/signature",
            ));
        }
        let retry_group = p256_supported.then_some(SECP256R1);
        #[cfg(feature = "curve25519")]
        let retry_group = if x25519_supported {
            Some(X25519)
        } else {
            retry_group
        };
        let peer_share = match peer_share {
            Some(key) => {
                if self.hrr_group != 0 && self.hrr_group != key.group() {
                    return Err(illegal("tls: wrong share after HelloRetryRequest"));
                }
                key
            }
            None if self.hrr_group != 0 => {
                return Err(illegal("tls: wrong share after HelloRetryRequest"));
            }
            None => {
                if let Some(group) = retry_group.filter(|_| !offered_psk) {
                    return Ok(ClientHelloAction::Retry {
                        group,
                        invariants: digest,
                    });
                }
                return Err(TransportError::tls(
                    alert::HANDSHAKE_FAILURE,
                    "tls: no common key exchange group",
                ));
            }
        };
        if !accepts_server_rpk {
            return Err(TransportError::tls(
                alert::UNSUPPORTED_CERTIFICATE,
                "tls: client doesn't accept RPK",
            ));
        }
        let want_client_auth = matches!(cfg.peer_auth, PeerAuth::Pinned(_));
        if want_client_auth && !offers_client_rpk {
            return Err(TransportError::tls(
                alert::CERTIFICATE_REQUIRED,
                "tls: client can't send RPK",
            ));
        }
        let alpn = alpn.ok_or(TransportError::tls(
            alert::NO_APPLICATION_PROTOCOL,
            "tls: no common ALPN",
        ))?;
        let transport_params = transport_params.ok_or(TransportError::tls(
            alert::MISSING_EXTENSION,
            "tls: no QUIC params",
        ))?;
        Ok(ClientHelloAction::Accept {
            share: peer_share,
            alpn,
            transport_params,
            request_client_auth: want_client_auth,
        })
    }

    fn write_server_hello(
        &mut self,
        peer_share: &KeyShare,
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        let public = match peer_share {
            #[cfg(feature = "curve25519")]
            KeyShare::X25519(_) => x25519_public(&self.ecdhe),
            KeyShare::P256(_) => KeyShare::P256(p256_public(&self.ecdhe)?),
        };
        let mut buf = [0u8; MSG_BUF];
        let mut w = Writer::new(&mut buf);
        (|| -> Result<(), BufferFull> {
            w.u8(hs::SERVER_HELLO)?;
            w.vec24(|w| {
                w.u16(LEGACY_HELLO_VERSION)?;
                w.bytes(&self.random)?;
                w.u8(0)?; // echo the empty QUIC legacy_session_id
                w.u16(AES128_GCM_SHA256)?;
                w.u8(0)?; // legacy_compression_method = null
                w.vec16(|w| {
                    w.u16(ext::SUPPORTED_VERSIONS)?;
                    w.vec16(|w| w.u16(TLS13))?;
                    w.u16(ext::KEY_SHARE)?;
                    w.vec16(|w| public.write(w))
                })
            })
        })()
        .map_err(full)?;
        let n = w.len();
        self.emit(sink, Level::Initial, &buf[..n])
    }

    fn write_encrypted_extensions(
        &mut self,
        alpn: &[u8],
        want_client_auth: bool,
        local_tp: &[u8],
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        let mut buf = [0u8; MSG_BUF];
        let mut w = Writer::new(&mut buf);
        (|| -> Result<(), BufferFull> {
            w.u8(hs::ENCRYPTED_EXTENSIONS)?;
            w.vec24(|w| {
                w.vec16(|w| {
                    w.u16(ext::ALPN)?;
                    w.vec16(|w| w.vec16(|w| w.vec8(|w| w.bytes(alpn))))?;
                    w.u16(ext::SERVER_CERT_TYPE)?;
                    w.vec16(|w| w.u8(CERT_TYPE_RPK))?;
                    if want_client_auth {
                        w.u16(ext::CLIENT_CERT_TYPE)?;
                        w.vec16(|w| w.u8(CERT_TYPE_RPK))?;
                    }
                    w.u16(ext::QUIC_TRANSPORT_PARAMETERS)?;
                    w.vec16(|w| w.bytes(local_tp))
                })
            })
        })()
        .map_err(full)?;
        let n = w.len();
        self.emit(sink, Level::Handshake, &buf[..n])
    }

    fn write_certificate_request(
        &mut self,
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        let mut buf = [0u8; MSG_BUF];
        let mut w = Writer::new(&mut buf);
        (|| -> Result<(), BufferFull> {
            w.u8(hs::CERTIFICATE_REQUEST)?;
            w.vec24(|w| {
                w.u8(0)?; // main-handshake CertificateRequest has an empty context
                w.vec16(|w| {
                    w.u16(ext::SIGNATURE_ALGORITHMS)?;
                    w.vec16(|w| w.vec16(|w| w.u16(ECDSA_P256_SHA256)))
                })
            })
        })()
        .map_err(full)?;
        let n = w.len();
        self.emit(sink, Level::Handshake, &buf[..n])
    }
}

// RFC 7301 §3.2 selects according to server preference. Track only the
// best matching preference index, while validating the entire offer list.
fn select_alpn<'a>(
    preferred: &[&'a [u8]],
    encoded: &[u8],
) -> Result<Option<&'a [u8]>, TransportError> {
    let mut list = Reader::new(encoded);
    if list.is_empty() {
        return Err(dec(crate::codec::Truncated));
    }
    let mut best = preferred.len();
    while !list.is_empty() {
        let protocol = list.vec8().map_err(dec)?;
        if protocol.is_empty() {
            return Err(dec(crate::codec::Truncated));
        }
        if let Some(i) = preferred[..best].iter().position(|p| *p == protocol) {
            best = i;
        }
    }
    Ok(preferred.get(best).copied())
}

// Tickets are not retained, but their framing and QUIC-specific early_data
// restriction still apply (RFC 8446 §4.6.1 and RFC 9001 §4.6.1).
fn discard_session_ticket(body: &[u8]) -> Result<(), TransportError> {
    let mut r = Reader::new(body);
    r.u32().map_err(dec)?; // ticket_lifetime (not used)
    r.u32().map_err(dec)?; // ticket_age_add
    r.vec8().map_err(dec)?; // ticket_nonce
    if r.vec16().map_err(dec)?.is_empty() {
        return Err(dec(crate::codec::Truncated));
    }
    let mut extensions = Reader::new(r.vec16().map_err(dec)?);
    if !r.is_empty() {
        return Err(dec(crate::codec::Truncated));
    }
    let mut seen = Vec::new();
    while !extensions.is_empty() {
        let (ty, data) = next_extension(&mut extensions, &mut seen)?;
        if ty == ext::EARLY_DATA {
            let mut d = Reader::new(data);
            let size = d.u32().map_err(dec)?;
            if !d.is_empty() {
                return Err(dec(crate::codec::Truncated));
            }
            if size != u32::MAX {
                return Err(TransportError::proto("tls: invalid ticket early_data size"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn alpn_selects_late_offers_and_validates_the_entire_list() {
    let mut encoded = [0u8; 34];
    for (i, pair) in encoded.as_chunks_mut::<2>().0.iter_mut().enumerate() {
        pair[0] = 1;
        pair[1] = i as u8;
    }
    let first = [0u8];
    let last = [16u8];
    assert_eq!(
        select_alpn(&[&last, &first], &encoded).unwrap(),
        Some(&last[..])
    );
    assert_eq!(
        select_alpn(&[&first, &last], &encoded).unwrap(),
        Some(&first[..])
    );
    assert_eq!(select_alpn(&[&last], &encoded).unwrap(), Some(&last[..]));
    assert_eq!(select_alpn(&[b"none"], &encoded).unwrap(), None);
    assert!(select_alpn(&[&first], &encoded[..33]).is_err());
    assert!(select_alpn(&[&first], &[1, 0, 0]).is_err());
    assert!(select_alpn(&[&first], &[]).is_err());
}

// KeyShareEntry encoding and group-specific key agreement (RFC 8446 §4.2.8).
// X25519 uses the Montgomery ladder described in RFC 7748 §5.

const SECP256R1: u16 = 0x0017;
#[cfg(feature = "curve25519")]
const X25519: u16 = 0x001d;

enum KeyShare {
    #[cfg(feature = "curve25519")]
    X25519([u8; 32]),
    P256([u8; 65]),
}

impl KeyShare {
    fn group(&self) -> u16 {
        match self {
            #[cfg(feature = "curve25519")]
            Self::X25519(_) => X25519,
            Self::P256(_) => SECP256R1,
        }
    }

    fn parse(group: u16, bytes: &[u8]) -> Result<Self, TransportError> {
        match group {
            #[cfg(feature = "curve25519")]
            X25519 => bytes
                .try_into()
                .map(Self::X25519)
                .map_err(|_| illegal("tls: bad X25519 share")),
            SECP256R1 => bytes
                .try_into()
                .map(Self::P256)
                .map_err(|_| illegal("tls: bad P-256 share")),
            _ => Err(illegal("tls: unoffered group")),
        }
    }

    fn shared_secret(&self, seed: &[u8; 32]) -> Result<[u8; 32], TransportError> {
        match self {
            Self::P256(peer) => p256_shared(seed, peer),
            #[cfg(feature = "curve25519")]
            Self::X25519(peer) => x25519_shared(&x25519_scalar(seed), peer),
        }
    }

    fn write(&self, w: &mut Writer<'_>) -> Result<(), BufferFull> {
        let bytes: &[u8] = match self {
            #[cfg(feature = "curve25519")]
            Self::X25519(k) => k,
            Self::P256(k) => k,
        };
        w.u16(self.group())?;
        w.vec16(|w| w.bytes(bytes))
    }
}

// Separate the X25519 scalar from the existing P-256 scalar even when the
// caller supplies a single ephemeral secret through the public TLS API.
#[cfg(feature = "curve25519")]
fn x25519_scalar(seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    // This label is local to ephemeral key generation. Peers receive only
    // the public share; they do not derive their keys with this label.
    Zeroizing::new(hkdf_extract(b"mquic X25519 ephemeral key v1", seed))
}

#[cfg(feature = "curve25519")]
fn x25519_public(seed: &[u8; 32]) -> KeyShare {
    KeyShare::X25519(MontgomeryPoint::mul_base_clamped(*x25519_scalar(seed)).to_bytes())
}

// The connection samples a valid scalar with rejection sampling before TLS starts.
fn p256_public(secret: &[u8; 32]) -> Result<[u8; 65], TransportError> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    let sk = p256::SecretKey::from_slice(secret)
        .map_err(|_| TransportError::internal("invalid ecdhe scalar"))?;
    let mut out = [0u8; 65];
    out.copy_from_slice(sk.public_key().to_sec1_point(false).as_bytes());
    Ok(out)
}

// TLS requires rejection of the all-zero result (RFC 8446 §7.4.2).
#[cfg(feature = "curve25519")]
fn x25519_shared(secret: &[u8; 32], peer: &[u8; 32]) -> Result<[u8; 32], TransportError> {
    let shared = MontgomeryPoint(*peer).mul_clamped(*secret).to_bytes();
    if bool::from(shared.ct_eq(&[0; 32])) {
        return Err(illegal("tls: all-zero X25519 shared secret"));
    }
    Ok(shared)
}

/// ECDHE shared secret: the x-coordinate (RFC 8446 §7.4.2). The peer's share
/// must be an uncompressed point on the curve (checked by `from_sec1_bytes`).
fn p256_shared(secret: &[u8; 32], peer: &[u8; 65]) -> Result<[u8; 32], TransportError> {
    if peer[0] != 0x04 {
        return Err(illegal("tls: P-256 share not uncompressed"));
    }
    let pk = p256::PublicKey::from_sec1_bytes(peer)
        .map_err(|_| illegal("tls: P-256 share not on curve"))?;
    let sk = p256::SecretKey::from_slice(secret)
        .map_err(|_| TransportError::internal("ecdhe secret"))?;
    let ss = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
    let mut out = [0u8; 32];
    out.copy_from_slice(ss.raw_secret_bytes());
    Ok(out)
}

fn wipe_pending(p: &mut Option<(Secret, Secret)>) {
    if let Some((rx, tx)) = p.as_mut() {
        rx.zeroize();
        tx.zeroize();
    }
    *p = None;
}

// Fixed-capacity tracking bounds duplicate detection to at most 496 ID
// comparisons per accepted block. Unknown IDs count just like known IDs.
fn next_extension<'a>(
    r: &mut Reader<'a>,
    #[cfg(not(feature = "alloc"))] seen: &mut Vec<u16, MAX_EXTENSIONS, u8>,
    #[cfg(feature = "alloc")] seen: &mut Vec<u16>,
) -> Result<(u16, &'a [u8]), TransportError> {
    let t = r.u16().map_err(dec)?;
    let data = r.vec16().map_err(dec)?;
    if seen.contains(&t) {
        return Err(illegal("tls: duplicate extension"));
    }
    if seen.len() == MAX_EXTENSIONS {
        return Err(illegal("tls: too many extensions"));
    }
    #[cfg(not(feature = "alloc"))]
    seen.push(t)
        .map_err(|_| illegal("tls: too many extensions"))?;
    #[cfg(feature = "alloc")]
    seen.push(t);
    Ok((t, data))
}

// Accumulate every result without a match-dependent early exit.
fn pin_matches(keys: &[[u8; 65]], key: &[u8; 65]) -> bool {
    let mut matched = Choice::from(0u8);
    for pin in keys {
        matched |= pin.as_slice().ct_eq(key.as_slice());
    }
    bool::from(matched)
}

// RFC 8446 §4.4.3 prefixes the transcript hash with 64 spaces, the role's
// CertificateVerify context string and a zero separator.
fn signed_content(out: &mut [u8], context: &[u8], th: &[u8; 32]) -> usize {
    let separator = VERIFY_PADDING_LEN + context.len();
    let hash_start = separator + 1;
    let end = hash_start + th.len();
    out[..VERIFY_PADDING_LEN].fill(b' ');
    out[VERIFY_PADDING_LEN..separator].copy_from_slice(context);
    out[separator] = 0;
    out[hash_start..end].copy_from_slice(th);
    end
}

impl Identity {
    /// Build an identity from a 32-byte P-256 private scalar.
    pub fn from_secret_bytes(secret: &[u8; 32]) -> Option<Self> {
        let signing = SigningKey::from_slice(secret).ok()?;
        let point = signing.verifying_key().to_sec1_point(false);
        let mut spki = [0u8; P256_SPKI_LEN];
        spki[..P256_SPKI_PREFIX.len()].copy_from_slice(&P256_SPKI_PREFIX);
        spki[P256_SPKI_PREFIX.len()..].copy_from_slice(point.as_bytes());
        Some(Self { signing, spki })
    }
    /// Uncompressed SEC1 public key (65 bytes), the value peers pin.
    pub fn public_key(&self) -> [u8; 65] {
        self.spki[P256_SPKI_PREFIX.len()..].try_into().unwrap()
    }
    /// DER SubjectPublicKeyInfo, as sent in the TLS Certificate message.
    pub fn spki_der(&self) -> &[u8; 91] {
        &self.spki
    }
}

#[cfg(test)]
mod validation_tests {
    use super::*;
    struct NoOutput;

    impl HandshakeSink for NoOutput {
        fn write(&mut self, _: Level, _: &[u8]) -> Result<(), TransportError> {
            panic!("unexpected handshake output");
        }
    }

    #[test]
    fn candidate_peer_key_hidden_until_finished() {
        let identity = Identity::from_secret_bytes(&[1; 32]).unwrap();
        let pins = [identity.public_key()];
        let mut cfg = Config::new(&[b"test"]);
        cfg.peer_auth = PeerAuth::Pinned(&pins);
        let mut tls = Tls::EMPTY;
        tls.is_client = true;
        tls.state = State::WaitServerCert;
        tls.transcript = Some(Sha256::new());
        let mut buf = [0; 128];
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
        assert_eq!(tls.peer_key, Some(pins[0]));
        assert!(tls.peer_key().is_none());
        let invalid_verify = [hs::CERTIFICATE_VERIFY, 0, 0, 5, 4, 3, 0, 1, 0];
        assert!(
            tls.read_message(&cfg, Level::Handshake, &invalid_verify, &[], &mut NoOutput)
                .is_err()
        );
        assert!(tls.peer_key().is_none());
    }

    #[test]
    fn client_certificate_is_empty_without_rpk_negotiation() {
        struct Capture {
            cert_len: Option<usize>,
            verify: bool,
        }
        impl HandshakeSink for Capture {
            fn write(&mut self, _: Level, msg: &[u8]) -> Result<(), TransportError> {
                if msg[0] == hs::CERTIFICATE {
                    self.cert_len = Some(msg.len());
                }
                if msg[0] == hs::CERTIFICATE_VERIFY {
                    self.verify = true;
                }
                Ok(())
            }
        }
        let identity = Identity::from_secret_bytes(&[1; 32]).unwrap();
        let mut cfg = Config::new(&[b"test"]);
        cfg.identity = Some(&identity);
        for negotiated in [false, true] {
            let mut tls = Tls::EMPTY;
            tls.is_client = true;
            tls.state = State::WaitServerFinished;
            tls.transcript = Some(Sha256::new());
            tls.client_auth = true;
            tls.client_rpk_negotiated = negotiated;
            let mac = Tls::finished_mac(&tls.s_hs, &tls.transcript_hash())
                .finalize()
                .into_bytes();
            let mut msg = [0u8; 36];
            msg[..4].copy_from_slice(&[hs::FINISHED, 0, 0, 32]);
            msg[4..].copy_from_slice(&mac);
            let mut capture = Capture {
                cert_len: None,
                verify: false,
            };
            tls.read_message(&cfg, Level::Handshake, &msg, &[], &mut capture)
                .unwrap();
            assert_eq!(capture.verify, negotiated);
            assert_eq!(capture.cert_len == Some(8), !negotiated);
            assert!(tls.is_complete());
        }
    }

    #[test]
    fn client_hello_offers_only_enabled_groups() {
        struct Capture<'a>(&'a mut [u8]);
        impl HandshakeSink for Capture<'_> {
            fn write(&mut self, level: Level, data: &[u8]) -> Result<(), TransportError> {
                assert_eq!(level, Level::Initial);
                self.0[..data.len()].copy_from_slice(data);
                Ok(())
            }
        }
        let mut buf = [0; MSG_BUF + EXTRA_X25519_OFFER_LEN];
        let mut tls = Tls::EMPTY;
        let cfg = Config::new(&[b"test"]);
        tls.start_client(&cfg, [1; 32], [2; 32], &[], &mut Capture(&mut buf))
            .unwrap();
        let mut msg = Reader::new(&buf);
        assert_eq!(msg.u8().unwrap(), hs::CLIENT_HELLO);
        let mut body = Reader::new(msg.vec24().unwrap());
        body.bytes(34).unwrap(); // legacy version and random
        body.vec8().unwrap(); // session ID
        body.vec16().unwrap(); // cipher suites
        body.vec8().unwrap(); // compression
        let mut exts = Reader::new(body.vec16().unwrap());
        let mut groups_seen = false;
        let mut shares_seen = false;
        while !exts.is_empty() {
            let kind = exts.u16().unwrap();
            let mut data = Reader::new(exts.vec16().unwrap());
            if kind == ext::SUPPORTED_GROUPS {
                let mut groups = Reader::new(data.vec16().unwrap());
                #[cfg(feature = "curve25519")]
                assert_eq!(groups.u16().unwrap(), 0x001d);
                assert_eq!(groups.u16().unwrap(), SECP256R1);
                assert!(groups.is_empty());
                groups_seen = true;
            } else if kind == ext::KEY_SHARE {
                let mut shares = Reader::new(data.vec16().unwrap());
                #[cfg(feature = "curve25519")]
                {
                    assert_eq!(shares.u16().unwrap(), 0x001d);
                    assert_eq!(shares.vec16().unwrap().len(), 32);
                }
                assert_eq!(shares.u16().unwrap(), SECP256R1);
                assert_eq!(shares.vec16().unwrap().len(), 65);
                assert!(shares.is_empty());
                shares_seen = true;
            }
        }
        assert!(groups_seen && shares_seen);
    }

    #[cfg(not(feature = "curve25519"))]
    #[test]
    fn rejects_unoffered_x25519_server_share() {
        // ServerHello uses KeyShare::parse; an unadvertised group is illegal.
        assert!(matches!(KeyShare::parse(0x001d, &[7; 32]),
            Err(e) if e.reason == "tls: unoffered group"));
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
        let pins = [[1u8; 65], [2u8; 65], [3u8; 65]];
        for pin in &pins {
            assert!(pin_matches(&pins, pin));
        }
        assert!(!pin_matches(&pins, &[4u8; 65]));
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
}

#[cfg(all(test, feature = "curve25519"))]
mod x25519_tests {
    use super::*;

    #[test]
    fn rfc7748_key_agreement() {
        let alice = hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            .unwrap();
        let bob = hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
            .unwrap();
        let shared = x25519_shared(&alice.try_into().unwrap(), &bob.try_into().unwrap()).unwrap();
        assert_eq!(
            hex::encode(shared),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
    }

    #[test]
    fn rejects_invalid_x25519_shares() {
        assert!(KeyShare::parse(X25519, &[0; 31]).is_err());
        for u in [0, 1] {
            let mut peer = [0; 32];
            peer[0] = u;
            assert!(x25519_shared(&[42; 32], &peer).is_err());
        }
    }
}
