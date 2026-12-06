//! Minimal TLS 1.3 handshake for QUIC (RFC 8446 + RFC 9001), both roles.
//!
//! Supported: ChaCha20-Poly1305/SHA-256, optional AES-128-GCM/SHA-256 and
//! AES-256-GCM/SHA-384; key exchange with secp256r1 (`secp256r1`),
//! secp384r1 (`secp384r1`),
//! X25519 (`x25519`), hybrid X25519MLKEM768, SecP256r1MLKEM768 and
//! SecP384r1MLKEM1024, and
//! standalone ML-KEM-768/1024 (`ml-kem-768`, `ml-kem-1024`);
//! ECDSA P-256 (`ecdsa-p256`), ECDSA P-384 (`ecdsa-p384`),
//! Ed25519 (`ed25519`), and ML-DSA-44/65/87
//! signatures over raw public keys (RFC 7250) for server and optional client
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
#[cfg(curve25519)]
use curve25519_dalek::montgomery::MontgomeryPoint;
#[cfg(not(feature = "alloc"))]
use heapless::Vec;
#[cfg(sha384)]
use sha2::Sha384;
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;
#[cfg(any(feature = "secp384r1", curve25519, mlkem))]
use zeroize::Zeroizing;

use crate::auth::{self, MAX_SIG_LEN, PeerKey, SCHEMES};
use crate::codec::{BufferFull, Reader, Writer};
use crate::config::{Config, Identity, PeerAuth};
use crate::crypto::{
    CIPHER_SUITES, CipherSuite, Hash, MAX_HASH_LEN, TrafficSecret, hkdf_expand_label, hkdf_extract,
};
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
// TLS cipher suite identifier (RFC 8446 §B.4). Signature schemes live in `auth`.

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

/// Server handshake encoding budget. ClientHello and ServerHello add space
/// for the larger key shares below.
const MSG_BUF: usize = 640;

// Maximum locally encoded Handshake-level server flight: EncryptedExtensions,
// CertificateRequest (13 + 2 bytes per scheme), Certificate, CertificateVerify,
// and Finished. The client flight is smaller. Includes handshake headers.
pub(crate) const AUTH_FLIGHT_BUF: usize =
    MSG_BUF + 13 + 2 * SCHEMES.len() + 16 + auth::MAX_SPKI_LEN + 8 + MAX_SIG_LEN + 4 + MAX_HASH_LEN;

// Local encoding budgets. Each extra group adds its ID to supported_groups (2),
// a KeyShareEntry group and length (2 + 2), and the share itself.
#[cfg(feature = "x25519")]
const EXTRA_X25519_OFFER_LEN: usize = 2 + 2 + 2 + 32;
#[cfg(not(feature = "x25519"))]
const EXTRA_X25519_OFFER_LEN: usize = 0;
#[cfg(feature = "x25519mlkem768")]
const EXTRA_HYBRID_OFFER_LEN: usize = 2 + 2 + 2 + HYBRID_CLIENT_SHARE_LEN;
#[cfg(not(feature = "x25519mlkem768"))]
const EXTRA_HYBRID_OFFER_LEN: usize = 0;
/// Largest ClientHello this endpoint encodes. MSG_BUF already covers the
/// P-256 share; it is unused room when `secp256r1` is disabled.
pub(crate) const CLIENT_HELLO_BUF: usize = MSG_BUF
    + EXTRA_X25519_OFFER_LEN
    + EXTRA_HYBRID_OFFER_LEN
    + if cfg!(feature = "secp384r1") {
        6 + 97
    } else {
        0
    }
    + if cfg!(feature = "secp256r1mlkem768") {
        6 + 1249
    } else {
        0
    }
    + if cfg!(feature = "secp384r1mlkem1024") {
        6 + 1665
    } else {
        0
    }
    + if cfg!(feature = "ml-kem-768") {
        6 + 1184
    } else {
        0
    }
    + if cfg!(feature = "ml-kem-1024") {
        6 + 1568
    } else {
        0
    }
    + 2 * CIPHER_SUITES.len()
    + 2 * SCHEMES.len();
// Largest enabled ServerHello share, plus framing (classical shares fit MSG_BUF).
pub(crate) const SERVER_HELLO_BUF: usize = if cfg!(feature = "secp384r1mlkem1024") {
    64 + 1665
} else if cfg!(feature = "ml-kem-1024") {
    64 + 1568
} else if cfg!(feature = "secp256r1mlkem768") {
    64 + 1153
} else if cfg!(feature = "x25519mlkem768") {
    64 + 1120
} else if cfg!(feature = "ml-kem-768") {
    64 + 1088
} else {
    MSG_BUF
};
/// HelloRetryRequest encoding budget.
pub(crate) const HELLO_RETRY_BUF: usize = 64;
const HANDSHAKE_HEADER_LEN: usize = 4; // HandshakeType + uint24 body length
const VERIFY_PADDING_LEN: usize = 64; // ASCII spaces mandated by RFC 8446 §4.4.3
// Both role-specific context strings have equal length. One zero byte
// separates that string from the negotiated transcript digest.
const VERIFY_INPUT_LEN: usize = VERIFY_PADDING_LEN + SERVER_VERIFY_CONTEXT.len() + 1 + MAX_HASH_LEN;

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

// Both hashes are needed until ServerHello selects a cipher suite. Once
// selected, only the negotiated hash is updated (including after HRR).
struct Transcript {
    sha256: Sha256,
    #[cfg(sha384)]
    sha384: Sha384,
}
impl Transcript {
    fn new() -> Self {
        Self {
            sha256: Sha256::new(),
            #[cfg(sha384)]
            sha384: Sha384::new(),
        }
    }
    fn update(&mut self, selected: Option<CipherSuite>, msg: &[u8]) {
        let wants = |hash| selected.is_none_or(|s| s.hash() == hash);
        if wants(Hash::Sha256) {
            self.sha256.update(msg);
        }
        #[cfg(sha384)]
        if wants(Hash::Sha384) {
            self.sha384.update(msg);
        }
    }
    fn hash(&self, suite: CipherSuite) -> TrafficSecret {
        match suite.hash() {
            Hash::Sha256 => TrafficSecret::from_slice(suite, &self.sha256.clone().finalize()),
            #[cfg(sha384)]
            Hash::Sha384 => TrafficSecret::from_slice(suite, &self.sha384.clone().finalize()),
        }
    }
}

pub struct Tls {
    is_client: bool,
    state: State,
    // Initialized at handshake start, discarded on completion or cleanup.
    // Handlers hash complete handshake messages including their four-byte headers.
    transcript: Option<Transcript>,
    suite: Option<CipherSuite>,
    ecdhe: [u8; 32],
    random: [u8; 32],
    hs_secret: TrafficSecret,
    c_hs: TrafficSecret,
    s_hs: TrafficSecret,
    master: TrafficSecret,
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
    // Set by a validated Certificate; CertificateVerify then proves possession.
    peer_key: Option<PeerKey>,
    peer_spki_sha256: Option<[u8; 32]>,
    peer_params: Option<TransportParams>,
    #[cfg(not(feature = "alloc"))]
    alpn: Vec<u8, MAX_ALPN_LEN, u8>,
    #[cfg(feature = "alloc")]
    alpn: Vec<u8>,
    pending_hs: Option<(TrafficSecret, TrafficSecret)>,
    pending_app: Option<(TrafficSecret, TrafficSecret)>,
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
        suite: None,
        ecdhe: [0; 32],
        random: [0; 32],
        hs_secret: TrafficSecret::EMPTY,
        c_hs: TrafficSecret::EMPTY,
        s_hs: TrafficSecret::EMPTY,
        master: TrafficSecret::EMPTY,
        client_auth: false,
        client_auth_no_sig: false,
        client_rpk_negotiated: false,
        hrr_group: 0,
        hrr_invariants: [0; 32],
        peer_key: None,
        peer_spki_sha256: None,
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
    /// SHA-256 of the peer's DER SubjectPublicKeyInfo, once the handshake
    /// has completed and the peer proved possession of the key.
    pub fn peer_spki_sha256(&self) -> Option<&[u8; 32]> {
        if self.is_complete() {
            self.peer_spki_sha256.as_ref()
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
    pub fn take_handshake_secrets(&mut self) -> Option<(TrafficSecret, TrafficSecret)> {
        let secrets = self.pending_hs;
        wipe_pending(&mut self.pending_hs);
        secrets
    }
    /// (read, write) 1-RTT secrets, once available.
    pub fn take_1rtt_secrets(&mut self) -> Option<(TrafficSecret, TrafficSecret)> {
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
        self.transcript
            .as_mut()
            .expect("transcript")
            .update(self.suite, msg);
    }
    // Finalize a snapshot so later messages continue the same running hash.
    fn transcript_hash(&self) -> TrafficSecret {
        self.transcript
            .as_ref()
            .expect("transcript")
            .hash(self.selected_suite())
    }

    fn selected_suite(&self) -> CipherSuite {
        self.suite.expect("cipher suite negotiated")
    }

    /// The negotiated TLS cipher suite, once ServerHello has been processed.
    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.suite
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
        self.transcript = Some(Transcript::new());
        // One share per enabled group, in preference order, so a server that
        // supports any of them can answer without HelloRetryRequest.
        // Encode one share at a time rather than keeping GROUPS.len() copies
        // of the largest KeyShare enum on the stack.
        let mut share_error = None;
        let mut buf = [0u8; CLIENT_HELLO_BUF];
        let mut w = Writer::new(&mut buf);
        (|| -> Result<(), BufferFull> {
            w.u8(hs::CLIENT_HELLO)?;
            w.vec24(|w| {
                w.u16(LEGACY_HELLO_VERSION)?;
                w.bytes(&self.random)?;
                w.u8(0)?; // QUIC disables TLS middlebox compatibility (RFC 9001 §8.4)
                w.vec16(|w| {
                    for &suite in CIPHER_SUITES {
                        w.u16(suite as u16)?;
                    }
                    Ok(())
                })?;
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
                            for &group in GROUPS {
                                w.u16(group)?;
                            }
                            Ok(())
                        })
                    })?;
                    w.u16(ext::SIGNATURE_ALGORITHMS)?;
                    w.vec16(|w| w.vec16(|w| write_schemes(w)))?;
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
                            for &group in GROUPS {
                                let share =
                                    KeyShare::client_offer(group, &self.ecdhe).map_err(|err| {
                                        share_error = Some(err);
                                        BufferFull
                                    })?;
                                share.write(w)?;
                            }
                            Ok(())
                        })
                    })?;
                    w.u16(ext::QUIC_TRANSPORT_PARAMETERS)?;
                    w.vec16(|w| w.bytes(local_tp))
                })
            })
        })()
        .map_err(|err| share_error.unwrap_or_else(|| full(err)))?;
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
        self.transcript = Some(Transcript::new());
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
                self.on_certificate_request(cfg, msg, body)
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
        let suite = CipherSuite::from_wire(r.u16().map_err(dec)?)
            .ok_or(illegal("tls: unoffered cipher suite"))?;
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
                    peer_pub = Some(KeyShare::parse(group, d.vec16().map_err(dec)?, false)?);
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
        let shared = KeyShare::client_agree(&peer_pub, &self.ecdhe);
        self.ecdhe.zeroize();
        let shared = shared?;
        self.suite = Some(suite);
        self.record_handshake(msg);
        self.derive_handshake(&shared);
        self.state = State::WaitEncryptedExtensions;
        Ok(())
    }

    /// RFC 8446 §7.1 binds handshake traffic secrets to the transcript through ServerHello.
    fn derive_handshake(&mut self, shared: &SharedSecret) {
        // With no PSK, the Early Secret uses zero input. The first "derived" step
        // mixes in ECDHE to produce the Handshake Secret (RFC 8446 §7.1).
        let suite = self.selected_suite();
        let empty_hash = suite.digest(&[]);
        let zero = TrafficSecret::zero(suite);
        let mut early = suite.extract(zero.as_slice(), zero.as_slice());
        let mut derived = early.derive(b"derived", empty_hash.as_slice());
        self.hs_secret = suite.extract(derived.as_slice(), shared.as_slice());
        early.zeroize();
        derived.zeroize();
        let th = self.transcript_hash();
        self.c_hs = self.hs_secret.derive(b"c hs traffic", th.as_slice());
        self.s_hs = self.hs_secret.derive(b"s hs traffic", th.as_slice());
        derived = self.hs_secret.derive(b"derived", empty_hash.as_slice());
        self.master = suite.extract(derived.as_slice(), zero.as_slice());
        derived.zeroize();
        self.hs_secret.zeroize();
        // TLS labels identify the sender. The connection consumes secrets in
        // local (read, write) order, so the client reads with the server secret.
        self.pending_hs = Some(if self.is_client {
            (self.s_hs, self.c_hs)
        } else {
            (self.c_hs, self.s_hs)
        });
    }

    /// Derive application secrets from the current transcript (must end at server Finished).
    fn derive_app(&mut self) {
        let th = self.transcript_hash();
        let mut c = self.master.derive(b"c ap traffic", th.as_slice());
        let mut s = self.master.derive(b"s ap traffic", th.as_slice());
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

    fn on_certificate_request(
        &mut self,
        cfg: &Config,
        msg: &[u8],
        body: &[u8],
    ) -> Result<(), TransportError> {
        let own_scheme = cfg.identity.map(Identity::scheme);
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
                    sig_ok |= Some(l.u16().map_err(dec)?) == own_scheme;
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
        // The exact DER prefix fixes the algorithm (and curve). Validate the key
        // before checking its pin. CertificateVerify later proves key possession.
        let key = PeerKey::from_spki(spki)?;
        let digest = auth::spki_sha256(spki);
        if let PeerAuth::Pinned(pins) = cfg.peer_auth
            && !pin_matches(pins, &digest)
        {
            return Err(TransportError::tls(
                alert::BAD_CERTIFICATE,
                "tls: peer key not trusted",
            ));
        }
        self.peer_key = Some(key);
        self.peer_spki_sha256 = Some(digest);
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
        let scheme = r.u16().map_err(dec)?;
        let sig = r.vec16().map_err(dec)?;
        if !r.is_empty() {
            return Err(illegal("tls: trailing signature data"));
        }
        // Only a state reached through a nonempty, validated Certificate can
        // dispatch CertificateVerify. That transition stores peer_key.
        let key = self.peer_key.as_ref().expect("peer key");
        // Each accepted key type has exactly one scheme, and every accepted
        // key type's scheme was offered (RFC 8446 §4.4.3).
        if scheme != key.scheme() {
            return Err(illegal("tls: unoffered signature scheme"));
        }
        let mut content = [0u8; VERIFY_INPUT_LEN];
        let n = signed_content(&mut content, context, self.transcript_hash().as_slice());
        // The signature covers the transcript through Certificate. Append this
        // CertificateVerify only after the signature check succeeds (RFC 8446 §4.4.3).
        key.verify(&content[..n], sig)?;
        self.record_handshake(msg);
        Ok(())
    }

    // RFC 8446 §4.4.4 authenticates the transcript preceding this Finished.
    fn verify_finished(&self, base: &TrafficSecret, body: &[u8]) -> Result<(), TransportError> {
        let mut expected = base.finished(self.transcript_hash().as_slice());
        let valid = crate::crypto::ct_eq(expected.as_slice(), body);
        expected.zeroize();
        if valid {
            Ok(())
        } else {
            Err(TransportError::tls(
                alert::DECRYPT_ERROR,
                "tls: Finished mismatch",
            ))
        }
    }

    fn write_finished(
        &mut self,
        mut base: TrafficSecret,
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        let mut vd = base.finished(self.transcript_hash().as_slice());
        base.zeroize();
        let len = vd.as_slice().len();
        let mut m = [0u8; HANDSHAKE_HEADER_LEN + MAX_HASH_LEN];
        m[0] = hs::FINISHED;
        m[3] = len as u8;
        m[HANDSHAKE_HEADER_LEN..HANDSHAKE_HEADER_LEN + len].copy_from_slice(vd.as_slice());
        vd.zeroize();
        self.emit(sink, Level::Handshake, &m[..HANDSHAKE_HEADER_LEN + len])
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
        // Header (4), empty context (1), list and entry lengths (3 each),
        // SPKI, and empty extensions (2).
        let mut buf = [0u8; 16 + auth::MAX_SPKI_LEN];
        let mut w = Writer::new(&mut buf);
        (|| -> Result<(), BufferFull> {
            w.u8(hs::CERTIFICATE)?;
            w.vec24(|w| {
                w.u8(0)?; // empty certificate_request_context for the main handshake
                w.vec24(|w| {
                    if let Some(id) = id {
                        w.vec24(|w| w.bytes(id.spki_der()))?;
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
        let n = signed_content(&mut content, context, self.transcript_hash().as_slice());
        let mut sig = [0u8; MAX_SIG_LEN];
        let sig_len = id.sign(&content[..n], &mut sig)?;
        // Two uint16 fields precede the signature: scheme and byte length.
        let mut buf = [0u8; HANDSHAKE_HEADER_LEN + 2 + 2 + MAX_SIG_LEN];
        let mut w = Writer::new(&mut buf);
        (|| -> Result<(), BufferFull> {
            w.u8(hs::CERTIFICATE_VERIFY)?;
            w.vec24(|w| {
                w.u16(id.scheme())?;
                w.vec16(|w| w.bytes(&sig[..sig_len]))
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
        suite: CipherSuite,
        group: u16,
        invariants: [u8; 32],
    },
    Accept {
        suite: CipherSuite,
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
            ClientHelloAction::Retry {
                suite,
                group,
                invariants,
            } => {
                self.suite = Some(suite);
                self.hrr_group = group;
                self.hrr_invariants = invariants;
                return self.send_hello_retry(msg, sink);
            }
            ClientHelloAction::Accept {
                suite,
                share,
                alpn,
                transport_params,
                request_client_auth,
            } => {
                self.suite = Some(suite);
                self.set_alpn(alpn)?;
                self.peer_params = Some(transport_params);
                (share, alpn, request_client_auth)
            }
        };
        self.record_handshake(msg);

        // For X25519MLKEM768 the reply share (a ciphertext) and the shared
        // secret come from one encapsulation, so agree before replying.
        let agreed = KeyShare::server_agree(&peer_share, &self.ecdhe);
        self.ecdhe.zeroize();
        let (reply, shared) = agreed?;
        // ServerHello goes out at Initial level. Recording it completes the
        // transcript needed to derive keys for the rest of the server flight.
        self.write_server_hello(&reply, sink)?;
        self.derive_handshake(&shared);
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
        let suite = self.selected_suite();
        let h1 = suite.digest(ch1);
        let mut t = Transcript::new();
        t.update(
            Some(suite),
            &[hs::MESSAGE_HASH, 0, 0, suite.hash_len() as u8],
        );
        t.update(Some(suite), h1.as_slice());
        self.transcript = Some(t);
        // Local retry buffer. The two extensions contain only the selected
        // version and group; the retry carries no ephemeral public key.
        let mut buf = [0u8; HELLO_RETRY_BUF];
        let mut w = Writer::new(&mut buf);
        (|| -> Result<(), BufferFull> {
            w.u8(hs::SERVER_HELLO)?;
            w.vec24(|w| {
                w.u16(LEGACY_HELLO_VERSION)?;
                w.bytes(&HRR_RANDOM)?;
                w.u8(0)?; // echo the empty QUIC legacy_session_id
                w.u16(self.selected_suite() as u16)?;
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
        let mut best_suite = CIPHER_SUITES.len();
        while !cipher_suites.is_empty() {
            let id = cipher_suites.u16().map_err(dec)?;
            if let Some(i) = CIPHER_SUITES[..best_suite]
                .iter()
                .position(|s| *s as u16 == id)
            {
                best_suite = i;
            }
        }
        let suite = CIPHER_SUITES
            .get(best_suite)
            .copied()
            .ok_or(TransportError::tls(
                alert::HANDSHAKE_FAILURE,
                "tls: no common cipher suite",
            ))?;
        if self.hrr_group != 0 && self.suite != Some(suite) {
            return Err(illegal("tls: cipher suite changed after HRR"));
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
        // The server signs with its one identity, so the client must accept
        // that identity's scheme.
        let own_scheme = cfg.identity.map(Identity::scheme);
        let mut supports_signature = false;
        let mut peer_share = None;
        // Indexed like GROUPS: listed in supported_groups, and a share was sent.
        let mut groups_offered = [false; GROUPS.len()];
        let mut shares_seen = [false; GROUPS.len()];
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
                        if let Some(i) = group_index(list.u16().map_err(dec)?) {
                            groups_offered[i] = true;
                        }
                    }
                }
                ext::SIGNATURE_ALGORITHMS => {
                    let mut list = Reader::new(extension.vec16().map_err(dec)?);
                    while !list.is_empty() {
                        supports_signature |= Some(list.u16().map_err(dec)?) == own_scheme;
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
                        let Some(i) = group_index(group) else {
                            continue;
                        };
                        if shares_seen[i] {
                            return Err(illegal("tls: duplicate key share"));
                        }
                        shares_seen[i] = true;
                        let share = KeyShare::parse(group, key, true)?;
                        // Prefer the strongest available share in local group order.
                        if peer_share.as_ref().is_none_or(|kept: &KeyShare| {
                            i < group_index(kept.group()).expect("enabled group")
                        }) {
                            peer_share = Some(share);
                        }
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
        if shares_seen
            .iter()
            .zip(groups_offered)
            .any(|(&s, o)| s && !o)
        {
            return Err(illegal("tls: key share not in supported_groups"));
        }
        if !supports_tls13 {
            return Err(TransportError::tls(
                alert::PROTOCOL_VERSION,
                "tls: client lacks TLS 1.3",
            ));
        }
        if !supports_signature {
            return Err(TransportError::tls(
                alert::HANDSHAKE_FAILURE,
                "tls: no common suite/signature",
            ));
        }
        // Strict local preference: if the strongest mutually supported group
        // has no share yet, request it rather than silently accepting a weaker one.
        let preferred_group = GROUPS
            .iter()
            .zip(groups_offered)
            .find_map(|(&group, offered)| offered.then_some(group));
        let peer_share = match peer_share {
            Some(key) if Some(key.group()) == preferred_group => {
                if self.hrr_group != 0 && self.hrr_group != key.group() {
                    return Err(illegal("tls: wrong share after HelloRetryRequest"));
                }
                key
            }
            _ if self.hrr_group != 0 => {
                return Err(illegal("tls: wrong share after HelloRetryRequest"));
            }
            _ => {
                let Some(group) = preferred_group else {
                    return Err(TransportError::tls(
                        alert::HANDSHAKE_FAILURE,
                        "tls: no common key exchange group",
                    ));
                };
                if !offered_psk {
                    return Ok(ClientHelloAction::Retry {
                        suite,
                        group,
                        invariants: digest,
                    });
                }
                // A mutual group exists, but HRR is unavailable with a PSK offer.
                return Err(TransportError::tls(
                    alert::HANDSHAKE_FAILURE,
                    "tls: no usable preferred key exchange group",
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
            suite,
            share: peer_share,
            alpn,
            transport_params,
            request_client_auth: want_client_auth,
        })
    }

    fn write_server_hello(
        &mut self,
        public: &KeyShare,
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        let mut buf = [0u8; SERVER_HELLO_BUF];
        let mut w = Writer::new(&mut buf);
        (|| -> Result<(), BufferFull> {
            w.u8(hs::SERVER_HELLO)?;
            w.vec24(|w| {
                w.u16(LEGACY_HELLO_VERSION)?;
                w.bytes(&self.random)?;
                w.u8(0)?; // echo the empty QUIC legacy_session_id
                w.u16(self.selected_suite() as u16)?;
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
                    w.vec16(|w| w.vec16(|w| write_schemes(w)))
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
// X25519 uses the Montgomery ladder described in RFC 7748 §5. X25519MLKEM768
// follows RFC 10024 §4: both key shares and the shared
// secret put the ML-KEM-768 part first, then the X25519 part.
// The two NIST curve hybrids put ECDHE first instead.

#[cfg(feature = "secp256r1")]
const SECP256R1: u16 = 0x0017;
#[cfg(feature = "secp384r1")]
const SECP384R1: u16 = 0x0018;
#[cfg(feature = "x25519")]
const X25519: u16 = 0x001d;
#[cfg(feature = "x25519mlkem768")]
const X25519MLKEM768: u16 = 0x11ec;
#[cfg(feature = "secp256r1mlkem768")]
const SECP256R1MLKEM768: u16 = 0x11eb;
#[cfg(feature = "secp384r1mlkem1024")]
const SECP384R1MLKEM1024: u16 = 0x11ed;
#[cfg(feature = "ml-kem-768")]
const MLKEM768: u16 = 0x0201;
#[cfg(feature = "ml-kem-1024")]
const MLKEM1024: u16 = 0x0202;

/// Enabled groups in local preference order. A client offers a share for
/// each; a server asks for the first mutual one in HelloRetryRequest.
const GROUPS: &[u16] = &[
    #[cfg(feature = "secp384r1mlkem1024")]
    SECP384R1MLKEM1024,
    #[cfg(feature = "x25519mlkem768")]
    X25519MLKEM768,
    #[cfg(feature = "secp256r1mlkem768")]
    SECP256R1MLKEM768,
    #[cfg(feature = "ml-kem-1024")]
    MLKEM1024,
    #[cfg(feature = "ml-kem-768")]
    MLKEM768,
    #[cfg(feature = "secp384r1")]
    SECP384R1,
    #[cfg(feature = "x25519")]
    X25519,
    #[cfg(feature = "secp256r1")]
    SECP256R1,
];

fn group_index(group: u16) -> Option<usize> {
    GROUPS.iter().position(|&g| g == group)
}

#[cfg(feature = "x25519mlkem768")]
const MLKEM768_EK_LEN: usize = 1184;
#[cfg(feature = "x25519mlkem768")]
const MLKEM768_CT_LEN: usize = 1088;
#[cfg(feature = "x25519mlkem768")]
const HYBRID_CLIENT_SHARE_LEN: usize = MLKEM768_EK_LEN + 32;
#[cfg(feature = "x25519mlkem768")]
const HYBRID_SERVER_SHARE_LEN: usize = MLKEM768_CT_LEN + 32;

// Shares are public values and need no zeroization. KEM groups have
// distinct offer and reply variants even when their lengths coincide.
#[allow(clippy::large_enum_variant)]
enum KeyShare {
    #[cfg(feature = "secp384r1mlkem1024")]
    P384HybridOffer([u8; 1665]),
    #[cfg(feature = "secp384r1mlkem1024")]
    P384HybridReply([u8; 1665]),
    #[cfg(feature = "secp256r1mlkem768")]
    P256HybridOffer([u8; 1249]),
    #[cfg(feature = "secp256r1mlkem768")]
    P256HybridReply([u8; 1153]),
    /// ClientHello: ML-KEM-768 encapsulation key, then X25519 public key.
    #[cfg(feature = "x25519mlkem768")]
    HybridOffer([u8; HYBRID_CLIENT_SHARE_LEN]),
    /// ServerHello: ML-KEM-768 ciphertext, then X25519 public key.
    #[cfg(feature = "x25519mlkem768")]
    HybridReply([u8; HYBRID_SERVER_SHARE_LEN]),
    #[cfg(feature = "ml-kem-768")]
    MlKem768Offer([u8; 1184]),
    #[cfg(feature = "ml-kem-768")]
    MlKem768Reply([u8; 1088]),
    #[cfg(feature = "ml-kem-1024")]
    MlKem1024Offer([u8; 1568]),
    #[cfg(feature = "ml-kem-1024")]
    MlKem1024Reply([u8; 1568]),
    #[cfg(feature = "x25519")]
    X25519([u8; 32]),
    #[cfg(feature = "secp256r1")]
    P256([u8; 65]),
    #[cfg(feature = "secp384r1")]
    P384([u8; 97]),
}

// Key schedule input: 32 bytes for X25519, P-256 or standalone ML-KEM,
// 48 bytes for P-384,
// 64 bytes for the 768 hybrids, 80 bytes for P-384/ML-KEM-1024.
const SHARED_SECRET_LEN: usize = if cfg!(feature = "secp384r1mlkem1024") {
    80
} else {
    64
};

struct SharedSecret {
    buf: [u8; SHARED_SECRET_LEN],
    len: usize,
}

impl SharedSecret {
    const EMPTY: Self = Self {
        buf: [0; SHARED_SECRET_LEN],
        len: 0,
    };

    /// Append `part`, then wipe the caller's copy.
    fn push(&mut self, part: &mut [u8]) {
        self.buf[self.len..self.len + part.len()].copy_from_slice(part);
        self.len += part.len();
        part.zeroize();
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl KeyShare {
    fn group(&self) -> u16 {
        match self {
            #[cfg(feature = "secp384r1mlkem1024")]
            Self::P384HybridOffer(_) | Self::P384HybridReply(_) => SECP384R1MLKEM1024,
            #[cfg(feature = "secp256r1mlkem768")]
            Self::P256HybridOffer(_) | Self::P256HybridReply(_) => SECP256R1MLKEM768,
            #[cfg(feature = "x25519mlkem768")]
            Self::HybridOffer(_) | Self::HybridReply(_) => X25519MLKEM768,
            #[cfg(feature = "ml-kem-768")]
            Self::MlKem768Offer(_) | Self::MlKem768Reply(_) => MLKEM768,
            #[cfg(feature = "ml-kem-1024")]
            Self::MlKem1024Offer(_) | Self::MlKem1024Reply(_) => MLKEM1024,
            #[cfg(feature = "x25519")]
            Self::X25519(_) => X25519,
            #[cfg(feature = "secp256r1")]
            Self::P256(_) => SECP256R1,
            #[cfg(feature = "secp384r1")]
            Self::P384(_) => SECP384R1,
        }
    }

    /// Parse a peer's share. `from_client` selects the KEM share layout.
    fn parse(group: u16, bytes: &[u8], from_client: bool) -> Result<Self, TransportError> {
        #[cfg(not(mlkem))]
        let _ = from_client;
        match group {
            #[cfg(feature = "secp256r1mlkem768")]
            SECP256R1MLKEM768 if from_client => bytes
                .try_into()
                .map(Self::P256HybridOffer)
                .map_err(|_| illegal("tls: bad SECP256R1MLKEM768 share")),
            #[cfg(feature = "secp256r1mlkem768")]
            SECP256R1MLKEM768 => bytes
                .try_into()
                .map(Self::P256HybridReply)
                .map_err(|_| illegal("tls: bad SECP256R1MLKEM768 share")),
            #[cfg(feature = "secp384r1mlkem1024")]
            SECP384R1MLKEM1024 if from_client => bytes
                .try_into()
                .map(Self::P384HybridOffer)
                .map_err(|_| illegal("tls: bad SECP384R1MLKEM1024 share")),
            #[cfg(feature = "secp384r1mlkem1024")]
            SECP384R1MLKEM1024 => bytes
                .try_into()
                .map(Self::P384HybridReply)
                .map_err(|_| illegal("tls: bad SECP384R1MLKEM1024 share")),
            // RFC 10024 §4.2: a wrong length is illegal_parameter.
            #[cfg(feature = "x25519mlkem768")]
            X25519MLKEM768 if from_client => bytes
                .try_into()
                .map(Self::HybridOffer)
                .map_err(|_| illegal("tls: bad X25519MLKEM768 share")),
            #[cfg(feature = "x25519mlkem768")]
            X25519MLKEM768 => bytes
                .try_into()
                .map(Self::HybridReply)
                .map_err(|_| illegal("tls: bad X25519MLKEM768 share")),
            #[cfg(feature = "ml-kem-768")]
            MLKEM768 if from_client => bytes
                .try_into()
                .map(Self::MlKem768Offer)
                .map_err(|_| illegal("tls: bad MLKEM768 share")),
            #[cfg(feature = "ml-kem-768")]
            MLKEM768 => bytes
                .try_into()
                .map(Self::MlKem768Reply)
                .map_err(|_| illegal("tls: bad MLKEM768 share")),
            #[cfg(feature = "ml-kem-1024")]
            MLKEM1024 if from_client => bytes
                .try_into()
                .map(Self::MlKem1024Offer)
                .map_err(|_| illegal("tls: bad MLKEM1024 share")),
            #[cfg(feature = "ml-kem-1024")]
            MLKEM1024 => bytes
                .try_into()
                .map(Self::MlKem1024Reply)
                .map_err(|_| illegal("tls: bad MLKEM1024 share")),
            #[cfg(feature = "x25519")]
            X25519 => bytes
                .try_into()
                .map(Self::X25519)
                .map_err(|_| illegal("tls: bad X25519 share")),
            #[cfg(feature = "secp256r1")]
            SECP256R1 => bytes
                .try_into()
                .map(Self::P256)
                .map_err(|_| illegal("tls: bad P-256 share")),
            #[cfg(feature = "secp384r1")]
            SECP384R1 => bytes
                .try_into()
                .map(Self::P384)
                .map_err(|_| illegal("tls: bad P-384 share")),
            _ => Err(illegal("tls: unoffered group")),
        }
    }

    /// Client: our public share for `group`, derived from the ephemeral seed.
    fn client_offer(group: u16, seed: &[u8; 32]) -> Result<Self, TransportError> {
        match group {
            #[cfg(feature = "secp384r1mlkem1024")]
            SECP384R1MLKEM1024 => hybrid_p384::offer(seed).map(Self::P384HybridOffer),
            #[cfg(feature = "secp256r1mlkem768")]
            SECP256R1MLKEM768 => hybrid_p256::offer(seed).map(Self::P256HybridOffer),
            #[cfg(feature = "x25519mlkem768")]
            X25519MLKEM768 => Ok(Self::HybridOffer(hybrid::offer(seed))),
            #[cfg(feature = "ml-kem-768")]
            MLKEM768 => Ok(Self::MlKem768Offer(standalone768::offer(seed))),
            #[cfg(feature = "ml-kem-1024")]
            MLKEM1024 => Ok(Self::MlKem1024Offer(standalone1024::offer(seed))),
            #[cfg(feature = "x25519")]
            X25519 => Ok(Self::X25519(x25519_base(&x25519_scalar(seed)))),
            #[cfg(feature = "secp256r1")]
            SECP256R1 => p256_public(seed).map(Self::P256),
            #[cfg(feature = "secp384r1")]
            SECP384R1 => p384_public(seed).map(Self::P384),
            _ => Err(TransportError::internal("tls: unknown local group")),
        }
    }

    /// Client: combine the server's share with our ephemeral seed.
    fn client_agree(server_share: &Self, seed: &[u8; 32]) -> Result<SharedSecret, TransportError> {
        let mut shared = SharedSecret::EMPTY;
        match server_share {
            #[cfg(feature = "secp384r1mlkem1024")]
            Self::P384HybridReply(reply) => hybrid_p384::client_agree(seed, reply, &mut shared)?,
            #[cfg(feature = "secp384r1mlkem1024")]
            Self::P384HybridOffer(_) => return Err(TransportError::internal("tls: hybrid layout")),
            #[cfg(feature = "secp256r1mlkem768")]
            Self::P256HybridReply(reply) => hybrid_p256::client_agree(seed, reply, &mut shared)?,
            #[cfg(feature = "secp256r1mlkem768")]
            Self::P256HybridOffer(_) => return Err(TransportError::internal("tls: hybrid layout")),
            #[cfg(feature = "x25519mlkem768")]
            Self::HybridReply(reply) => hybrid::client_agree(seed, reply, &mut shared)?,
            #[cfg(feature = "x25519mlkem768")]
            Self::HybridOffer(_) => return Err(TransportError::internal("tls: hybrid layout")),
            #[cfg(feature = "ml-kem-768")]
            Self::MlKem768Reply(reply) => standalone768::client_agree(seed, reply, &mut shared),
            #[cfg(feature = "ml-kem-768")]
            Self::MlKem768Offer(_) => return Err(TransportError::internal("tls: ML-KEM layout")),
            #[cfg(feature = "ml-kem-1024")]
            Self::MlKem1024Reply(reply) => standalone1024::client_agree(seed, reply, &mut shared),
            #[cfg(feature = "ml-kem-1024")]
            Self::MlKem1024Offer(_) => return Err(TransportError::internal("tls: ML-KEM layout")),
            #[cfg(feature = "x25519")]
            Self::X25519(peer) => shared.push(&mut x25519_shared(&x25519_scalar(seed), peer)?),
            #[cfg(feature = "secp256r1")]
            Self::P256(peer) => shared.push(&mut p256_shared(seed, peer)?),
            #[cfg(feature = "secp384r1")]
            Self::P384(peer) => p384_agree(&p384_scalar(seed)?, peer, &mut shared)?,
        }
        Ok(shared)
    }

    /// Server: our reply share and the shared secret for the client's share.
    fn server_agree(
        client_share: &Self,
        seed: &[u8; 32],
    ) -> Result<(Self, SharedSecret), TransportError> {
        let mut shared = SharedSecret::EMPTY;
        let reply = match client_share {
            #[cfg(feature = "secp384r1mlkem1024")]
            Self::P384HybridOffer(offer) => {
                Self::P384HybridReply(hybrid_p384::server_agree(seed, offer, &mut shared)?)
            }
            #[cfg(feature = "secp384r1mlkem1024")]
            Self::P384HybridReply(_) => return Err(TransportError::internal("tls: hybrid layout")),
            #[cfg(feature = "secp256r1mlkem768")]
            Self::P256HybridOffer(offer) => {
                Self::P256HybridReply(hybrid_p256::server_agree(seed, offer, &mut shared)?)
            }
            #[cfg(feature = "secp256r1mlkem768")]
            Self::P256HybridReply(_) => return Err(TransportError::internal("tls: hybrid layout")),
            #[cfg(feature = "x25519mlkem768")]
            Self::HybridOffer(offer) => {
                Self::HybridReply(hybrid::server_agree(seed, offer, &mut shared)?)
            }
            #[cfg(feature = "x25519mlkem768")]
            Self::HybridReply(_) => return Err(TransportError::internal("tls: hybrid layout")),
            #[cfg(feature = "ml-kem-768")]
            Self::MlKem768Offer(offer) => {
                Self::MlKem768Reply(standalone768::server_agree(seed, offer, &mut shared)?)
            }
            #[cfg(feature = "ml-kem-768")]
            Self::MlKem768Reply(_) => return Err(TransportError::internal("tls: ML-KEM layout")),
            #[cfg(feature = "ml-kem-1024")]
            Self::MlKem1024Offer(offer) => {
                Self::MlKem1024Reply(standalone1024::server_agree(seed, offer, &mut shared)?)
            }
            #[cfg(feature = "ml-kem-1024")]
            Self::MlKem1024Reply(_) => return Err(TransportError::internal("tls: ML-KEM layout")),
            #[cfg(feature = "x25519")]
            Self::X25519(peer) => {
                let scalar = x25519_scalar(seed);
                shared.push(&mut x25519_shared(&scalar, peer)?);
                Self::X25519(x25519_base(&scalar))
            }
            #[cfg(feature = "secp256r1")]
            Self::P256(peer) => {
                shared.push(&mut p256_shared(seed, peer)?);
                Self::P256(p256_public(seed)?)
            }
            #[cfg(feature = "secp384r1")]
            Self::P384(peer) => {
                let sk = p384_scalar(seed)?;
                p384_agree(&sk, peer, &mut shared)?;
                Self::P384(p384_point(&sk))
            }
        };
        Ok((reply, shared))
    }

    fn write(&self, w: &mut Writer<'_>) -> Result<(), BufferFull> {
        let bytes: &[u8] = match self {
            #[cfg(feature = "secp384r1mlkem1024")]
            Self::P384HybridOffer(k) => k,
            #[cfg(feature = "secp384r1mlkem1024")]
            Self::P384HybridReply(k) => k,
            #[cfg(feature = "secp256r1mlkem768")]
            Self::P256HybridOffer(k) => k,
            #[cfg(feature = "secp256r1mlkem768")]
            Self::P256HybridReply(k) => k,
            #[cfg(feature = "x25519mlkem768")]
            Self::HybridOffer(k) => k,
            #[cfg(feature = "x25519mlkem768")]
            Self::HybridReply(k) => k,
            #[cfg(feature = "ml-kem-768")]
            Self::MlKem768Offer(k) => k,
            #[cfg(feature = "ml-kem-768")]
            Self::MlKem768Reply(k) => k,
            #[cfg(feature = "ml-kem-1024")]
            Self::MlKem1024Offer(k) => k,
            #[cfg(feature = "ml-kem-1024")]
            Self::MlKem1024Reply(k) => k,
            #[cfg(feature = "x25519")]
            Self::X25519(k) => k,
            #[cfg(feature = "secp256r1")]
            Self::P256(k) => k,
            #[cfg(feature = "secp384r1")]
            Self::P384(k) => k,
        };
        w.u16(self.group())?;
        w.vec16(|w| w.bytes(bytes))
    }
}

// Standalone ML-KEM, draft-ietf-tls-mlkem-11 §§4.2–4.3. Re-expand the
// decapsulation key from the per-handshake seed as in the hybrid group.
// Independent HKDF domains prevent reuse of keygen/encapsulation randomness
// between parameter sets, roles and the hybrid group. The caller must supply
// a fresh, cryptographically secure seed for each handshake.
#[cfg(any(pure_mlkem, nist_hybrid))]
macro_rules! standalone_mlkem {
    ($module:ident, $kem:ident, $domain:literal, $ek_len:literal, $ct_len:literal) => {
        mod $module {
            use super::*;
            use ml_kem::{B32, Decapsulate, Key, KeyExport, Seed, $kem};

            fn decapsulation_key(seed: &[u8; 32]) -> $kem::DecapsulationKey {
                let prk = Zeroizing::new(hkdf_extract($domain, seed));
                let mut key_seed = Zeroizing::new([0u8; 64]);
                hkdf_expand_label(&*prk, b"mlkem keygen", &[], &mut *key_seed);
                $kem::DecapsulationKey::from_seed(Seed::from(*key_seed))
            }

            pub(super) fn offer(seed: &[u8; 32]) -> [u8; $ek_len] {
                let mut out = [0; $ek_len];
                out.copy_from_slice(&decapsulation_key(seed).encapsulation_key().to_bytes());
                out
            }

            pub(super) fn client_agree(
                seed: &[u8; 32],
                reply: &[u8; $ct_len],
                shared: &mut SharedSecret,
            ) {
                let ct = $kem::Ciphertext::try_from(reply.as_slice()).unwrap();
                // FIPS 203 implicit rejection returns a replacement secret for
                // malformed same-length ciphertexts; TLS authentication fails.
                let mut k = decapsulation_key(seed).decapsulate(&ct);
                shared.push(&mut k);
            }

            pub(super) fn server_agree(
                seed: &[u8; 32],
                offer: &[u8; $ek_len],
                shared: &mut SharedSecret,
            ) -> Result<[u8; $ct_len], TransportError> {
                let ek = Key::<$kem::EncapsulationKey>::try_from(offer.as_slice()).unwrap();
                // FIPS 203 §7.2 requires rejecting noncanonical public keys.
                let ek = $kem::EncapsulationKey::new(&ek)
                    .map_err(|_| illegal("tls: invalid ML-KEM encapsulation key"))?;
                let prk = Zeroizing::new(hkdf_extract($domain, seed));
                let mut randomness = Zeroizing::new([0u8; 32]);
                hkdf_expand_label(&*prk, b"mlkem encaps", &[], &mut *randomness);
                let (ct, mut k) = ek.encapsulate_deterministic(&B32::from(*randomness));
                shared.push(&mut k);
                let mut out = [0; $ct_len];
                out.copy_from_slice(&ct);
                Ok(out)
            }
        }
    };
}

#[cfg(feature = "ml-kem-768")]
standalone_mlkem!(
    standalone768,
    ml_kem_768,
    b"mquic MLKEM768 ephemeral key v1",
    1184,
    1088
);
#[cfg(feature = "ml-kem-1024")]
standalone_mlkem!(
    standalone1024,
    ml_kem_1024,
    b"mquic MLKEM1024 ephemeral key v1",
    1568,
    1568
);

// RFC 10024 §§4.1–4.3: NIST curve hybrids encode ECDHE first, followed
// by ML-KEM, in both shares and the key-schedule input. Each group uses its
// own KEM and ECDHE derivation domains; no cross-group key reuse.
#[cfg(feature = "secp256r1mlkem768")]
standalone_mlkem!(
    hybrid_p256_kem,
    ml_kem_768,
    b"mquic SecP256r1MLKEM768 KEM v1",
    1184,
    1088
);
#[cfg(feature = "secp384r1mlkem1024")]
standalone_mlkem!(
    hybrid_p384_kem,
    ml_kem_1024,
    b"mquic SecP384r1MLKEM1024 KEM v1",
    1568,
    1568
);

#[cfg(nist_hybrid)]
macro_rules! nist_hybrid {
    ($module:ident, $curve:ident, $kem:ident, $domain:literal,
        $scalar_len:literal, $point_len:literal, $ek_len:literal, $ct_len:literal) => {
        mod $module {
            use super::*;
            use $curve::elliptic_curve::sec1::ToSec1Point;

            const OFFER_LEN: usize = $point_len + $ek_len;
            const REPLY_LEN: usize = $point_len + $ct_len;

            // Rejection sampling from an independent HKDF stream, not reduction
            // modulo the curve order. A bound prevents an unbounded loop.
            fn scalar(seed: &[u8; 32]) -> Result<$curve::SecretKey, TransportError> {
                let prk = Zeroizing::new(hkdf_extract($domain, seed));
                let mut candidate = Zeroizing::new([0u8; $scalar_len]);
                for counter in 0u8..16 {
                    hkdf_expand_label(&*prk, b"ecdhe scalar", &[counter], &mut *candidate);
                    if let Ok(sk) = $curve::SecretKey::from_slice(&*candidate) {
                        return Ok(sk);
                    }
                }
                Err(TransportError::internal("tls: invalid hybrid ECDHE scalar"))
            }

            fn ecdhe(
                sk: &$curve::SecretKey,
                peer: &[u8],
                shared: &mut SharedSecret,
            ) -> Result<(), TransportError> {
                if peer.len() != $point_len || peer[0] != 4 {
                    return Err(illegal("tls: hybrid ECDHE share not uncompressed"));
                }
                let pk = $curve::PublicKey::from_sec1_bytes(peer)
                    .map_err(|_| illegal("tls: hybrid ECDHE share not on curve"))?;
                let ss = $curve::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
                let mut part = Zeroizing::new([0u8; $scalar_len]);
                part.copy_from_slice(ss.raw_secret_bytes());
                shared.push(&mut *part);
                Ok(())
            }

            pub(super) fn offer(seed: &[u8; 32]) -> Result<[u8; OFFER_LEN], TransportError> {
                let sk = scalar(seed)?;
                let mut out = [0; OFFER_LEN];
                out[..$point_len].copy_from_slice(sk.public_key().to_sec1_point(false).as_bytes());
                out[$point_len..].copy_from_slice(&$kem::offer(seed));
                Ok(out)
            }

            pub(super) fn client_agree(
                seed: &[u8; 32],
                reply: &[u8; REPLY_LEN],
                shared: &mut SharedSecret,
            ) -> Result<(), TransportError> {
                let sk = scalar(seed)?;
                let (point, ct) = reply.split_at($point_len);
                ecdhe(&sk, point, shared)?;
                $kem::client_agree(seed, ct.try_into().unwrap(), shared);
                Ok(())
            }

            pub(super) fn server_agree(
                seed: &[u8; 32],
                offer: &[u8; OFFER_LEN],
                shared: &mut SharedSecret,
            ) -> Result<[u8; REPLY_LEN], TransportError> {
                let sk = scalar(seed)?;
                let (point, ek) = offer.split_at($point_len);
                ecdhe(&sk, point, shared)?;
                let ct = $kem::server_agree(seed, ek.try_into().unwrap(), shared)?;
                let mut out = [0; REPLY_LEN];
                out[..$point_len].copy_from_slice(sk.public_key().to_sec1_point(false).as_bytes());
                out[$point_len..].copy_from_slice(&ct);
                Ok(out)
            }
        }
    };
}

#[cfg(feature = "secp256r1mlkem768")]
nist_hybrid!(
    hybrid_p256,
    p256,
    hybrid_p256_kem,
    b"mquic SecP256r1MLKEM768 ECDHE v1",
    32,
    65,
    1184,
    1088
);
#[cfg(feature = "secp384r1mlkem1024")]
nist_hybrid!(
    hybrid_p384,
    p384,
    hybrid_p384_kem,
    b"mquic SecP384r1MLKEM1024 ECDHE v1",
    48,
    97,
    1568,
    1568
);

/// X25519MLKEM768 (RFC 10024). The client keeps only the
/// 32-byte seed between ClientHello and ServerHello and re-expands the
/// ML-KEM decapsulation key from it, rather than holding a 2400-byte key.
#[cfg(feature = "x25519mlkem768")]
mod hybrid {
    use super::*;
    use ml_kem::{B32, Decapsulate, Key, KeyExport, Seed, ml_kem_768};

    /// Ephemeral secrets for one handshake, all derived from the seed.
    struct Ephemeral {
        mlkem_seed: Zeroizing<[u8; 64]>,
        encaps: Zeroizing<[u8; 32]>,
        x25519: Zeroizing<[u8; 32]>,
    }

    fn ephemeral(seed: &[u8; 32]) -> Ephemeral {
        // Local labels: peers receive only public values, never these inputs.
        // The X25519 scalar is independent of the plain X25519 group's scalar.
        let prk = Zeroizing::new(hkdf_extract(b"mquic X25519MLKEM768 ephemeral key v1", seed));
        let mut e = Ephemeral {
            mlkem_seed: Zeroizing::new([0; 64]),
            encaps: Zeroizing::new([0; 32]),
            x25519: Zeroizing::new([0; 32]),
        };
        hkdf_expand_label(&*prk, b"mlkem keygen", &[], &mut *e.mlkem_seed);
        hkdf_expand_label(&*prk, b"mlkem encaps", &[], &mut *e.encaps);
        hkdf_expand_label(&*prk, b"x25519", &[], &mut *e.x25519);
        e
    }

    // FIPS 203 ML-KEM.KeyGen_internal from the 64-byte (d, z) seed.
    fn decapsulation_key(e: &Ephemeral) -> ml_kem_768::DecapsulationKey {
        ml_kem_768::DecapsulationKey::from_seed(Seed::from(*e.mlkem_seed))
    }

    pub(super) fn offer(seed: &[u8; 32]) -> [u8; HYBRID_CLIENT_SHARE_LEN] {
        let e = ephemeral(seed);
        let dk = decapsulation_key(&e);
        let mut out = [0u8; HYBRID_CLIENT_SHARE_LEN];
        out[..MLKEM768_EK_LEN].copy_from_slice(&dk.encapsulation_key().to_bytes());
        out[MLKEM768_EK_LEN..].copy_from_slice(&x25519_base(&e.x25519));
        out
    }

    pub(super) fn client_agree(
        seed: &[u8; 32],
        reply: &[u8; HYBRID_SERVER_SHARE_LEN],
        shared: &mut SharedSecret,
    ) -> Result<(), TransportError> {
        let e = ephemeral(seed);
        let (ct, x_peer) = reply.split_at(MLKEM768_CT_LEN);
        let mut x_shared = x25519_shared(&e.x25519, x_peer.try_into().unwrap())?;
        let ct = ml_kem_768::Ciphertext::try_from(ct).unwrap();
        // Decapsulation cannot fail: an invalid ciphertext yields the
        // implicit-rejection key, and the Finished check then fails.
        let mut k = decapsulation_key(&e).decapsulate(&ct);
        shared.push(&mut k);
        shared.push(&mut x_shared);
        Ok(())
    }

    pub(super) fn server_agree(
        seed: &[u8; 32],
        offer: &[u8; HYBRID_CLIENT_SHARE_LEN],
        shared: &mut SharedSecret,
    ) -> Result<[u8; HYBRID_SERVER_SHARE_LEN], TransportError> {
        let e = ephemeral(seed);
        let (ek, x_peer) = offer.split_at(MLKEM768_EK_LEN);
        let mut x_shared = x25519_shared(&e.x25519, x_peer.try_into().unwrap())?;
        let ek = Key::<ml_kem_768::EncapsulationKey>::try_from(ek).unwrap();
        // FIPS 203 §7.2 encapsulation key check; failure is illegal_parameter
        // (draft-ietf-tls-ecdhe-mlkem §4.2).
        let ek = ml_kem_768::EncapsulationKey::new(&ek)
            .map_err(|_| illegal("tls: invalid ML-KEM-768 encapsulation key"))?;
        let (ct, mut k) = ek.encapsulate_deterministic(&B32::from(*e.encaps));
        shared.push(&mut k);
        shared.push(&mut x_shared);
        let mut out = [0u8; HYBRID_SERVER_SHARE_LEN];
        out[..MLKEM768_CT_LEN].copy_from_slice(&ct);
        out[MLKEM768_CT_LEN..].copy_from_slice(&x25519_base(&e.x25519));
        Ok(out)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::types::code::CRYPTO_ERROR;

        const ILLEGAL: u64 = CRYPTO_ERROR + alert::ILLEGAL_PARAMETER as u64;

        fn offer_bytes(seed: &[u8; 32]) -> [u8; HYBRID_CLIENT_SHARE_LEN] {
            match KeyShare::client_offer(X25519MLKEM768, seed).unwrap() {
                KeyShare::HybridOffer(bytes) => bytes,
                _ => panic!("wrong share layout"),
            }
        }

        fn reply_bytes(
            offer: &[u8; HYBRID_CLIENT_SHARE_LEN],
            seed: &[u8; 32],
        ) -> ([u8; HYBRID_SERVER_SHARE_LEN], SharedSecret) {
            let share = KeyShare::parse(X25519MLKEM768, offer, true).unwrap();
            match KeyShare::server_agree(&share, seed).ok().unwrap() {
                (KeyShare::HybridReply(bytes), shared) => (bytes, shared),
                _ => panic!("wrong share layout"),
            }
        }

        fn client_secret(
            reply: &[u8; HYBRID_SERVER_SHARE_LEN],
            seed: &[u8; 32],
        ) -> Result<SharedSecret, TransportError> {
            let share = KeyShare::parse(X25519MLKEM768, reply, false).unwrap();
            KeyShare::client_agree(&share, seed)
        }

        #[test]
        fn shares_and_secret_follow_draft_layout() {
            let (client_seed, server_seed) = ([1u8; 32], [2u8; 32]);
            let offer = offer_bytes(&client_seed);
            let (reply, server_secret) = reply_bytes(&offer, &server_seed);
            let client_secret = client_secret(&reply, &client_seed).ok().unwrap();
            assert_eq!(client_secret.as_slice(), server_secret.as_slice());
            assert_eq!(client_secret.as_slice().len(), 64);

            // Recompute each part independently: ML-KEM first, then X25519,
            // in both key shares and in the shared secret.
            let client = ephemeral(&client_seed);
            let server = ephemeral(&server_seed);
            let dk = decapsulation_key(&client);
            assert_eq!(
                offer[..MLKEM768_EK_LEN],
                *dk.encapsulation_key().to_bytes().as_slice()
            );
            assert_eq!(offer[MLKEM768_EK_LEN..], x25519_base(&client.x25519));
            assert_eq!(reply[MLKEM768_CT_LEN..], x25519_base(&server.x25519));
            let ct = ml_kem_768::Ciphertext::try_from(&reply[..MLKEM768_CT_LEN]).unwrap();
            assert_eq!(
                client_secret.as_slice()[..32],
                *dk.decapsulate(&ct).as_slice()
            );
            let x = x25519_shared(&client.x25519, reply[MLKEM768_CT_LEN..].try_into().unwrap())
                .unwrap();
            assert_eq!(client_secret.as_slice()[32..], x);
        }

        #[test]
        fn ephemeral_keys_depend_on_the_seed() {
            assert_ne!(offer_bytes(&[1; 32]), offer_bytes(&[3; 32]));
            let offer = offer_bytes(&[1; 32]);
            assert_ne!(
                reply_bytes(&offer, &[2; 32]).0,
                reply_bytes(&offer, &[4; 32]).0
            );
        }

        #[test]
        fn rejects_wrong_share_lengths() {
            let zeros = [0u8; HYBRID_CLIENT_SHARE_LEN + 1];
            for (len, from_client) in [
                (HYBRID_CLIENT_SHARE_LEN - 1, true),
                (HYBRID_CLIENT_SHARE_LEN + 1, true),
                (HYBRID_SERVER_SHARE_LEN, true),
                (HYBRID_SERVER_SHARE_LEN - 1, false),
                (HYBRID_SERVER_SHARE_LEN + 1, false),
                (HYBRID_CLIENT_SHARE_LEN, false),
            ] {
                let err = KeyShare::parse(X25519MLKEM768, &zeros[..len], from_client)
                    .err()
                    .unwrap();
                assert_eq!(err.code, ILLEGAL, "len {len}");
                assert_eq!(err.reason, "tls: bad X25519MLKEM768 share");
            }
        }

        #[test]
        fn server_runs_encapsulation_key_check() {
            let mut offer = offer_bytes(&[1; 32]);
            // Two 12-bit coefficients of 0xfff, above q = 3329 (FIPS 203 §7.2).
            offer[..3].fill(0xff);
            let share = KeyShare::parse(X25519MLKEM768, &offer, true).unwrap();
            let err = KeyShare::server_agree(&share, &[2; 32]).err().unwrap();
            assert_eq!(err.code, ILLEGAL);
            assert_eq!(err.reason, "tls: invalid ML-KEM-768 encapsulation key");
        }

        #[test]
        fn rejects_all_zero_x25519_part() {
            let mut offer = offer_bytes(&[1; 32]);
            let (mut reply, _) = reply_bytes(&offer, &[2; 32]);
            offer[MLKEM768_EK_LEN..].fill(0);
            let share = KeyShare::parse(X25519MLKEM768, &offer, true).unwrap();
            let err = KeyShare::server_agree(&share, &[2; 32]).err().unwrap();
            assert_eq!(err.code, ILLEGAL);
            reply[MLKEM768_CT_LEN..].fill(0);
            let err = client_secret(&reply, &[1; 32]).err().unwrap();
            assert_eq!(err.code, ILLEGAL);
            assert_eq!(err.reason, "tls: all-zero X25519 shared secret");
        }

        #[test]
        fn tampered_ciphertext_yields_a_different_secret() {
            let offer = offer_bytes(&[1; 32]);
            let (mut reply, server_secret) = reply_bytes(&offer, &[2; 32]);
            reply[0] ^= 1;
            // Implicit rejection: no error here; the Finished check fails later.
            let client_secret = client_secret(&reply, &[1; 32]).ok().unwrap();
            assert_ne!(
                client_secret.as_slice()[..32],
                server_secret.as_slice()[..32]
            );
            assert_eq!(
                client_secret.as_slice()[32..],
                server_secret.as_slice()[32..]
            );
        }
    }
}

// Separate the X25519 scalar from the existing P-256 scalar even when the
// caller supplies a single ephemeral secret through the public TLS API.
#[cfg(feature = "x25519")]
fn x25519_scalar(seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    // This label is local to ephemeral key generation. Peers receive only
    // the public share; they do not derive their keys with this label.
    Zeroizing::new(hkdf_extract(b"mquic X25519 ephemeral key v1", seed))
}

#[cfg(curve25519)]
fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(*scalar).to_bytes()
}

// The connection samples a valid scalar with rejection sampling before TLS starts.
#[cfg(feature = "secp256r1")]
fn p256_public(secret: &[u8; 32]) -> Result<[u8; 65], TransportError> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    let sk = p256::SecretKey::from_slice(secret)
        .map_err(|_| TransportError::internal("invalid ecdhe scalar"))?;
    let mut out = [0u8; 65];
    out.copy_from_slice(sk.public_key().to_sec1_point(false).as_bytes());
    Ok(out)
}

// TLS requires rejection of the all-zero result (RFC 8446 §7.4.2), for the
// hybrid group's X25519 part as well (draft-ietf-tls-ecdhe-mlkem §4.3).
#[cfg(curve25519)]
fn x25519_shared(secret: &[u8; 32], peer: &[u8; 32]) -> Result<[u8; 32], TransportError> {
    let shared = MontgomeryPoint(*peer).mul_clamped(*secret).to_bytes();
    if bool::from(shared.ct_eq(&[0; 32])) {
        return Err(illegal("tls: all-zero X25519 shared secret"));
    }
    Ok(shared)
}

/// ECDHE shared secret: the x-coordinate (RFC 8446 §7.4.2). The peer's share
/// must be an uncompressed point on the curve (checked by `from_sec1_bytes`).
#[cfg(feature = "secp256r1")]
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

// Derive a full-width scalar from the 32-byte ephemeral seed, using a
// domain distinct from SecP384r1MLKEM1024. Rejection sampling matches the
// NIST hybrid construction; do not reduce modulo the curve order.
#[cfg(feature = "secp384r1")]
fn p384_scalar(seed: &[u8; 32]) -> Result<p384::SecretKey, TransportError> {
    let prk = Zeroizing::new(hkdf_extract(b"mquic secp384r1 ECDHE v1", seed));
    let mut candidate = Zeroizing::new([0u8; 48]);
    for counter in 0u8..16 {
        hkdf_expand_label(&*prk, b"ecdhe scalar", &[counter], &mut *candidate);
        if let Ok(sk) = p384::SecretKey::from_slice(&*candidate) {
            return Ok(sk);
        }
    }
    Err(TransportError::internal("tls: invalid P-384 ECDHE scalar"))
}

#[cfg(feature = "secp384r1")]
fn p384_point(sk: &p384::SecretKey) -> [u8; 97] {
    use p384::elliptic_curve::sec1::ToSec1Point;
    let mut out = [0u8; 97];
    out.copy_from_slice(sk.public_key().to_sec1_point(false).as_bytes());
    out
}

#[cfg(feature = "secp384r1")]
fn p384_public(seed: &[u8; 32]) -> Result<[u8; 97], TransportError> {
    Ok(p384_point(&p384_scalar(seed)?))
}

/// RFC 8446 §§4.2.8.2 and 7.4.2: an uncompressed point on P-384,
/// yielding the fixed-width 48-byte x-coordinate (including leading zeros).
#[cfg(feature = "secp384r1")]
fn p384_agree(
    sk: &p384::SecretKey,
    peer: &[u8; 97],
    shared: &mut SharedSecret,
) -> Result<(), TransportError> {
    if peer[0] != 0x04 {
        return Err(illegal("tls: P-384 share not uncompressed"));
    }
    let pk = p384::PublicKey::from_sec1_bytes(peer)
        .map_err(|_| illegal("tls: P-384 share not on curve"))?;
    let ss = p384::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
    let mut part = Zeroizing::new([0u8; 48]);
    part.copy_from_slice(ss.raw_secret_bytes());
    shared.push(&mut *part);
    Ok(())
}

fn wipe_pending(p: &mut Option<(TrafficSecret, TrafficSecret)>) {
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
fn pin_matches(pins: &[[u8; 32]], digest: &[u8; 32]) -> bool {
    let mut matched = Choice::from(0u8);
    for pin in pins {
        matched |= pin.ct_eq(digest);
    }
    bool::from(matched)
}

fn write_schemes(w: &mut Writer<'_>) -> Result<(), BufferFull> {
    for &scheme in SCHEMES {
        w.u16(scheme)?;
    }
    Ok(())
}

// RFC 8446 §4.4.3 prefixes the transcript hash with 64 spaces, the role's
// CertificateVerify context string and a zero separator.
fn signed_content(out: &mut [u8], context: &[u8], th: &[u8]) -> usize {
    let separator = VERIFY_PADDING_LEN + context.len();
    let hash_start = separator + 1;
    let end = hash_start + th.len();
    out[..VERIFY_PADDING_LEN].fill(b' ');
    out[VERIFY_PADDING_LEN..separator].copy_from_slice(context);
    out[separator] = 0;
    out[hash_start..end].copy_from_slice(th);
    end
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
            let mut capture = Capture {
                cert_len: None,
                verify: false,
            };
            tls.read_message(&cfg, Level::Handshake, &msg[..4 + len], &[], &mut capture)
                .unwrap();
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
                let mut shares = Reader::new(data.vec16().unwrap());
                for &(group, len) in expected {
                    assert_eq!(shares.u16().unwrap(), group);
                    assert_eq!(shares.vec16().unwrap().len(), len);
                }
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
            tls.on_server_hello(&[], &body[..37]),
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
            (MLKEM768, include_str!("testdata/ml-kem-768-openssl.hex")),
            #[cfg(feature = "ml-kem-1024")]
            (MLKEM1024, include_str!("testdata/ml-kem-1024-openssl.hex")),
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
                include_str!("testdata/secp256r1mlkem768-openssl.hex"),
                65,
                1249,
                1153,
            ),
            #[cfg(feature = "secp384r1mlkem1024")]
            (
                0x11ed,
                include_str!("testdata/secp384r1mlkem1024-openssl.hex"),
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
                    let peer =
                        KeyShare::parse(group, &malformed[..bytes.len()], from_client).unwrap();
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
        fn encode(share: &KeyShare, buf: &mut [u8]) -> usize {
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
        let mut vectors = include_str!("testdata/secp384r1-openssl.hex").lines();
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
        let hybrid = hybrid_p384::offer(&seed).unwrap();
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

        // Re-encode the ClientHello with its key shares in reverse order.
        let mut body = Reader::new(&ch[HANDSHAKE_HEADER_LEN..]);
        body.bytes(34).unwrap(); // legacy version and random
        body.vec8().unwrap(); // session ID
        body.vec16().unwrap(); // cipher suites
        body.vec8().unwrap(); // compression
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
                    if kind != ext::KEY_SHARE {
                        w.vec16(|w| w.bytes(data))?;
                        continue;
                    }
                    let mut list = Reader::new(Reader::new(data).vec16().unwrap());
                    let mut shares = Vec::new();
                    while !list.is_empty() {
                        shares.push((list.u16().unwrap(), list.vec16().unwrap()));
                    }
                    assert_eq!(shares[0].0, GROUPS[0]);
                    w.vec16(|w| {
                        w.vec16(|w| {
                            for (group, key) in shares.iter().rev() {
                                w.u16(*group)?;
                                w.vec16(|w| w.bytes(key))?;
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
        server_cfg.identity = Some(&identity);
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
        assert_eq!(group, Some(GROUPS[0]));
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
            server_cfg.identity = Some(&identity);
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
}

#[cfg(all(test, feature = "x25519"))]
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
        assert!(KeyShare::parse(X25519, &[0; 31], false).is_err());
        for u in [0, 1] {
            let mut peer = [0; 32];
            peer[0] = u;
            assert!(x25519_shared(&[42; 32], &peer).is_err());
        }
    }
}
