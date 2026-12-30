//! Minimal TLS 1.3 handshake for QUIC (RFC 8446 + RFC 9001), both roles.
//!
//! Supported: ChaCha20-Poly1305/SHA-256, optional AES-128-GCM/SHA-256 and
//! AES-256-GCM/SHA-384; key exchange with secp256r1 (`secp256r1`),
//! secp384r1 (`secp384r1`),
//! X25519 (`x25519`), hybrid X25519MLKEM768, SecP256r1MLKEM768 and
//! SecP384r1MLKEM1024, and
//! standalone ML-KEM-768/1024 (`ml-kem-768`, `ml-kem-1024`);
//! ECDSA P-256 (`ecdsa-p256`), ECDSA P-384 (`ecdsa-p384`),
//! and Ed25519 (`ed25519`)
//! signatures over raw public keys (RFC 7250) for server and optional client
//! authentication, ALPN, QUIC transport parameters.
//! Raw public key negotiation follows [RFC 7250 §4](https://www.rfc-editor.org/rfc/rfc7250#section-4).
//! Transcript rules and key derivation follow [RFC 8446 §4.4.1](https://www.rfc-editor.org/rfc/rfc8446#section-4.4.1)
//! and [§7.1](https://www.rfc-editor.org/rfc/rfc8446#section-7.1).
//!
//! Not supported: PSK/resumption, 0-RTT.
//!
//! A client sends one key share, for its most preferred group, and answers a
//! HelloRetryRequest (RFC 8446 §4.1.4) with a share for the requested group.

//! QUIC reassembles CRYPTO stream bytes into complete handshake messages.
//! [TLS message order](https://www.rfc-editor.org/rfc/rfc8446#section-2) is
//! enforced by `read_message`. The connection installs the traffic secrets
//! produced here at the corresponding [QUIC encryption level](https://www.rfc-editor.org/rfc/rfc9001#section-4).

use heapless::Vec;
#[cfg(sha384)]
use sha2::Sha384;
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

use crate::auth::{self, MAX_SIG_LEN, PeerKey, SCHEMES};
use crate::codec::{BufferFull, Reader, Writer};
use crate::config::{Config, Identity, PeerAuth};
use crate::crypto::{CIPHER_SUITES, CipherSuite, Hash, MAX_HASH_LEN, TrafficSecret};
use crate::transport_params::{TransportParams, VersionInformation};
use crate::types::TransportError;

mod certificate;
mod client;
mod kex;
mod key_schedule;
mod server;
mod transcript;

use kex::*;
pub(crate) use server::client_hello_version_information;
use transcript::Transcript;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Initial = 0,
    Handshake = 1,
    OneRtt = 2,
}

/// Receives handshake bytes produced by TLS.
///
/// Each level is a byte stream: a handshake message may be delivered over
/// several calls (a Certificate message is written in pieces), so
/// implementations must not assume one message per call.
pub trait HandshakeSink {
    fn write(&mut self, level: Level, data: &[u8]) -> Result<(), TransportError>;

    /// The peer has received everything written so far at `level`, so it
    /// need not be kept for retransmission. A client calls this when a
    /// HelloRetryRequest proves that the server read its whole first
    /// ClientHello, which frees room for the second one.
    fn release(&mut self, _level: Level) {}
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

// RFC 7250 §7.2: RawPublicKey. An absent certificate type extension
// implies X.509 on the wire, which this implementation does not support.
const CERT_TYPE_RPK: u8 = 2;

// Header (4), empty context (1), list and entry lengths (3 each), SPKI,
// and empty extensions (2). Retain the existing RPK encoding budget.
const CERTIFICATE_BUF: usize = 16 + auth::MAX_SPKI_LEN;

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
    MSG_BUF + 13 + 2 * SCHEMES.len() + CERTIFICATE_BUF + 8 + MAX_SIG_LEN + 4 + MAX_HASH_LEN;

// The group table determines the extra wire space without a second list of
// feature-specific sizes. Preserve the existing classical encoding budget.
// The ClientHello carries one key share, plus an echoed cookie after a retry.
pub(crate) const CLIENT_HELLO_BUF: usize = MSG_BUF
    + client_share_budget()
    + 4
    + MAX_HRR_COOKIE
    + 2 * CIPHER_SUITES.len()
    + 2 * SCHEMES.len();
pub(crate) const SERVER_HELLO_BUF: usize = server_hello_budget(MSG_BUF);
/// HelloRetryRequest encoding budget.
pub(crate) const HELLO_RETRY_BUF: usize = 64;
/// Longest HelloRetryRequest cookie a client echoes (a local limit; RFC 8446
/// §4.2.2 allows up to 2^16 - 1 bytes). QUIC servers validate addresses with
/// Retry packets instead, so cookies are rare and short.
pub(crate) const MAX_HRR_COOKIE: usize = 256;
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
    // Client: server explicitly selected RawPublicKey for client authentication.
    client_rpk_negotiated: bool,
    // Zero until a HelloRetryRequest selects a group. Server: a retry binds
    // ClientHello2 to that group and to the digest of the invariant fields
    // below. Client: nonzero once a retry was processed (at most one is allowed).
    hrr_group: u16,
    hrr_invariants: [u8; 32],
    // Client: the group of the single key share in our latest ClientHello.
    share_group: u16,
    // Test hook: offer this group's share first instead of the preferred one,
    // so tests can make a server of the same build send a retry.
    #[cfg(test)]
    pub(crate) first_share_for_test: Option<u16>,
    // Set by a validated Certificate; CertificateVerify then proves possession.
    peer_key: Option<PeerKey>,
    peer_spki_sha256: Option<[u8; 32]>,
    peer_params: Option<TransportParams>,
    alpn: Vec<u8, MAX_ALPN_LEN, u8>,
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
        share_group: 0,
        #[cfg(test)]
        first_share_for_test: None,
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

    /// The least preferred enabled group, when it differs from the first.
    #[cfg(test)]
    pub(crate) fn non_preferred_group_for_test() -> Option<u16> {
        (GROUPS.len() > 1).then(|| GROUPS[GROUPS.len() - 1].id)
    }
    /// Client: a HelloRetryRequest was processed.
    #[cfg(test)]
    pub(crate) fn retried_for_test(&self) -> bool {
        self.is_client && self.hrr_group != 0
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
            (State::WaitServerHello, hs::SERVER_HELLO) => {
                self.on_server_hello(cfg, msg, body, local_tp, sink)
            }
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
                self.on_certificate(cfg, msg, body)?;
                self.state = State::WaitClientCertVerify;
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

    fn set_alpn(&mut self, p: &[u8]) -> Result<(), TransportError> {
        // Connection validates Config, but Tls also has direct callers.
        if p.is_empty() || p.len() > MAX_ALPN_LEN {
            return Err(TransportError::internal(
                "tls: invalid configured ALPN name",
            ));
        }
        self.alpn.clear();
        self.alpn
            .extend_from_slice(p)
            .map_err(|_| full(BufferFull))?;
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
    seen: &mut Vec<u16, MAX_EXTENSIONS, u8>,
) -> Result<(u16, &'a [u8]), TransportError> {
    let t = r.u16().map_err(dec)?;
    let data = r.vec16().map_err(dec)?;
    if seen.contains(&t) {
        return Err(illegal("tls: duplicate extension"));
    }
    if seen.len() == MAX_EXTENSIONS {
        return Err(illegal("tls: too many extensions"));
    }
    seen.push(t)
        .map_err(|_| illegal("tls: too many extensions"))?;
    Ok((t, data))
}

// A certificate type list must contain at least one type (RFC 7250 §3).
fn non_empty(list: &[u8]) -> Result<&[u8], TransportError> {
    if list.is_empty() {
        Err(dec(crate::codec::Truncated))
    } else {
        Ok(list)
    }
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
mod validation_tests;
