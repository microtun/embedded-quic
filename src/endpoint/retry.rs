//! Stateless Retry packet and token authentication.

use crate::crypto;
use crate::packet::{self, HeaderForm, LongType, Version};
use crate::types::{ConnectionId, Instant, LOCAL_CID_LEN, MAX_CID_LEN, MIN_INITIAL_DCID_LEN};
use core::hash::{Hash, Hasher};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

/// Stateless Retry (RFC 9000 §8.1.2) for servers.
///
/// Without Retry, any spoofed Initial makes the server run a full
/// handshake (key exchange and signature) and hold a connection slot
/// until the handshake times out. With Retry, a new client must first echo a
/// token that only reaches its real address, so off-path attackers can neither
/// spend server CPU nor fill slots. The cost is one extra round trip.
///
/// Tokens are `marker || issued_at || odcid` authenticated with
/// HMAC-SHA256 over the client address, QUIC version and Retry Source Connection ID.
/// Use a fresh random key at every boot (from the TRNG); tokens then never
/// outlive a restart.
pub struct RetryTokens {
    key: [u8; 32],
    lifetime_us: u64,
}

/// Default validity of a Retry token.
pub const RETRY_TOKEN_LIFETIME_MS: u64 = 10_000;
// Local Retry token format discriminator, not a standardized QUIC token field.
const TOKEN_MARKER: u8 = 0x6d;
// Local truncated HMAC-SHA256 length, distinct from the QUIC Retry integrity tag.
const TOKEN_MAC_LEN: usize = 16;
// Marker (1), issuance timestamp (8), and original DCID length (1).
const TOKEN_PREFIX_LEN: usize = 1 + 8 + 1;
/// Longest token we issue: marker, issued_at, odcid length + odcid, MAC.
pub const MAX_RETRY_TOKEN_LEN: usize = TOKEN_PREFIX_LEN + MAX_CID_LEN + TOKEN_MAC_LEN;
/// Longest Retry packet we write (so a reply buffer of this size always suffices).
pub const MAX_RETRY_PACKET_LEN: usize =
    1 + 4 + 1 + MAX_CID_LEN + 1 + LOCAL_CID_LEN + MAX_RETRY_TOKEN_LEN + crypto::TAG_LEN;
// Public docs give this size as a number, since the constant is not exported.
const _: () = assert!(MAX_RETRY_PACKET_LEN == 97);

/// Result of checking the token in a client Initial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenCheck {
    /// No token, or one we did not issue (e.g. a NEW_TOKEN token from
    /// elsewhere): answer with a Retry.
    Absent,
    /// A token we issued for this address and connection ID; carries the
    /// client's original Destination Connection ID for
    /// [`Connection::accept`](crate::Connection::accept).
    Valid(ConnectionId),
    /// Looks like ours but is forged, expired or for another address/CID:
    /// drop it (the client will not accept a second Retry).
    Invalid,
}

struct MacHasher(Hmac<Sha256>);
impl Hasher for MacHasher {
    fn finish(&self) -> u64 {
        0
    }
    fn write(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
}

impl RetryTokens {
    /// `key` must be secret and random (draw it from the TRNG at startup).
    pub const fn new(key: [u8; 32]) -> Self {
        Self {
            key,
            lifetime_us: RETRY_TOKEN_LIFETIME_MS * 1000,
        }
    }

    pub const fn with_lifetime_ms(mut self, ms: u64) -> Self {
        self.lifetime_us = ms.saturating_mul(1000);
        self
    }

    fn mac<A: Hash>(
        &self,
        version: u32,
        from: &A,
        retry_scid: &[u8],
        body: &[u8],
    ) -> [u8; TOKEN_MAC_LEN] {
        let mut h =
            MacHasher(<Hmac<Sha256> as KeyInit>::new_from_slice(&self.key).expect("hmac key"));
        h.0.update(b"mquic retry token v1");
        h.0.update(&version.to_be_bytes());
        h.0.update(&[body.len() as u8]);
        h.0.update(body);
        h.0.update(&[retry_scid.len() as u8]);
        h.0.update(retry_scid);
        from.hash(&mut h);
        let full = h.0.finalize().into_bytes();
        let mut out = [0u8; TOKEN_MAC_LEN];
        out.copy_from_slice(&full[..TOKEN_MAC_LEN]);
        out
    }

    /// Write a Retry packet answering the client Initial `datagram` from
    /// `from`, with `retry_scid` (random) as its Source Connection ID.
    /// Returns its length, or `None` if `datagram` is not a supported Initial or
    /// `out` is shorter than 97 bytes.
    pub fn write_retry<A: Hash>(
        &self,
        now: Instant,
        from: &A,
        datagram: &[u8],
        retry_scid: &[u8; LOCAL_CID_LEN],
        out: &mut [u8],
    ) -> Option<usize> {
        let h = packet::parse_header(datagram, LOCAL_CID_LEN).ok()?;
        let HeaderForm::Long {
            ty: LongType::Initial,
            version,
        } = h.form
        else {
            return None;
        };
        let wire_version = Version::from_wire(version)?;
        if h.dcid == retry_scid || out.len() < MAX_RETRY_PACKET_LEN {
            return None;
        }
        let mut body = [0u8; MAX_RETRY_TOKEN_LEN - TOKEN_MAC_LEN];
        body[0] = TOKEN_MARKER;
        body[1..9].copy_from_slice(&now.as_micros().to_be_bytes());
        body[9] = h.dcid.len() as u8;
        body[TOKEN_PREFIX_LEN..TOKEN_PREFIX_LEN + h.dcid.len()].copy_from_slice(h.dcid);
        let body = &body[..TOKEN_PREFIX_LEN + h.dcid.len()];
        let mac = self.mac(version, from, retry_scid, body);

        let mut n = 0;
        let mut put = |b: &[u8]| {
            out[n..n + b.len()].copy_from_slice(b);
            n += b.len();
        };
        // Long-header form, fixed bit, Retry type, zero unused low bits (§17.2.5).
        put(&[packet::LONG_HEADER_BIT
            | packet::FIXED_BIT
            | (wire_version.long_type(LongType::Retry) << packet::LONG_TYPE_SHIFT)]);
        put(&version.to_be_bytes());
        put(&[h.scid.len() as u8]);
        put(h.scid);
        put(&[LOCAL_CID_LEN as u8]);
        put(retry_scid);
        put(body);
        put(&mac);
        let tag = crypto::retry_tag(wire_version, h.dcid, &out[..n])?;
        out[n..n + crypto::TAG_LEN].copy_from_slice(&tag);
        Some(n + crypto::TAG_LEN)
    }

    /// Check the token of the client Initial `datagram` from `from`.
    pub fn validate<A: Hash>(&self, now: Instant, from: &A, datagram: &[u8]) -> TokenCheck {
        let Ok(h) = packet::parse_header(datagram, LOCAL_CID_LEN) else {
            return TokenCheck::Invalid;
        };
        let HeaderForm::Long {
            ty: LongType::Initial,
            version,
        } = h.form
        else {
            return TokenCheck::Invalid;
        };
        let t = h.token;
        if t.is_empty() || t[0] != TOKEN_MARKER || t.len() < TOKEN_PREFIX_LEN + TOKEN_MAC_LEN {
            return TokenCheck::Absent;
        }
        let ol = t[9] as usize;
        if !(MIN_INITIAL_DCID_LEN..=MAX_CID_LEN).contains(&ol)
            || t.len() != TOKEN_PREFIX_LEN + ol + TOKEN_MAC_LEN
        {
            return TokenCheck::Absent;
        }
        let (body, mac) = t.split_at(TOKEN_PREFIX_LEN + ol);
        if !crypto::ct_eq(&self.mac(version, from, h.dcid, body), mac) {
            return TokenCheck::Invalid;
        }
        let issued = u64::from_be_bytes(body[1..9].try_into().unwrap());
        if issued > now.as_micros() || now.as_micros() - issued > self.lifetime_us {
            return TokenCheck::Invalid;
        }
        match ConnectionId::new(&body[TOKEN_PREFIX_LEN..]) {
            Some(odcid) => TokenCheck::Valid(odcid),
            None => TokenCheck::Invalid,
        }
    }
}

impl Drop for RetryTokens {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
