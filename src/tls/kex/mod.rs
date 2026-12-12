//! Key share encoding and group-specific key agreement.

use super::{BufferFull, TransportError, Writer, illegal};
#[cfg(kex_hkdf_expand)]
use crate::crypto::hkdf_expand_label;
#[cfg(kex_hkdf_extract)]
use crate::crypto::hkdf_extract;
use zeroize::Zeroize;
#[cfg(kex_hkdf_extract)]
use zeroize::Zeroizing;

#[cfg(ecdh_helpers)]
mod ecdh;
#[cfg(hybrid_kex)]
mod hybrid;
#[cfg(mlkem)]
mod mlkem;

#[cfg(feature = "secp384r1")]
pub(super) use ecdh::p384_public;
#[cfg(feature = "x25519")]
use ecdh::x25519_scalar;
#[cfg(feature = "secp256r1")]
use ecdh::{p256_public, p256_shared};
#[cfg(feature = "secp384r1")]
use ecdh::{p384_agree, p384_point, p384_scalar};
#[cfg(curve25519)]
use ecdh::{x25519_base, x25519_shared};
#[cfg(feature = "secp256r1mlkem768")]
use hybrid::hybrid_p256;
#[cfg(feature = "secp384r1mlkem1024")]
use hybrid::hybrid_p384;
#[cfg(feature = "x25519mlkem768")]
use hybrid::x25519 as x25519_hybrid;
#[cfg(feature = "ml-kem-768")]
use mlkem::standalone768;
#[cfg(feature = "ml-kem-1024")]
use mlkem::standalone1024;

#[cfg(test)]
mod tests;

// KeyShareEntry encoding and group-specific key agreement (RFC 8446 §4.2.8).
// X25519 uses the Montgomery ladder described in RFC 7748 §5. X25519MLKEM768
// follows RFC 10024 §4: both key shares and the shared
// secret put the ML-KEM-768 part first, then the X25519 part.
// The two NIST curve hybrids put ECDHE first instead.

#[cfg(feature = "secp256r1")]
pub(super) const SECP256R1: u16 = 0x0017;
#[cfg(feature = "secp384r1")]
pub(super) const SECP384R1: u16 = 0x0018;
#[cfg(feature = "x25519")]
pub(super) const X25519: u16 = 0x001d;
#[cfg(feature = "x25519mlkem768")]
pub(super) const X25519MLKEM768: u16 = 0x11ec;
#[cfg(feature = "secp256r1mlkem768")]
pub(super) const SECP256R1MLKEM768: u16 = 0x11eb;
#[cfg(feature = "secp384r1mlkem1024")]
pub(super) const SECP384R1MLKEM1024: u16 = 0x11ed;
#[cfg(feature = "ml-kem-768")]
pub(super) const MLKEM768: u16 = 0x0201;
#[cfg(feature = "ml-kem-1024")]
pub(super) const MLKEM1024: u16 = 0x0202;

// Public wire encodings and shared-secret sizes. Hybrid sizes are sums of
// their constituent algorithms, independent of the order on the wire.
#[cfg(curve25519)]
const X25519_SHARE_LEN: usize = 32;
#[cfg(p256_kex)]
const P256_SECRET_LEN: usize = 32;
#[cfg(p384_kex)]
const P384_SECRET_LEN: usize = 48;
#[cfg(mlkem)]
const MLKEM_SECRET_LEN: usize = 32;
#[cfg(p256_kex)]
const P256_SHARE_LEN: usize = 1 + 2 * P256_SECRET_LEN;
#[cfg(p384_kex)]
const P384_SHARE_LEN: usize = 1 + 2 * P384_SECRET_LEN;
#[cfg(mlkem768)]
const MLKEM768_EK_LEN: usize = 1184;
#[cfg(mlkem768)]
const MLKEM768_CT_LEN: usize = 1088;
#[cfg(mlkem1024)]
const MLKEM1024_EK_LEN: usize = 1568;
#[cfg(mlkem1024)]
const MLKEM1024_CT_LEN: usize = 1568;
#[cfg(feature = "x25519mlkem768")]
pub(super) const HYBRID_CLIENT_SHARE_LEN: usize = MLKEM768_EK_LEN + X25519_SHARE_LEN;
#[cfg(feature = "x25519mlkem768")]
pub(super) const HYBRID_SERVER_SHARE_LEN: usize = MLKEM768_CT_LEN + X25519_SHARE_LEN;
#[cfg(feature = "secp256r1mlkem768")]
const P256_HYBRID_OFFER_LEN: usize = P256_SHARE_LEN + MLKEM768_EK_LEN;
#[cfg(feature = "secp256r1mlkem768")]
const P256_HYBRID_REPLY_LEN: usize = P256_SHARE_LEN + MLKEM768_CT_LEN;
#[cfg(feature = "secp384r1mlkem1024")]
const P384_HYBRID_OFFER_LEN: usize = P384_SHARE_LEN + MLKEM1024_EK_LEN;
#[cfg(feature = "secp384r1mlkem1024")]
const P384_HYBRID_REPLY_LEN: usize = P384_SHARE_LEN + MLKEM1024_CT_LEN;

/// Enabled groups in local preference order, with their wire sizes.
#[derive(Clone, Copy)]
pub(super) struct GroupInfo {
    pub id: u16,
    pub client_share_len: usize,
    pub server_share_len: usize,
    pub shared_secret_len: usize,
    /// illegal_parameter reason for a share of the wrong length.
    pub bad_share: &'static str,
}

pub(super) const GROUPS: &[GroupInfo] = &[
    #[cfg(feature = "secp384r1mlkem1024")]
    GroupInfo {
        id: SECP384R1MLKEM1024,
        client_share_len: P384_HYBRID_OFFER_LEN,
        server_share_len: P384_HYBRID_REPLY_LEN,
        shared_secret_len: P384_SECRET_LEN + MLKEM_SECRET_LEN,
        bad_share: "tls: bad SECP384R1MLKEM1024 share",
    },
    #[cfg(feature = "x25519mlkem768")]
    GroupInfo {
        id: X25519MLKEM768,
        client_share_len: HYBRID_CLIENT_SHARE_LEN,
        server_share_len: HYBRID_SERVER_SHARE_LEN,
        shared_secret_len: X25519_SHARE_LEN + MLKEM_SECRET_LEN,
        bad_share: "tls: bad X25519MLKEM768 share",
    },
    #[cfg(feature = "secp256r1mlkem768")]
    GroupInfo {
        id: SECP256R1MLKEM768,
        client_share_len: P256_HYBRID_OFFER_LEN,
        server_share_len: P256_HYBRID_REPLY_LEN,
        shared_secret_len: P256_SECRET_LEN + MLKEM_SECRET_LEN,
        bad_share: "tls: bad SECP256R1MLKEM768 share",
    },
    #[cfg(feature = "ml-kem-1024")]
    GroupInfo {
        id: MLKEM1024,
        client_share_len: MLKEM1024_EK_LEN,
        server_share_len: MLKEM1024_CT_LEN,
        shared_secret_len: MLKEM_SECRET_LEN,
        bad_share: "tls: bad MLKEM1024 share",
    },
    #[cfg(feature = "ml-kem-768")]
    GroupInfo {
        id: MLKEM768,
        client_share_len: MLKEM768_EK_LEN,
        server_share_len: MLKEM768_CT_LEN,
        shared_secret_len: MLKEM_SECRET_LEN,
        bad_share: "tls: bad MLKEM768 share",
    },
    #[cfg(feature = "secp384r1")]
    GroupInfo {
        id: SECP384R1,
        client_share_len: P384_SHARE_LEN,
        server_share_len: P384_SHARE_LEN,
        shared_secret_len: P384_SECRET_LEN,
        bad_share: "tls: bad P-384 share",
    },
    #[cfg(feature = "x25519")]
    GroupInfo {
        id: X25519,
        client_share_len: X25519_SHARE_LEN,
        server_share_len: X25519_SHARE_LEN,
        shared_secret_len: X25519_SHARE_LEN,
        bad_share: "tls: bad X25519 share",
    },
    #[cfg(feature = "secp256r1")]
    GroupInfo {
        id: SECP256R1,
        client_share_len: P256_SHARE_LEN,
        server_share_len: P256_SHARE_LEN,
        shared_secret_len: P256_SECRET_LEN,
        bad_share: "tls: bad P-256 share",
    },
];

pub(super) fn group_index(group: u16) -> Option<usize> {
    GROUPS.iter().position(|g| g.id == group)
}

/// Room for the largest single client key share. MSG_BUF already includes
/// a P-256 share and its framing.
pub(super) const fn client_share_budget() -> usize {
    let mut budget = 0;
    let mut i = 0;
    while i < GROUPS.len() {
        let group = GROUPS[i];
        if group.id != 0x0017 && 6 + group.client_share_len > budget {
            budget = 6 + group.client_share_len;
        }
        i += 1;
    }
    budget
}

pub(super) const fn server_hello_budget(base: usize) -> usize {
    let mut budget = base;
    let mut i = 0;
    while i < GROUPS.len() {
        let size = 64 + GROUPS[i].server_share_len;
        if size > budget {
            budget = size;
        }
        i += 1;
    }
    budget
}

// Key schedule input: 32 bytes for X25519, P-256 or standalone ML-KEM,
// 48 bytes for P-384,
// 64 bytes for the 768 hybrids, 80 bytes for P-384/ML-KEM-1024.
const SHARED_SECRET_LEN: usize = {
    let mut len = 64;
    let mut i = 0;
    while i < GROUPS.len() {
        if GROUPS[i].shared_secret_len > len {
            len = GROUPS[i].shared_secret_len;
        }
        i += 1;
    }
    len
};

pub(super) struct SharedSecret {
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

    pub(super) fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

/// Length of `group`'s share in a ClientHello (`from_client`) or ServerHello.
pub(super) fn share_len(group: u16, from_client: bool) -> Option<usize> {
    let g = GROUPS.get(group_index(group)?)?;
    Some(if from_client {
        g.client_share_len
    } else {
        g.server_share_len
    })
}

/// The longest share of any enabled group, in either direction.
#[cfg(test)]
const MAX_SHARE_LEN: usize = {
    let mut len = 0;
    let mut i = 0;
    while i < GROUPS.len() {
        if GROUPS[i].client_share_len > len {
            len = GROUPS[i].client_share_len;
        }
        if GROUPS[i].server_share_len > len {
            len = GROUPS[i].server_share_len;
        }
        i += 1;
    }
    len
};

/// View a slice whose length was already checked as a fixed-size array.
fn array<const N: usize>(bytes: &[u8]) -> &[u8; N] {
    bytes.try_into().expect("share length checked")
}

#[cfg(mlkem)]
fn array_mut<const N: usize>(bytes: &mut [u8]) -> &mut [u8; N] {
    bytes.try_into().expect("share length checked")
}

/// A peer's key share, borrowed from the handshake message that carries it
/// rather than copied: a post-quantum share is over a kilobyte. Shares are
/// public values and need no zeroization. KEM groups have distinct offer
/// (ClientHello) and reply (ServerHello) layouts even when their lengths
/// coincide, so the share remembers which one it is.
#[derive(Clone, Copy)]
pub(super) struct KeyShare<'a> {
    group: u16,
    // Classical groups use one layout in both directions.
    #[cfg_attr(not(mlkem), allow(dead_code))]
    from_client: bool,
    bytes: &'a [u8],
}

impl<'a> KeyShare<'a> {
    pub(super) fn group(&self) -> u16 {
        self.group
    }

    /// Parse a peer's share. `from_client` selects the KEM share layout.
    pub(super) fn parse(
        group: u16,
        bytes: &'a [u8],
        from_client: bool,
    ) -> Result<Self, TransportError> {
        let info = group_index(group)
            .map(|i| GROUPS[i])
            .ok_or(illegal("tls: unoffered group"))?;
        // RFC 10024 §4.2: a wrong length is illegal_parameter.
        if Some(bytes.len()) != share_len(group, from_client) {
            return Err(illegal(info.bad_share));
        }
        Ok(Self {
            group,
            from_client,
            bytes,
        })
    }

    /// Write a KeyShareEntry for `group` with `len` zeroed bytes for the
    /// share, and return where those bytes start in `w`'s buffer. The caller
    /// fills them with [`client_offer_into`](Self::client_offer_into) or
    /// [`server_agree_into`](Self::server_agree_into) once the message is
    /// complete, so the share is generated in place rather than copied in.
    pub(super) fn write_entry(
        w: &mut Writer<'_>,
        group: u16,
        len: usize,
    ) -> Result<usize, BufferFull> {
        w.u16(group)?;
        let mut at = 0;
        w.vec16(|w| {
            at = w.skip(len)?;
            Ok(())
        })?;
        Ok(at)
    }

    /// Client: write our public share for `group`, derived from the
    /// ephemeral seed, into `out`, which must hold exactly that share.
    pub(super) fn client_offer_into(
        group: u16,
        seed: &[u8; 32],
        out: &mut [u8],
    ) -> Result<(), TransportError> {
        if Some(out.len()) != share_len(group, true) {
            return Err(TransportError::internal("tls: unknown local group"));
        }
        match group {
            #[cfg(feature = "secp384r1mlkem1024")]
            SECP384R1MLKEM1024 => hybrid_p384::offer(seed, array_mut(out))?,
            #[cfg(feature = "secp256r1mlkem768")]
            SECP256R1MLKEM768 => hybrid_p256::offer(seed, array_mut(out))?,
            #[cfg(feature = "x25519mlkem768")]
            X25519MLKEM768 => x25519_hybrid::offer(seed, array_mut(out)),
            #[cfg(feature = "ml-kem-768")]
            MLKEM768 => standalone768::offer(seed, array_mut(out)),
            #[cfg(feature = "ml-kem-1024")]
            MLKEM1024 => standalone1024::offer(seed, array_mut(out)),
            #[cfg(feature = "x25519")]
            X25519 => out.copy_from_slice(&x25519_base(&x25519_scalar(seed))),
            #[cfg(feature = "secp256r1")]
            SECP256R1 => out.copy_from_slice(&p256_public(seed)?),
            #[cfg(feature = "secp384r1")]
            SECP384R1 => out.copy_from_slice(&p384_public(seed)?),
            _ => return Err(TransportError::internal("tls: unknown local group")),
        }
        Ok(())
    }

    /// Client: combine the server's share with our ephemeral seed.
    pub(super) fn client_agree(&self, seed: &[u8; 32]) -> Result<SharedSecret, TransportError> {
        let mut shared = SharedSecret::EMPTY;
        let reply = self.bytes;
        match self.group {
            #[cfg(feature = "secp384r1mlkem1024")]
            SECP384R1MLKEM1024 if !self.from_client => {
                hybrid_p384::client_agree(seed, array(reply), &mut shared)?
            }
            #[cfg(feature = "secp256r1mlkem768")]
            SECP256R1MLKEM768 if !self.from_client => {
                hybrid_p256::client_agree(seed, array(reply), &mut shared)?
            }
            #[cfg(feature = "x25519mlkem768")]
            X25519MLKEM768 if !self.from_client => {
                x25519_hybrid::client_agree(seed, array(reply), &mut shared)?
            }
            #[cfg(feature = "ml-kem-768")]
            MLKEM768 if !self.from_client => {
                standalone768::client_agree(seed, array(reply), &mut shared)
            }
            #[cfg(feature = "ml-kem-1024")]
            MLKEM1024 if !self.from_client => {
                standalone1024::client_agree(seed, array(reply), &mut shared)
            }
            #[cfg(feature = "x25519")]
            X25519 => shared.push(&mut x25519_shared(&x25519_scalar(seed), array(reply))?),
            #[cfg(feature = "secp256r1")]
            SECP256R1 => shared.push(&mut p256_shared(seed, array(reply))?),
            #[cfg(feature = "secp384r1")]
            SECP384R1 => p384_agree(&p384_scalar(seed)?, array(reply), &mut shared)?,
            _ => return Err(TransportError::internal("tls: key share layout")),
        }
        Ok(shared)
    }

    /// Server: write our reply share into `out`, which must hold exactly
    /// that share, and return the shared secret for the client's share.
    /// For a KEM group the reply (a ciphertext) and the secret come from one
    /// encapsulation.
    pub(super) fn server_agree_into(
        &self,
        seed: &[u8; 32],
        out: &mut [u8],
    ) -> Result<SharedSecret, TransportError> {
        if Some(out.len()) != share_len(self.group, false) {
            return Err(TransportError::internal("tls: key share layout"));
        }
        let mut shared = SharedSecret::EMPTY;
        let offer = self.bytes;
        match self.group {
            #[cfg(feature = "secp384r1mlkem1024")]
            SECP384R1MLKEM1024 if self.from_client => {
                hybrid_p384::server_agree(seed, array(offer), &mut shared, array_mut(out))?
            }
            #[cfg(feature = "secp256r1mlkem768")]
            SECP256R1MLKEM768 if self.from_client => {
                hybrid_p256::server_agree(seed, array(offer), &mut shared, array_mut(out))?
            }
            #[cfg(feature = "x25519mlkem768")]
            X25519MLKEM768 if self.from_client => {
                x25519_hybrid::server_agree(seed, array(offer), &mut shared, array_mut(out))?
            }
            #[cfg(feature = "ml-kem-768")]
            MLKEM768 if self.from_client => {
                standalone768::server_agree(seed, array(offer), &mut shared, array_mut(out))?
            }
            #[cfg(feature = "ml-kem-1024")]
            MLKEM1024 if self.from_client => {
                standalone1024::server_agree(seed, array(offer), &mut shared, array_mut(out))?
            }
            #[cfg(feature = "x25519")]
            X25519 => {
                let scalar = x25519_scalar(seed);
                shared.push(&mut x25519_shared(&scalar, array(offer))?);
                out.copy_from_slice(&x25519_base(&scalar));
            }
            #[cfg(feature = "secp256r1")]
            SECP256R1 => {
                shared.push(&mut p256_shared(seed, array(offer))?);
                out.copy_from_slice(&p256_public(seed)?);
            }
            #[cfg(feature = "secp384r1")]
            SECP384R1 => {
                let sk = p384_scalar(seed)?;
                p384_agree(&sk, array(offer), &mut shared)?;
                out.copy_from_slice(&p384_point(&sk));
            }
            _ => return Err(TransportError::internal("tls: key share layout")),
        }
        Ok(shared)
    }
}

/// An owned key share, so tests can build, inspect and re-encode shares
/// without a surrounding handshake message.
#[cfg(test)]
pub(super) struct OwnedShare {
    group: u16,
    bytes: heapless::Vec<u8, MAX_SHARE_LEN>,
}

#[cfg(test)]
impl OwnedShare {
    fn zeroed(group: u16, from_client: bool) -> Result<Self, TransportError> {
        let len = share_len(group, from_client)
            .ok_or(TransportError::internal("tls: unknown local group"))?;
        let mut bytes = heapless::Vec::new();
        bytes.resize(len, 0).expect("longest share fits");
        Ok(Self { group, bytes })
    }

    #[cfg_attr(not(feature = "x25519mlkem768"), allow(dead_code))]
    pub(super) fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub(super) fn write(&self, w: &mut Writer<'_>) -> Result<(), BufferFull> {
        w.u16(self.group)?;
        w.vec16(|w| w.bytes(&self.bytes))
    }
}

#[cfg(test)]
impl KeyShare<'_> {
    /// Client: our public share for `group`, as an owned value.
    pub(super) fn client_offer(group: u16, seed: &[u8; 32]) -> Result<OwnedShare, TransportError> {
        let mut share = OwnedShare::zeroed(group, true)?;
        Self::client_offer_into(group, seed, &mut share.bytes)?;
        Ok(share)
    }

    /// Server: our reply share, as an owned value, and the shared secret.
    pub(super) fn server_agree(
        &self,
        seed: &[u8; 32],
    ) -> Result<(OwnedShare, SharedSecret), TransportError> {
        let mut reply = OwnedShare::zeroed(self.group, false)?;
        let shared = self.server_agree_into(seed, &mut reply.bytes)?;
        Ok((reply, shared))
    }
}

#[cfg(all(test, feature = "secp384r1", feature = "secp384r1mlkem1024"))]
pub(super) fn test_p384_hybrid_offer(
    seed: &[u8; 32],
) -> Result<[u8; P384_HYBRID_OFFER_LEN], TransportError> {
    let mut out = [0; P384_HYBRID_OFFER_LEN];
    hybrid_p384::offer(seed, &mut out)?;
    Ok(out)
}
