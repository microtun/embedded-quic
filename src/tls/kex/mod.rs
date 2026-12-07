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
}

pub(super) const GROUPS: &[GroupInfo] = &[
    #[cfg(feature = "secp384r1mlkem1024")]
    GroupInfo {
        id: SECP384R1MLKEM1024,
        client_share_len: P384_HYBRID_OFFER_LEN,
        server_share_len: P384_HYBRID_REPLY_LEN,
        shared_secret_len: P384_SECRET_LEN + MLKEM_SECRET_LEN,
    },
    #[cfg(feature = "x25519mlkem768")]
    GroupInfo {
        id: X25519MLKEM768,
        client_share_len: HYBRID_CLIENT_SHARE_LEN,
        server_share_len: HYBRID_SERVER_SHARE_LEN,
        shared_secret_len: X25519_SHARE_LEN + MLKEM_SECRET_LEN,
    },
    #[cfg(feature = "secp256r1mlkem768")]
    GroupInfo {
        id: SECP256R1MLKEM768,
        client_share_len: P256_HYBRID_OFFER_LEN,
        server_share_len: P256_HYBRID_REPLY_LEN,
        shared_secret_len: P256_SECRET_LEN + MLKEM_SECRET_LEN,
    },
    #[cfg(feature = "ml-kem-1024")]
    GroupInfo {
        id: MLKEM1024,
        client_share_len: MLKEM1024_EK_LEN,
        server_share_len: MLKEM1024_CT_LEN,
        shared_secret_len: MLKEM_SECRET_LEN,
    },
    #[cfg(feature = "ml-kem-768")]
    GroupInfo {
        id: MLKEM768,
        client_share_len: MLKEM768_EK_LEN,
        server_share_len: MLKEM768_CT_LEN,
        shared_secret_len: MLKEM_SECRET_LEN,
    },
    #[cfg(feature = "secp384r1")]
    GroupInfo {
        id: SECP384R1,
        client_share_len: P384_SHARE_LEN,
        server_share_len: P384_SHARE_LEN,
        shared_secret_len: P384_SECRET_LEN,
    },
    #[cfg(feature = "x25519")]
    GroupInfo {
        id: X25519,
        client_share_len: X25519_SHARE_LEN,
        server_share_len: X25519_SHARE_LEN,
        shared_secret_len: X25519_SHARE_LEN,
    },
    #[cfg(feature = "secp256r1")]
    GroupInfo {
        id: SECP256R1,
        client_share_len: P256_SHARE_LEN,
        server_share_len: P256_SHARE_LEN,
        shared_secret_len: P256_SECRET_LEN,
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

// Shares are public values and need no zeroization. KEM groups have
// distinct offer and reply variants even when their lengths coincide.
#[allow(clippy::large_enum_variant)]
pub(super) enum KeyShare {
    #[cfg(feature = "secp384r1mlkem1024")]
    P384HybridOffer([u8; P384_HYBRID_OFFER_LEN]),
    #[cfg(feature = "secp384r1mlkem1024")]
    P384HybridReply([u8; P384_HYBRID_REPLY_LEN]),
    #[cfg(feature = "secp256r1mlkem768")]
    P256HybridOffer([u8; P256_HYBRID_OFFER_LEN]),
    #[cfg(feature = "secp256r1mlkem768")]
    P256HybridReply([u8; P256_HYBRID_REPLY_LEN]),
    /// ClientHello: ML-KEM-768 encapsulation key, then X25519 public key.
    #[cfg(feature = "x25519mlkem768")]
    HybridOffer([u8; HYBRID_CLIENT_SHARE_LEN]),
    /// ServerHello: ML-KEM-768 ciphertext, then X25519 public key.
    #[cfg(feature = "x25519mlkem768")]
    HybridReply([u8; HYBRID_SERVER_SHARE_LEN]),
    #[cfg(feature = "ml-kem-768")]
    MlKem768Offer([u8; MLKEM768_EK_LEN]),
    #[cfg(feature = "ml-kem-768")]
    MlKem768Reply([u8; MLKEM768_CT_LEN]),
    #[cfg(feature = "ml-kem-1024")]
    MlKem1024Offer([u8; MLKEM1024_EK_LEN]),
    #[cfg(feature = "ml-kem-1024")]
    MlKem1024Reply([u8; MLKEM1024_CT_LEN]),
    #[cfg(feature = "x25519")]
    X25519([u8; X25519_SHARE_LEN]),
    #[cfg(feature = "secp256r1")]
    P256([u8; P256_SHARE_LEN]),
    #[cfg(feature = "secp384r1")]
    P384([u8; P384_SHARE_LEN]),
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

impl KeyShare {
    pub(super) fn group(&self) -> u16 {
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
    pub(super) fn parse(
        group: u16,
        bytes: &[u8],
        from_client: bool,
    ) -> Result<Self, TransportError> {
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
    pub(super) fn client_offer(group: u16, seed: &[u8; 32]) -> Result<Self, TransportError> {
        match group {
            #[cfg(feature = "secp384r1mlkem1024")]
            SECP384R1MLKEM1024 => hybrid_p384::offer(seed).map(Self::P384HybridOffer),
            #[cfg(feature = "secp256r1mlkem768")]
            SECP256R1MLKEM768 => hybrid_p256::offer(seed).map(Self::P256HybridOffer),
            #[cfg(feature = "x25519mlkem768")]
            X25519MLKEM768 => Ok(Self::HybridOffer(x25519_hybrid::offer(seed))),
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
    pub(super) fn client_agree(
        server_share: &Self,
        seed: &[u8; 32],
    ) -> Result<SharedSecret, TransportError> {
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
            Self::HybridReply(reply) => x25519_hybrid::client_agree(seed, reply, &mut shared)?,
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
    pub(super) fn server_agree(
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
                Self::HybridReply(x25519_hybrid::server_agree(seed, offer, &mut shared)?)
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

    pub(super) fn write(&self, w: &mut Writer<'_>) -> Result<(), BufferFull> {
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

#[cfg(all(test, feature = "secp384r1", feature = "secp384r1mlkem1024"))]
pub(super) fn test_p384_hybrid_offer(
    seed: &[u8; 32],
) -> Result<[u8; P384_HYBRID_OFFER_LEN], TransportError> {
    hybrid_p384::offer(seed)
}
