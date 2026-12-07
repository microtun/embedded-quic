//! Classical ECDHE and shared curve helpers.

use super::*;
#[cfg(curve25519)]
use curve25519_dalek::montgomery::MontgomeryPoint;
#[cfg(curve25519)]
use subtle::ConstantTimeEq;

// Separate the X25519 scalar from the existing P-256 scalar even when the
// caller supplies a single ephemeral secret through the public TLS API.
#[cfg(feature = "x25519")]
pub(super) fn x25519_scalar(seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    // This label is local to ephemeral key generation. Peers receive only
    // the public share; they do not derive their keys with this label.
    Zeroizing::new(hkdf_extract(b"mquic X25519 ephemeral key v1", seed))
}

#[cfg(curve25519)]
pub(super) fn x25519_base(scalar: &[u8; 32]) -> [u8; X25519_SHARE_LEN] {
    MontgomeryPoint::mul_base_clamped(*scalar).to_bytes()
}

// The connection samples a valid scalar with rejection sampling before TLS starts.
#[cfg(feature = "secp256r1")]
pub(super) fn p256_public(secret: &[u8; 32]) -> Result<[u8; P256_SHARE_LEN], TransportError> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    let sk = p256::SecretKey::from_slice(secret)
        .map_err(|_| TransportError::internal("invalid ecdhe scalar"))?;
    let mut out = [0u8; P256_SHARE_LEN];
    out.copy_from_slice(sk.public_key().to_sec1_point(false).as_bytes());
    Ok(out)
}

// TLS requires rejection of the all-zero result (RFC 8446 §7.4.2), for the
// hybrid group's X25519 part as well (draft-ietf-tls-ecdhe-mlkem §4.3).
#[cfg(curve25519)]
pub(super) fn x25519_shared(
    secret: &[u8; 32],
    peer: &[u8; X25519_SHARE_LEN],
) -> Result<[u8; X25519_SHARE_LEN], TransportError> {
    let shared = MontgomeryPoint(*peer).mul_clamped(*secret).to_bytes();
    if bool::from(shared.ct_eq(&[0; 32])) {
        return Err(illegal("tls: all-zero X25519 shared secret"));
    }
    Ok(shared)
}

/// ECDHE shared secret: the x-coordinate (RFC 8446 §7.4.2). The peer's share
/// must be an uncompressed point on the curve (checked by `from_sec1_bytes`).
#[cfg(feature = "secp256r1")]
pub(super) fn p256_shared(
    secret: &[u8; 32],
    peer: &[u8; P256_SHARE_LEN],
) -> Result<[u8; P256_SECRET_LEN], TransportError> {
    if peer[0] != 0x04 {
        return Err(illegal("tls: P-256 share not uncompressed"));
    }
    let pk = p256::PublicKey::from_sec1_bytes(peer)
        .map_err(|_| illegal("tls: P-256 share not on curve"))?;
    let sk = p256::SecretKey::from_slice(secret)
        .map_err(|_| TransportError::internal("ecdhe secret"))?;
    let ss = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
    let mut out = [0u8; P256_SECRET_LEN];
    out.copy_from_slice(ss.raw_secret_bytes());
    Ok(out)
}

// Derive a full-width scalar from the 32-byte ephemeral seed, using a
// domain distinct from SecP384r1MLKEM1024. Rejection sampling matches the
// NIST hybrid construction; do not reduce modulo the curve order.
#[cfg(feature = "secp384r1")]
pub(super) fn p384_scalar(seed: &[u8; 32]) -> Result<p384::SecretKey, TransportError> {
    let prk = Zeroizing::new(hkdf_extract(b"mquic secp384r1 ECDHE v1", seed));
    let mut candidate = Zeroizing::new([0u8; P384_SECRET_LEN]);
    for counter in 0u8..16 {
        hkdf_expand_label(&*prk, b"ecdhe scalar", &[counter], &mut *candidate);
        if let Ok(sk) = p384::SecretKey::from_slice(&*candidate) {
            return Ok(sk);
        }
    }
    Err(TransportError::internal("tls: invalid P-384 ECDHE scalar"))
}

#[cfg(feature = "secp384r1")]
pub(super) fn p384_point(sk: &p384::SecretKey) -> [u8; P384_SHARE_LEN] {
    use p384::elliptic_curve::sec1::ToSec1Point;
    let mut out = [0u8; P384_SHARE_LEN];
    out.copy_from_slice(sk.public_key().to_sec1_point(false).as_bytes());
    out
}

#[cfg(feature = "secp384r1")]
pub(in crate::tls) fn p384_public(seed: &[u8; 32]) -> Result<[u8; P384_SHARE_LEN], TransportError> {
    Ok(p384_point(&p384_scalar(seed)?))
}

/// RFC 8446 §§4.2.8.2 and 7.4.2: an uncompressed point on P-384,
/// yielding the fixed-width 48-byte x-coordinate (including leading zeros).
#[cfg(feature = "secp384r1")]
pub(super) fn p384_agree(
    sk: &p384::SecretKey,
    peer: &[u8; P384_SHARE_LEN],
    shared: &mut SharedSecret,
) -> Result<(), TransportError> {
    if peer[0] != 0x04 {
        return Err(illegal("tls: P-384 share not uncompressed"));
    }
    let pk = p384::PublicKey::from_sec1_bytes(peer)
        .map_err(|_| illegal("tls: P-384 share not on curve"))?;
    let ss = p384::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
    let mut part = Zeroizing::new([0u8; P384_SECRET_LEN]);
    part.copy_from_slice(ss.raw_secret_bytes());
    shared.push(&mut *part);
    Ok(())
}
