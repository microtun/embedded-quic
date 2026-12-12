//! Hybrid ECDHE/ML-KEM key exchanges.

#[cfg(feature = "secp256r1mlkem768")]
use super::mlkem::hybrid_p256_kem;
#[cfg(feature = "secp384r1mlkem1024")]
use super::mlkem::hybrid_p384_kem;
use super::*;

#[cfg(nist_hybrid)]
macro_rules! nist_hybrid {
    ($module:ident, $curve:ident, $kem:ident, $domain:literal,
        $scalar_len:expr, $point_len:expr, $ek_len:expr, $ct_len:expr) => {
        pub(super) mod $module {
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

            /// Write our share into `out`: the ECDHE point, then the
            /// ML-KEM encapsulation key.
            pub(in crate::tls::kex) fn offer(
                seed: &[u8; 32],
                out: &mut [u8; OFFER_LEN],
            ) -> Result<(), TransportError> {
                let sk = scalar(seed)?;
                let (point, ek) = out.split_at_mut($point_len);
                point.copy_from_slice(sk.public_key().to_sec1_point(false).as_bytes());
                $kem::offer(seed, ek.try_into().unwrap());
                Ok(())
            }

            pub(in crate::tls::kex) fn client_agree(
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

            /// Write our reply into `out`: the ECDHE point, then the
            /// ML-KEM ciphertext.
            pub(in crate::tls::kex) fn server_agree(
                seed: &[u8; 32],
                offer: &[u8; OFFER_LEN],
                shared: &mut SharedSecret,
                out: &mut [u8; REPLY_LEN],
            ) -> Result<(), TransportError> {
                let sk = scalar(seed)?;
                let (point, ek) = offer.split_at($point_len);
                ecdhe(&sk, point, shared)?;
                let (out_point, ct) = out.split_at_mut($point_len);
                $kem::server_agree(seed, ek.try_into().unwrap(), shared, ct.try_into().unwrap())?;
                out_point.copy_from_slice(sk.public_key().to_sec1_point(false).as_bytes());
                Ok(())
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
    P256_SECRET_LEN,
    P256_SHARE_LEN,
    MLKEM768_EK_LEN,
    MLKEM768_CT_LEN
);
#[cfg(feature = "secp384r1mlkem1024")]
nist_hybrid!(
    hybrid_p384,
    p384,
    hybrid_p384_kem,
    b"mquic SecP384r1MLKEM1024 ECDHE v1",
    P384_SECRET_LEN,
    P384_SHARE_LEN,
    MLKEM1024_EK_LEN,
    MLKEM1024_CT_LEN
);

// X25519MLKEM768 (RFC 10024) puts ML-KEM-768 first, then X25519, in both
// shares and the shared secret. The client keeps only the 32-byte seed between
// ClientHello and ServerHello and re-expands the ML-KEM decapsulation key from
// it, rather than holding a 2400-byte key.
#[cfg(feature = "x25519mlkem768")]
pub(super) mod x25519 {
    use super::super::mlkem::hybrid_x25519_kem as kem;
    use super::*;

    // Same domain as `hybrid_x25519_kem`, distinct label. Independent of the
    // plain X25519 group's scalar.
    pub(in crate::tls::kex) fn scalar(seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        let prk = Zeroizing::new(hkdf_extract(b"mquic X25519MLKEM768 ephemeral key v1", seed));
        let mut sk = Zeroizing::new([0; 32]);
        hkdf_expand_label(&*prk, b"x25519", &[], &mut *sk);
        sk
    }

    /// Write our share into `out`: the ML-KEM encapsulation key, then the
    /// X25519 public key.
    pub(in crate::tls::kex) fn offer(seed: &[u8; 32], out: &mut [u8; HYBRID_CLIENT_SHARE_LEN]) {
        let (ek, x) = out.split_at_mut(MLKEM768_EK_LEN);
        kem::offer(seed, ek.try_into().unwrap());
        x.copy_from_slice(&x25519_base(&scalar(seed)));
    }

    pub(in crate::tls::kex) fn client_agree(
        seed: &[u8; 32],
        reply: &[u8; HYBRID_SERVER_SHARE_LEN],
        shared: &mut SharedSecret,
    ) -> Result<(), TransportError> {
        let (ct, peer) = reply.split_at(MLKEM768_CT_LEN);
        let mut x = Zeroizing::new(x25519_shared(&scalar(seed), peer.try_into().unwrap())?);
        kem::client_agree(seed, ct.try_into().unwrap(), shared);
        shared.push(&mut *x);
        Ok(())
    }

    /// Write our reply into `out`: the ML-KEM ciphertext, then the X25519
    /// public key.
    pub(in crate::tls::kex) fn server_agree(
        seed: &[u8; 32],
        offer: &[u8; HYBRID_CLIENT_SHARE_LEN],
        shared: &mut SharedSecret,
        out: &mut [u8; HYBRID_SERVER_SHARE_LEN],
    ) -> Result<(), TransportError> {
        let sk = scalar(seed);
        let (ek, peer) = offer.split_at(MLKEM768_EK_LEN);
        let mut x = Zeroizing::new(x25519_shared(&sk, peer.try_into().unwrap())?);
        let (ct, x_out) = out.split_at_mut(MLKEM768_CT_LEN);
        kem::server_agree(seed, ek.try_into().unwrap(), shared, ct.try_into().unwrap())?;
        shared.push(&mut *x);
        x_out.copy_from_slice(&x25519_base(&sk));
        Ok(())
    }
}
