//! Raw public key identities (RFC 7250) and TLS 1.3 CertificateVerify signatures.
//!
//! * `ecdsa-p256`: ecdsa_secp256r1_sha256 with an id-ecPublicKey/secp256r1 SPKI (RFC 5480).
//! * `ecdsa-p384`: ecdsa_secp384r1_sha384 with an id-ecPublicKey/secp384r1 SPKI (RFC 5480).
//! * `ed25519`: ed25519 (RFC 8446 §4.2.3) with an id-Ed25519 SPKI (RFC 8410).
//!
//! Raw public key peers are pinned by the SHA-256 digest of their DER
//! SubjectPublicKeyInfo. The digest has the same size for every algorithm.

use der::{Decode, Encode, asn1::BitStringRef};
#[cfg(ecdsa)]
use der::{Tag, asn1::AnyRef};
use sha2::{Digest, Sha256};
use spki::{AlgorithmIdentifierRef, ObjectIdentifier, SubjectPublicKeyInfoRef};

use crate::tls::alert;
use crate::types::TransportError;

/// TLS SignatureScheme for ECDSA over P-256 with SHA-256 (RFC 8446 §4.2.3).
#[cfg(feature = "ecdsa-p256")]
pub(crate) const ECDSA_P256_SHA256: u16 = 0x0403;
/// TLS SignatureScheme for ECDSA over P-384 with SHA-384 (RFC 8446 §4.2.3).
#[cfg(feature = "ecdsa-p384")]
pub(crate) const ECDSA_P384_SHA384: u16 = 0x0503;
/// TLS SignatureScheme for Ed25519 (RFC 8446 §4.2.3).
#[cfg(feature = "ed25519")]
pub(crate) const ED25519: u16 = 0x0807;

/// Enabled signature schemes in local preference order, with encoding limits.
#[derive(Clone, Copy)]
struct SchemeInfo {
    id: u16,
    spki_len: usize,
    sig_len: usize,
}

const SIGNATURES: &[SchemeInfo] = &[
    #[cfg(feature = "ecdsa-p384")]
    SchemeInfo {
        id: ECDSA_P384_SHA384,
        spki_len: 120,
        sig_len: 104,
    },
    #[cfg(feature = "ed25519")]
    SchemeInfo {
        id: ED25519,
        spki_len: 44,
        sig_len: 64,
    },
    #[cfg(feature = "ecdsa-p256")]
    SchemeInfo {
        id: ECDSA_P256_SHA256,
        spki_len: 91,
        sig_len: 72,
    },
];

/// Enabled TLS signature scheme IDs, in local preference order.
pub(crate) const SCHEMES: &[u16] = &{
    let mut ids = [0; SIGNATURES.len()];
    let mut i = 0;
    while i < SIGNATURES.len() {
        ids[i] = SIGNATURES[i].id;
        i += 1;
    }
    ids
};

// RFC 5480 and RFC 8410. Only named curves and absent parameters for
// Ed25519 are accepted.
#[cfg(ecdsa)]
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
#[cfg(feature = "ecdsa-p256")]
static P256_CURVE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
#[cfg(feature = "ecdsa-p384")]
static P384_CURVE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
#[cfg(feature = "ed25519")]
const ED25519_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

#[cfg(ecdsa)]
fn ec_algorithm(curve: &'static ObjectIdentifier) -> AlgorithmIdentifierRef<'static> {
    AlgorithmIdentifierRef {
        oid: EC_PUBLIC_KEY,
        parameters: Some(AnyRef::new(Tag::ObjectIdentifier, curve.as_bytes()).expect("curve OID")),
    }
}

#[cfg(feature = "ed25519")]
fn parameterless_algorithm(oid: ObjectIdentifier) -> AlgorithmIdentifierRef<'static> {
    AlgorithmIdentifierRef {
        oid,
        parameters: None,
    }
}

// Keep the original P-256-sized minimum even in Ed25519-only builds.
const ENCODING_BUDGET: (usize, usize) = {
    let mut spki = 91;
    let mut sig = 72;
    let mut i = 0;
    while i < SIGNATURES.len() {
        let scheme = SIGNATURES[i];
        if scheme.spki_len > spki {
            spki = scheme.spki_len;
        }
        if scheme.sig_len > sig {
            sig = scheme.sig_len;
        }
        i += 1;
    }
    (spki, sig)
};

/// Capacity for the largest enabled SPKI encoding.
pub(crate) const MAX_SPKI_LEN: usize = ENCODING_BUDGET.0;
/// Capacity for the largest enabled signature encoding.
pub(crate) const MAX_SIG_LEN: usize = ENCODING_BUDGET.1;

enum SigningKey {
    #[cfg(feature = "ecdsa-p256")]
    P256(p256::ecdsa::SigningKey),
    #[cfg(feature = "ecdsa-p384")]
    P384(p384::ecdsa::SigningKey),
    #[cfg(feature = "ed25519")]
    Ed25519(ed25519_dalek::SigningKey),
}

/// A key pair presented as a raw public key (RFC 7250).
///
/// Raw-public-key peers pin an identity by [`spki_sha256`](Self::spki_sha256).
pub struct Identity {
    key: SigningKey,
    spki: [u8; MAX_SPKI_LEN],
    spki_len: u16,
    spki_sha256: [u8; 32],
}

impl Identity {
    /// A P-256 identity from a 32-byte big-endian private scalar. Returns
    /// `None` unless the scalar is in `1..n`. Signs with ecdsa_secp256r1_sha256.
    #[cfg(feature = "ecdsa-p256")]
    pub fn from_p256_secret(secret: &[u8; 32]) -> Option<Self> {
        let key = p256::ecdsa::SigningKey::from_slice(secret).ok()?;
        let point = key.verifying_key().to_sec1_point(false);
        Some(Self::new(
            SigningKey::P256(key),
            ec_algorithm(&P256_CURVE),
            point.as_bytes(),
        ))
    }

    /// A P-384 identity from a 48-byte big-endian private scalar. Returns
    /// `None` unless the scalar is in `1..n`. Signs with ecdsa_secp384r1_sha384.
    #[cfg(feature = "ecdsa-p384")]
    pub fn from_p384_secret(secret: &[u8; 48]) -> Option<Self> {
        let key = p384::ecdsa::SigningKey::from_slice(secret).ok()?;
        let point = key.verifying_key().to_sec1_point(false);
        Some(Self::new(
            SigningKey::P384(key),
            ec_algorithm(&P384_CURVE),
            point.as_bytes(),
        ))
    }

    /// An Ed25519 identity from a 32-byte private key (RFC 8032 §5.1.5).
    /// Every value is valid. Signs with ed25519.
    #[cfg(feature = "ed25519")]
    pub fn from_ed25519_secret(secret: &[u8; 32]) -> Self {
        let key = ed25519_dalek::SigningKey::from_bytes(secret);
        let public = key.verifying_key().to_bytes();
        Self::new(
            SigningKey::Ed25519(key),
            parameterless_algorithm(ED25519_OID),
            &public,
        )
    }

    fn new(key: SigningKey, algorithm: AlgorithmIdentifierRef<'_>, public: &[u8]) -> Self {
        let mut spki = [0u8; MAX_SPKI_LEN];
        let len = SubjectPublicKeyInfoRef {
            algorithm,
            subject_public_key: BitStringRef::from_bytes(public).expect("public key length"),
        }
        .encode_to_slice(&mut spki)
        .expect("SPKI capacity covers all enabled algorithms")
        .len();
        let spki_sha256 = Sha256::digest(&spki[..len]).into();
        Self {
            key,
            spki,
            spki_len: len as u16,
            spki_sha256,
        }
    }

    /// DER SubjectPublicKeyInfo, as sent in a raw-public-key Certificate
    /// message.
    pub fn spki_der(&self) -> &[u8] {
        &self.spki[..usize::from(self.spki_len)]
    }

    /// SHA-256 of [`spki_der`](Self::spki_der): the value peers list in
    /// `PeerAuth::Pinned`.
    pub fn spki_sha256(&self) -> [u8; 32] {
        self.spki_sha256
    }

    /// The TLS SignatureScheme this identity signs with.
    pub(crate) fn scheme(&self) -> u16 {
        match self.key {
            #[cfg(feature = "ecdsa-p256")]
            SigningKey::P256(_) => ECDSA_P256_SHA256,
            #[cfg(feature = "ecdsa-p384")]
            SigningKey::P384(_) => ECDSA_P384_SHA384,
            #[cfg(feature = "ed25519")]
            SigningKey::Ed25519(_) => ED25519,
        }
    }

    /// Sign `msg` for CertificateVerify; returns the signature length.
    pub(crate) fn sign(
        &self,
        msg: &[u8],
        out: &mut [u8; MAX_SIG_LEN],
    ) -> Result<usize, TransportError> {
        match &self.key {
            #[cfg(feature = "ecdsa-p256")]
            SigningKey::P256(key) => {
                use p256::ecdsa::signature::Signer;
                let sig: p256::ecdsa::Signature = key
                    .try_sign(msg)
                    .map_err(|_| TransportError::internal("sign"))?;
                let der = sig.to_der();
                let der = der.as_bytes();
                out[..der.len()].copy_from_slice(der);
                Ok(der.len())
            }
            #[cfg(feature = "ecdsa-p384")]
            SigningKey::P384(key) => {
                use p384::ecdsa::signature::Signer;
                let sig: p384::ecdsa::Signature = key
                    .try_sign(msg)
                    .map_err(|_| TransportError::internal("sign"))?;
                let der = sig.to_der();
                let der = der.as_bytes();
                out[..der.len()].copy_from_slice(der);
                Ok(der.len())
            }
            #[cfg(feature = "ed25519")]
            SigningKey::Ed25519(key) => {
                use ed25519_dalek::Signer;
                let sig = key
                    .try_sign(msg)
                    .map_err(|_| TransportError::internal("sign"))?
                    .to_bytes();
                out[..sig.len()].copy_from_slice(&sig);
                Ok(sig.len())
            }
        }
    }
}

/// A validated peer key taken from its Certificate message.
pub(crate) enum PeerKey {
    #[cfg(feature = "ecdsa-p256")]
    P256(p256::ecdsa::VerifyingKey),
    #[cfg(feature = "ecdsa-p384")]
    P384(p384::ecdsa::VerifyingKey),
    #[cfg(feature = "ed25519")]
    Ed25519(ed25519_dalek::VerifyingKey),
}

#[cfg(classical_signature)]
fn bad_certificate(reason: &'static str) -> TransportError {
    TransportError::tls(alert::BAD_CERTIFICATE, reason)
}

impl PeerKey {
    /// Parse a peer's DER SPKI. Only exact encodings of enabled algorithms
    /// are accepted, and the key itself must be valid.
    pub(crate) fn from_spki(spki: &[u8]) -> Result<Self, TransportError> {
        let unsupported = || {
            TransportError::tls(
                alert::UNSUPPORTED_CERTIFICATE,
                "tls: unsupported RPK algorithm",
            )
        };
        let spki = SubjectPublicKeyInfoRef::from_der(spki).map_err(|_| unsupported())?;
        let key = spki.subject_public_key.as_bytes().ok_or_else(unsupported)?;
        let algorithm = spki.algorithm;
        #[cfg(feature = "ecdsa-p256")]
        if algorithm == ec_algorithm(&P256_CURVE) && key.len() == 65 {
            return p256::ecdsa::VerifyingKey::from_sec1_bytes(key)
                .map(Self::P256)
                .map_err(|_| bad_certificate("tls: invalid P-256 point"));
        }
        #[cfg(feature = "ecdsa-p384")]
        if algorithm == ec_algorithm(&P384_CURVE) && key.len() == 97 {
            return p384::ecdsa::VerifyingKey::from_sec1_bytes(key)
                .map(Self::P384)
                .map_err(|_| bad_certificate("tls: invalid P-384 point"));
        }
        #[cfg(feature = "ed25519")]
        if algorithm == parameterless_algorithm(ED25519_OID)
            && let Ok(key) = <&[u8; 32]>::try_from(key)
        {
            return ed25519_dalek::VerifyingKey::from_bytes(key)
                .map(Self::Ed25519)
                .map_err(|_| bad_certificate("tls: invalid Ed25519 key"));
        }
        Err(unsupported())
    }

    /// The only SignatureScheme this key may use.
    pub(crate) fn scheme(&self) -> u16 {
        match self {
            #[cfg(feature = "ecdsa-p256")]
            Self::P256(_) => ECDSA_P256_SHA256,
            #[cfg(feature = "ecdsa-p384")]
            Self::P384(_) => ECDSA_P384_SHA384,
            #[cfg(feature = "ed25519")]
            Self::Ed25519(_) => ED25519,
        }
    }

    /// Verify a CertificateVerify signature made with [`scheme`](Self::scheme).
    pub(crate) fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), TransportError> {
        let failed = || TransportError::tls(alert::DECRYPT_ERROR, "tls: CertificateVerify failed");
        match self {
            #[cfg(feature = "ecdsa-p256")]
            Self::P256(key) => {
                use p256::ecdsa::signature::Verifier;
                let sig = p256::ecdsa::Signature::from_der(sig)
                    .map_err(|_| TransportError::tls(alert::DECODE_ERROR, "tls: bad sig"))?;
                key.verify(msg, &sig).map_err(|_| failed())
            }
            #[cfg(feature = "ecdsa-p384")]
            Self::P384(key) => {
                use p384::ecdsa::signature::Verifier;
                let sig = p384::ecdsa::Signature::from_der(sig)
                    .map_err(|_| TransportError::tls(alert::DECODE_ERROR, "tls: bad sig"))?;
                key.verify(msg, &sig).map_err(|_| failed())
            }
            #[cfg(feature = "ed25519")]
            Self::Ed25519(key) => {
                let sig = <&[u8; 64]>::try_from(sig)
                    .map_err(|_| TransportError::tls(alert::DECODE_ERROR, "tls: bad sig"))?;
                // Strict verification rejects non-canonical signatures and
                // small-order keys, which RFC 8032 verification would accept.
                key.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig))
                    .map_err(|_| failed())
            }
        }
    }
}

/// SHA-256 of a DER SPKI, as compared against `PeerAuth::Pinned`.
pub(crate) fn spki_sha256(spki: &[u8]) -> [u8; 32] {
    Sha256::digest(spki).into()
}

/// One identity per enabled algorithm, derived from `byte`; the first is the
/// default used by tests that need only one.
#[cfg(test)]
pub(crate) extern crate std;

#[cfg(test)]
pub(crate) fn test_identities(byte: u8) -> std::vec::Vec<Identity> {
    #[cfg(any(feature = "ecdsa-p256", feature = "ed25519"))]
    let secret = [byte; 32];
    std::vec![
        #[cfg(feature = "ecdsa-p256")]
        Identity::from_p256_secret(&secret).unwrap(),
        #[cfg(feature = "ecdsa-p384")]
        Identity::from_p384_secret(&[byte; 48]).unwrap(),
        #[cfg(feature = "ed25519")]
        Identity::from_ed25519_secret(&secret),
    ]
}

#[cfg(test)]
pub(crate) fn test_identity(byte: u8) -> Identity {
    test_identities(byte).swap_remove(0)
}

/// Let `server` present `identity` as a raw public key.
#[cfg(test)]
pub(crate) fn test_serve<'a>(server: &mut crate::Config<'a>, identity: &'a Identity) {
    server.identity = Some(identity);
}

/// Pin the server identity for a test client.
#[cfg(test)]
pub(crate) fn test_trust(client: &mut crate::Config<'_>, identity: &Identity) {
    let pins = std::boxed::Box::leak(std::boxed::Box::new([identity.spki_sha256()]));
    client.peer_auth = crate::PeerAuth::Pinned(pins);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::code::CRYPTO_ERROR;

    #[test]
    fn signature_metadata_matches_enabled_identities() {
        let identities = test_identities(1);
        assert_eq!(identities.len(), SCHEMES.len());
        for scheme in SIGNATURES {
            let identity = identities
                .iter()
                .find(|id| id.scheme() == scheme.id)
                .unwrap();
            assert_eq!(identity.spki_der().len(), scheme.spki_len);
            let mut sig = [0; MAX_SIG_LEN];
            let n = identity.sign(b"signature metadata", &mut sig).unwrap();
            assert!(n <= scheme.sig_len);
        }
    }

    fn alert_code(alert: u8) -> u64 {
        CRYPTO_ERROR + u64::from(alert)
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn ed25519_spki_matches_rfc8410_example() {
        // RFC 8410 §10.3 private key and §10.1 SubjectPublicKeyInfo.
        let secret: [u8; 32] =
            hex::decode("d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842")
                .unwrap()
                .try_into()
                .unwrap();
        let id = Identity::from_ed25519_secret(&secret);
        assert_eq!(
            hex::encode(id.spki_der()),
            "302a300506032b657003210019bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1"
        );
        assert_eq!(id.scheme(), 0x0807);
    }

    #[cfg(feature = "ecdsa-p256")]
    #[test]
    fn p256_identity_rejects_out_of_range_scalars() {
        assert!(Identity::from_p256_secret(&[0; 32]).is_none());
        assert!(Identity::from_p256_secret(&[0xff; 32]).is_none());
        assert_eq!(
            Identity::from_p256_secret(&[1; 32]).unwrap().scheme(),
            0x0403
        );
    }

    #[cfg(feature = "ecdsa-p384")]
    #[test]
    fn p384_identity_rejects_out_of_range_scalars() {
        assert!(Identity::from_p384_secret(&[0; 48]).is_none());
        assert!(Identity::from_p384_secret(&[0xff; 48]).is_none());
        assert_eq!(
            Identity::from_p384_secret(&[1; 48]).unwrap().scheme(),
            0x0503
        );
    }

    // Independently generated with Python cryptography (OpenSSL backend).
    #[cfg(feature = "ecdsa-p384")]
    #[test]
    fn p384_spki_and_sha384_signature_vector() {
        let id = Identity::from_p384_secret(&[7; 48]).unwrap();
        assert_eq!(id.spki_der().len(), 120);
        assert_eq!(
            hex::encode(id.spki_sha256()),
            "959b1ecfdd101c37c9416a533df0aff9e1dfecb638369c851fe1106785639a93"
        );
        let sig = hex::decode(concat!(
            "3064023011e2d09cae1b662ffef1e88a68a120dd22a155e9482cd3130ceb0a53c45944e766a79f611d789620a429523c6a7839eb",
            "02304e66e7de305ca8881d6d8c983160fc8718c606d63e145f3461adf4971ea60190245c8387e6e96cc732abbb34c788a2ed"
        ))
        .unwrap();
        let peer = PeerKey::from_spki(id.spki_der()).ok().unwrap();
        peer.verify(b"transcript", &sig).unwrap();
        assert!(peer.verify(b"transcripT", &sig).is_err());
    }

    // ML-DSA is not supported; an id-ML-DSA-44 SPKI (RFC 9881) is refused.
    #[test]
    fn ml_dsa_44_spki_unsupported() {
        let mut spki = hex::decode("30820532300b06096086480165030403110382052100").unwrap();
        spki.extend_from_slice(&[0; 1312]);
        let err = PeerKey::from_spki(&spki).err().unwrap();
        assert_eq!(err.code, alert_code(alert::UNSUPPORTED_CERTIFICATE));
    }

    #[test]
    fn spki_round_trip_sign_and_verify() {
        for id in test_identities(7) {
            assert_eq!(id.spki_sha256(), spki_sha256(id.spki_der()));
            let key = PeerKey::from_spki(id.spki_der()).ok().unwrap();
            assert_eq!(key.scheme(), id.scheme());
            let mut sig = [0u8; MAX_SIG_LEN];
            let n = id.sign(b"transcript", &mut sig).unwrap();
            key.verify(b"transcript", &sig[..n]).unwrap();
            let err = key.verify(b"transcripT", &sig[..n]).unwrap_err();
            assert_eq!(err.code, alert_code(alert::DECRYPT_ERROR));
            sig[n - 1] ^= 1;
            assert!(key.verify(b"transcript", &sig[..n]).is_err());
            let err = key.verify(b"transcript", &sig[..n - 1]).unwrap_err();
            assert!(
                err.code == alert_code(alert::DECODE_ERROR)
                    || err.code == alert_code(alert::DECRYPT_ERROR)
            );
        }
    }

    #[test]
    fn malformed_spkis_are_rejected() {
        for id in test_identities(7) {
            let spki = id.spki_der();
            let mut long = std::vec::Vec::from(spki);
            long.push(0);
            for bad in [&spki[..spki.len() - 1], &long[..], &spki[1..]] {
                let err = PeerKey::from_spki(bad).err().unwrap();
                assert_eq!(err.code, alert_code(alert::UNSUPPORTED_CERTIFICATE));
            }
            // Corrupt the algorithm identifier's OID.
            let mut oid = std::vec::Vec::from(spki);
            oid[6] ^= 1;
            assert!(PeerKey::from_spki(&oid).is_err());
        }
    }

    #[cfg(feature = "ecdsa-p256")]
    #[test]
    fn p256_point_off_curve_is_bad_certificate() {
        let id = Identity::from_p256_secret(&[7; 32]).unwrap();
        let mut spki = std::vec::Vec::from(id.spki_der());
        let last = spki.len() - 1;
        spki[last] ^= 1;
        let err = PeerKey::from_spki(&spki).err().unwrap();
        assert_eq!(err.code, alert_code(alert::BAD_CERTIFICATE));
    }

    #[cfg(feature = "ecdsa-p384")]
    #[test]
    fn p384_point_off_curve_is_bad_certificate() {
        let id = Identity::from_p384_secret(&[7; 48]).unwrap();
        let mut spki = std::vec::Vec::from(id.spki_der());
        let last = spki.len() - 1;
        spki[last] ^= 1;
        let err = PeerKey::from_spki(&spki).err().unwrap();
        assert_eq!(err.code, alert_code(alert::BAD_CERTIFICATE));
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn ed25519_rejects_small_order_key() {
        // The identity point (y = 1) is a valid encoding of a small-order key.
        let mut spki = std::vec::Vec::from(
            &[
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
            ][..],
        );
        let mut key = [0u8; 32];
        key[0] = 1;
        spki.extend_from_slice(&key);
        let peer = PeerKey::from_spki(&spki).ok().unwrap();
        // Any signature from a small-order key fails strict verification.
        assert!(peer.verify(b"m", &[0; 64]).is_err());
        let mut sig = [0u8; 64];
        sig[0] = 1;
        assert!(peer.verify(b"m", &sig).is_err());
    }

    #[cfg(not(feature = "ed25519"))]
    #[test]
    fn ed25519_spki_unsupported_without_curve25519() {
        let mut spki = std::vec::Vec::from(
            &[
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
            ][..],
        );
        spki.extend_from_slice(&[9; 32]);
        let err = PeerKey::from_spki(&spki).err().unwrap();
        assert_eq!(err.code, alert_code(alert::UNSUPPORTED_CERTIFICATE));
    }

    #[cfg(not(feature = "ecdsa-p256"))]
    #[test]
    fn p256_spki_unsupported_without_p256() {
        let mut spki = std::vec::Vec::from(
            &[
                0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
                0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
            ][..],
        );
        spki.push(4);
        spki.extend_from_slice(&[9; 64]);
        let err = PeerKey::from_spki(&spki).err().unwrap();
        assert_eq!(err.code, alert_code(alert::UNSUPPORTED_CERTIFICATE));
    }

    #[cfg(not(feature = "ecdsa-p384"))]
    #[test]
    fn p384_spki_unsupported_without_feature() {
        let mut spki = hex::decode("3076301006072a8648ce3d020106052b81040022036200").unwrap();
        spki.push(4);
        spki.extend_from_slice(&[9; 96]);
        let err = PeerKey::from_spki(&spki).err().unwrap();
        assert_eq!(err.code, alert_code(alert::UNSUPPORTED_CERTIFICATE));
    }
}

#[cfg(test)]
mod spki_encoding_tests {
    use super::*;

    #[cfg(feature = "ecdsa-p256")]
    const P256_SPKI_PREFIX: [u8; 26] = [
        0x30, 0x59, // SubjectPublicKeyInfo SEQUENCE, 89 content bytes
        0x30, 0x13, // AlgorithmIdentifier SEQUENCE, 19 content bytes
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
        0x01, // id-ecPublicKey (1.2.840.10045.2.1)
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01,
        0x07, // secp256r1 (1.2.840.10045.3.1.7)
        0x03, 0x42,
        0x00, // BIT STRING, 66 content bytes: unused-bit count 0, then the 65-byte point
    ];

    #[cfg(feature = "ecdsa-p384")]
    const P384_SPKI_PREFIX: [u8; 23] = [
        0x30, 0x76, // SubjectPublicKeyInfo SEQUENCE, 118 content bytes
        0x30, 0x10, // AlgorithmIdentifier SEQUENCE, 16 content bytes
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
        0x01, // id-ecPublicKey (1.2.840.10045.2.1)
        0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, // secp384r1 (1.3.132.0.34)
        0x03, 0x62, 0x00, // BIT STRING, 98 content bytes, zero unused bits
    ];

    #[cfg(feature = "ed25519")]
    const ED25519_SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2a, // SubjectPublicKeyInfo SEQUENCE, 42 content bytes
        0x30, 0x05, // AlgorithmIdentifier SEQUENCE, 5 content bytes
        0x06, 0x03, 0x2b, 0x65, 0x70, // id-Ed25519 (1.3.101.112)
        0x03, 0x21, 0x00, // BIT STRING, 33 content bytes: unused-bit count 0, then the key
    ];

    #[test]
    fn identity_encodings_preserve_existing_pin_format() {
        for id in test_identities(7) {
            let (prefix, len): (&[u8], usize) = match id.scheme() {
                #[cfg(feature = "ecdsa-p256")]
                ECDSA_P256_SHA256 => (&P256_SPKI_PREFIX, 65),
                #[cfg(feature = "ecdsa-p384")]
                ECDSA_P384_SHA384 => (&P384_SPKI_PREFIX, 97),
                #[cfg(feature = "ed25519")]
                ED25519 => (&ED25519_SPKI_PREFIX, 32),
                _ => panic!("unknown signature scheme"),
            };
            assert_eq!(id.spki_der().len(), prefix.len() + len);
            assert!(id.spki_der().starts_with(prefix));
            assert!(PeerKey::from_spki(id.spki_der()).is_ok());
        }
    }
}
