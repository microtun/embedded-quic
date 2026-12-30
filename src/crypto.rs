//! QUIC packet protection (RFC 9001 §5) for enabled TLS 1.3 cipher suites.
//!
//! Only raw key material is stored; cipher key schedules
//! are expanded on use to keep per-connection RAM small.

use crate::packet::Version;
use crate::types::MAX_CID_LEN;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::AeadInOut;
use aes_gcm::aead::consts::{U12, U16};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
#[cfg(sha384)]
use sha2::Sha384;
use sha2::digest::block_api::EagerHash;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// AES-128-GCM authentication tag length, including Retry integrity tags (RFC 9001 §5.3, §5.8).
pub const TAG_LEN: usize = 16;
/// AES header protection samples one 16-byte ciphertext block (RFC 9001 §5.4.3).
pub const SAMPLE_LEN: usize = 16;

// Version-specific Initial HKDF salt (RFC 9001 §5.2).
const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
// Public v1 Retry integrity key and nonce (RFC 9001 §5.8).
const RETRY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

// RFC 9369 §3.3.1 and §3.3.3.
const INITIAL_SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

const RETRY_KEY_V2: [u8; 16] = [
    0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92,
];

const RETRY_NONCE_V2: [u8; 12] = [
    0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
];

pub type Secret = [u8; 32];

/// Hash function of a TLS 1.3 cipher suite. SHA-256 is always available:
/// QUIC Initial keys use it whichever suites are enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hash {
    Sha256,
    #[cfg(sha384)]
    Sha384,
}

impl Hash {
    pub(crate) const fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            #[cfg(sha384)]
            Self::Sha384 => 48,
        }
    }
}

/// HKDF-Expand-Label from TLS 1.3 (RFC 8446 §7.1).
fn expand_label<H: EagerHash>(secret: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) {
    let hk = Hkdf::<H>::from_prk(secret).expect("prk length");
    let len = (out.len() as u16).to_be_bytes();
    let llen = [(b"tls13 ".len() + label.len()) as u8];
    let clen = [context.len() as u8];
    hk.expand_multi_info(&[&len, &llen, b"tls13 ", label, &clen, context], out)
        .expect("hkdf output length");
}

/// HKDF-Extract into a traffic secret, wiping the intermediate PRK copy.
fn extract_secret<H: EagerHash>(suite: CipherSuite, salt: &[u8], ikm: &[u8]) -> TrafficSecret {
    let (mut prk, _) = Hkdf::<H>::extract(Some(salt), ikm);
    let secret = TrafficSecret::from_slice(suite, &prk);
    prk.as_mut_slice().zeroize();
    secret
}

/// HMAC for the TLS Finished message (RFC 8446 §4.4.4).
fn finished_mac<H: EagerHash>(suite: CipherSuite, key: &[u8], transcript: &[u8]) -> TrafficSecret {
    let mut mac = <Hmac<H> as KeyInit>::new_from_slice(key).expect("hmac key");
    mac.update(transcript);
    TrafficSecret::from_slice(suite, &mac.finalize().into_bytes())
}

/// HKDF-Expand-Label from TLS 1.3 (RFC 8446 §7.1), SHA-256.
pub fn hkdf_expand_label(secret: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) {
    expand_label::<Sha256>(secret, label, context, out);
}

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Secret {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut s = [0u8; 32];
    s.copy_from_slice(&prk);
    s
}

/// Negotiated TLS 1.3 cipher suite. Initial and Retry always use AES-128.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum CipherSuite {
    #[cfg(feature = "aes-128-gcm")]
    Aes128GcmSha256 = 0x1301,
    #[cfg(feature = "aes-256-gcm")]
    Aes256GcmSha384 = 0x1302,
    #[cfg(feature = "chacha20-poly1305")]
    ChaCha20Poly1305Sha256 = 0x1303,
}

/// Fixed local preference; both 256-bit ciphers precede AES-128.
pub const CIPHER_SUITES: &[CipherSuite] = &[
    #[cfg(feature = "aes-256-gcm")]
    CipherSuite::Aes256GcmSha384,
    #[cfg(feature = "chacha20-poly1305")]
    CipherSuite::ChaCha20Poly1305Sha256,
    #[cfg(feature = "aes-128-gcm")]
    CipherSuite::Aes128GcmSha256,
];
pub(crate) const MAX_HASH_LEN: usize = if cfg!(sha384) { 48 } else { 32 };
const MAX_KEY_LEN: usize = if cfg!(any(feature = "aes-256-gcm", feature = "chacha20-poly1305")) {
    32
} else {
    16
};

impl CipherSuite {
    pub(crate) fn from_wire(id: u16) -> Option<Self> {
        CIPHER_SUITES.iter().copied().find(|s| *s as u16 == id)
    }
    pub(crate) const fn hash(self) -> Hash {
        match self {
            #[cfg(feature = "aes-128-gcm")]
            Self::Aes128GcmSha256 => Hash::Sha256,
            #[cfg(feature = "aes-256-gcm")]
            Self::Aes256GcmSha384 => Hash::Sha384,
            #[cfg(feature = "chacha20-poly1305")]
            Self::ChaCha20Poly1305Sha256 => Hash::Sha256,
        }
    }
    pub const fn hash_len(self) -> usize {
        self.hash().output_len()
    }
    const fn packet_cipher(self) -> PacketCipher {
        match self {
            #[cfg(feature = "aes-128-gcm")]
            Self::Aes128GcmSha256 => PacketCipher::Aes128Gcm,
            #[cfg(feature = "aes-256-gcm")]
            Self::Aes256GcmSha384 => PacketCipher::Aes256Gcm,
            #[cfg(feature = "chacha20-poly1305")]
            Self::ChaCha20Poly1305Sha256 => PacketCipher::ChaCha20Poly1305,
        }
    }
    pub(crate) fn digest(self, bytes: &[u8]) -> TrafficSecret {
        match self.hash() {
            Hash::Sha256 => TrafficSecret::from_slice(self, &Sha256::digest(bytes)),
            #[cfg(sha384)]
            Hash::Sha384 => TrafficSecret::from_slice(self, &Sha384::digest(bytes)),
        }
    }
    pub(crate) fn extract(self, salt: &[u8], ikm: &[u8]) -> TrafficSecret {
        match self.hash() {
            Hash::Sha256 => extract_secret::<Sha256>(self, salt, ikm),
            #[cfg(sha384)]
            Hash::Sha384 => extract_secret::<Sha384>(self, salt, ikm),
        }
    }
}

/// A TLS traffic secret with its negotiated suite. The backing array is sized
/// at compile time for the largest enabled hash, never heap allocated.
#[derive(Clone, Copy)]
pub struct TrafficSecret {
    suite: CipherSuite,
    bytes: [u8; MAX_HASH_LEN],
}
impl Zeroize for TrafficSecret {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}
impl TrafficSecret {
    pub(crate) const EMPTY: Self = Self::zero(CIPHER_SUITES[0]);
    pub(crate) const fn zero(suite: CipherSuite) -> Self {
        Self {
            suite,
            bytes: [0; MAX_HASH_LEN],
        }
    }
    pub fn from_slice(suite: CipherSuite, bytes: &[u8]) -> Self {
        assert_eq!(bytes.len(), suite.hash_len());
        let mut secret = Self::zero(suite);
        secret.bytes[..bytes.len()].copy_from_slice(bytes);
        secret
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.suite.hash_len()]
    }
    pub(crate) fn expand(&self, label: &[u8], context: &[u8], out: &mut [u8]) {
        match self.suite.hash() {
            Hash::Sha256 => expand_label::<Sha256>(self.as_slice(), label, context, out),
            #[cfg(sha384)]
            Hash::Sha384 => expand_label::<Sha384>(self.as_slice(), label, context, out),
        }
    }
    pub(crate) fn derive(&self, label: &[u8], context: &[u8]) -> Self {
        let mut result = Self::zero(self.suite);
        self.expand(label, context, &mut result.bytes[..self.suite.hash_len()]);
        result
    }
    pub(crate) fn finished(&self, transcript: &[u8]) -> Self {
        let mut key = self.derive(b"finished", &[]);
        let result = match self.suite.hash() {
            Hash::Sha256 => finished_mac::<Sha256>(self.suite, key.as_slice(), transcript),
            #[cfg(sha384)]
            Hash::Sha384 => finished_mac::<Sha384>(self.suite, key.as_slice(), transcript),
        };
        key.zeroize();
        result
    }
    /// Derive the next QUIC application traffic secret for this version.
    pub fn next(&self, version: Version) -> Self {
        self.derive(
            match version {
                Version::V1 => b"quic ku",
                Version::V2 => b"quicv2 ku",
            },
            &[],
        )
    }
}

/// Derive Initial secrets using the selected QUIC version's salt.
pub fn initial_secrets(version: Version, dcid: &[u8]) -> (Secret, Secret) {
    let salt = match version {
        Version::V1 => &INITIAL_SALT_V1,
        Version::V2 => &INITIAL_SALT_V2,
    };
    let mut initial = hkdf_extract(salt, dcid);
    let mut c = [0u8; 32];
    let mut s = [0u8; 32];
    hkdf_expand_label(&initial, b"client in", &[], &mut c);
    hkdf_expand_label(&initial, b"server in", &[], &mut s);
    initial.zeroize();
    (c, s)
}

// QUIC's packet cipher is distinct from a negotiated TLS suite. AES-128-GCM
// must remain available for Initial packets even when TLS suite 0x1301 is disabled.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PacketCipher {
    Aes128Gcm,
    #[cfg(feature = "aes-256-gcm")]
    Aes256Gcm,
    #[cfg(feature = "chacha20-poly1305")]
    ChaCha20Poly1305,
}

impl PacketCipher {
    const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            #[cfg(feature = "aes-256-gcm")]
            Self::Aes256Gcm => 32,
            #[cfg(feature = "chacha20-poly1305")]
            Self::ChaCha20Poly1305 => 32,
        }
    }
}

/// AEAD-encrypt `payload` in place and return the detached tag.
fn aead_seal<A>(key: &[u8], nonce: [u8; 12], aad: &[u8], payload: &mut [u8]) -> [u8; TAG_LEN]
where
    A: KeyInit + AeadInOut<NonceSize = U12, TagSize = U16>,
{
    A::new_from_slice(key)
        .expect("key length")
        .encrypt_inout_detached(&nonce.into(), aad, payload.into())
        .expect("payload length")
        .into()
}

/// AEAD-decrypt `payload` in place, checking the detached `tag`.
fn aead_open<A>(
    key: &[u8],
    nonce: [u8; 12],
    aad: &[u8],
    payload: &mut [u8],
    tag: [u8; TAG_LEN],
) -> Result<(), DecryptError>
where
    A: KeyInit + AeadInOut<NonceSize = U12, TagSize = U16>,
{
    A::new_from_slice(key)
        .expect("key length")
        .decrypt_inout_detached(&nonce.into(), aad, payload.into(), &tag.into())
        .map_err(|_| DecryptError)
}

/// Packet protection keys for one direction.
#[derive(Clone)]
pub struct PacketKey {
    cipher: PacketCipher,
    key: [u8; MAX_KEY_LEN],
    iv: [u8; 12],
}

/// Header protection key for one direction.
#[derive(Clone)]
pub struct HeaderKey([u8; MAX_KEY_LEN], PacketCipher);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecryptError;

impl Drop for PacketKey {
    fn drop(&mut self) {
        self.clear();
    }
}
impl Drop for HeaderKey {
    fn drop(&mut self) {
        self.clear();
    }
}

impl PacketKey {
    pub(crate) fn clear(&mut self) {
        self.key.zeroize();
        self.iv.zeroize();
    }

    /// Derive fixed AES-128/SHA-256 keys (QUIC Initial keys) using version-specific labels.
    pub fn from_secret(version: Version, s: &Secret) -> Self {
        Self::derive(version, PacketCipher::Aes128Gcm, |label, out| {
            hkdf_expand_label(s, label, &[], out);
        })
    }

    pub fn from_traffic_secret(version: Version, s: &TrafficSecret) -> Self {
        Self::derive(version, s.suite.packet_cipher(), |label, out| {
            s.expand(label, &[], out);
        })
    }

    fn derive(version: Version, cipher: PacketCipher, expand: impl Fn(&[u8], &mut [u8])) -> Self {
        let mut key = [0u8; MAX_KEY_LEN];
        let mut iv = [0u8; 12];
        let label: &[u8] = match version {
            Version::V1 => b"quic key",
            Version::V2 => b"quicv2 key",
        };
        expand(label, &mut key[..cipher.key_len()]);
        let label: &[u8] = match version {
            Version::V1 => b"quic iv",
            Version::V2 => b"quicv2 iv",
        };
        expand(label, &mut iv);
        Self { cipher, key, iv }
    }

    fn key(&self) -> &[u8] {
        &self.key[..self.cipher.key_len()]
    }

    fn nonce(&self, path_id: u32, pn: u64) -> [u8; 12] {
        let mut n = self.iv;
        // RFC 10069 §2.4: XOR the IV with the 32-bit path ID, two zero bits
        // and the 62-bit packet number. For path ID 0 this is RFC 9001 §5.3.
        for (n, b) in n[..4].iter_mut().zip(path_id.to_be_bytes()) {
            *n ^= b;
        }
        for (n, b) in n[4..].iter_mut().zip(pn.to_be_bytes()) {
            *n ^= b;
        }
        n
    }

    /// Encrypt `payload` in place; returns the 16-byte tag to append.
    pub fn seal(&self, pn: u64, header: &[u8], payload: &mut [u8]) -> [u8; TAG_LEN] {
        self.seal_on_path(0, pn, header, payload)
    }

    /// [`seal`](Self::seal) for a 1-RTT packet in the packet number space of
    /// `path_id` (RFC 10069).
    pub fn seal_on_path(
        &self,
        path_id: u32,
        pn: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> [u8; TAG_LEN] {
        let (key, nonce) = (self.key(), self.nonce(path_id, pn));
        match self.cipher {
            PacketCipher::Aes128Gcm => aead_seal::<Aes128Gcm>(key, nonce, header, payload),
            #[cfg(feature = "aes-256-gcm")]
            PacketCipher::Aes256Gcm => aead_seal::<aes_gcm::Aes256Gcm>(key, nonce, header, payload),
            #[cfg(feature = "chacha20-poly1305")]
            PacketCipher::ChaCha20Poly1305 => {
                aead_seal::<chacha20poly1305::ChaCha20Poly1305>(key, nonce, header, payload)
            }
        }
    }

    /// Decrypt `payload` (ciphertext without tag) in place.
    pub fn open(
        &self,
        pn: u64,
        header: &[u8],
        payload: &mut [u8],
        tag: &[u8],
    ) -> Result<(), DecryptError> {
        self.open_on_path(0, pn, header, payload, tag)
    }

    /// [`open`](Self::open) for a 1-RTT packet in the packet number space of
    /// `path_id` (RFC 10069).
    pub fn open_on_path(
        &self,
        path_id: u32,
        pn: u64,
        header: &[u8],
        payload: &mut [u8],
        tag: &[u8],
    ) -> Result<(), DecryptError> {
        let (key, nonce) = (self.key(), self.nonce(path_id, pn));
        let tag = tag.try_into().map_err(|_| DecryptError)?;
        match self.cipher {
            PacketCipher::Aes128Gcm => aead_open::<Aes128Gcm>(key, nonce, header, payload, tag),
            #[cfg(feature = "aes-256-gcm")]
            PacketCipher::Aes256Gcm => {
                aead_open::<aes_gcm::Aes256Gcm>(key, nonce, header, payload, tag)
            }
            #[cfg(feature = "chacha20-poly1305")]
            PacketCipher::ChaCha20Poly1305 => {
                aead_open::<chacha20poly1305::ChaCha20Poly1305>(key, nonce, header, payload, tag)
            }
        }
    }
}

impl HeaderKey {
    pub(crate) fn clear(&mut self) {
        self.0.zeroize();
    }

    /// Derive fixed AES-128/SHA-256 keys (QUIC Initial keys) using version-specific labels.
    pub fn from_secret(version: Version, s: &Secret) -> Self {
        Self::derive(version, PacketCipher::Aes128Gcm, |label, out| {
            hkdf_expand_label(s, label, &[], out);
        })
    }

    pub fn from_traffic_secret(version: Version, s: &TrafficSecret) -> Self {
        Self::derive(version, s.suite.packet_cipher(), |label, out| {
            s.expand(label, &[], out);
        })
    }

    fn derive(version: Version, cipher: PacketCipher, expand: impl Fn(&[u8], &mut [u8])) -> Self {
        let mut hp = [0u8; MAX_KEY_LEN];
        let label: &[u8] = match version {
            Version::V1 => b"quic hp",
            Version::V2 => b"quicv2 hp",
        };
        expand(label, &mut hp[..cipher.key_len()]);
        Self(hp, cipher)
    }
    /// First five bytes of the encrypted sample: first-byte mask plus up to four PN bytes.
    pub fn mask(&self, sample: &[u8]) -> [u8; 5] {
        let key = &self.0[..self.1.key_len()];
        match self.1 {
            PacketCipher::Aes128Gcm => aes_mask::<aes::Aes128>(key, sample),
            #[cfg(feature = "aes-256-gcm")]
            PacketCipher::Aes256Gcm => aes_mask::<aes::Aes256>(key, sample),
            #[cfg(feature = "chacha20-poly1305")]
            PacketCipher::ChaCha20Poly1305 => chacha20_mask(key, sample),
        }
    }
}

/// AES header protection (RFC 9001 §5.4.3): encrypt one sample block.
fn aes_mask<C: KeyInit + BlockCipherEncrypt>(key: &[u8], sample: &[u8]) -> [u8; 5] {
    let mut block = Array::default();
    block.copy_from_slice(&sample[..SAMPLE_LEN]);
    C::new_from_slice(key)
        .expect("key length")
        .encrypt_block(&mut block);
    block[..5].try_into().unwrap()
}

/// ChaCha20 header protection (RFC 9001 §5.4.4): one keystream block with
/// the sample's first four bytes as counter and the rest as nonce.
#[cfg(feature = "chacha20-poly1305")]
fn chacha20_mask(key: &[u8], sample: &[u8]) -> [u8; 5] {
    use chacha20::cipher::{KeyIvInit, StreamCipherCore};
    // QUIC uses exactly one block, including counter 0xffffffff.
    // The streaming wrapper rejects the last counter to prevent wrap;
    // use the block core once, then discard it instead.
    let counter = u32::from_le_bytes(sample[..4].try_into().unwrap());
    let mut core =
        chacha20::ChaChaCore::<chacha20::R20, chacha20::variants::Ietf>::new_from_slices(
            key,
            &sample[4..SAMPLE_LEN],
        )
        .expect("key and nonce length");
    core.set_block_pos(counter);
    let mut block = Array([0u8; 64]);
    core.write_keystream_block(&mut block);
    let mask = block[..5].try_into().unwrap();
    block.as_mut_slice().zeroize();
    mask
}

/// Packet + header keys for one direction at one encryption level.
#[derive(Clone)]
pub struct DirectionalKeys {
    pub packet: PacketKey,
    pub header: HeaderKey,
}

impl DirectionalKeys {
    pub fn from_traffic_secret(version: Version, s: &TrafficSecret) -> Self {
        Self {
            packet: PacketKey::from_traffic_secret(version, s),
            header: HeaderKey::from_traffic_secret(version, s),
        }
    }

    pub fn from_secret(version: Version, s: &Secret) -> Self {
        Self {
            packet: PacketKey::from_secret(version, s),
            header: HeaderKey::from_secret(version, s),
        }
    }
}

/// Largest Retry packet (without its tag) that [`retry_tag`] accepts.
pub const MAX_RETRY_BODY: usize = 512;

/// Compute the Retry integrity tag (RFC 9001 §5.8, RFC 9369 §3.3.3) over
/// `odcid` + `retry_without_tag`. Returns `None` if `odcid` exceeds 20 bytes
/// or the packet exceeds [`MAX_RETRY_BODY`]; callers must treat that as "no valid tag".
pub fn retry_tag(
    version: Version,
    odcid: &[u8],
    retry_without_tag: &[u8],
) -> Option<[u8; TAG_LEN]> {
    // aes-gcm needs contiguous AAD = len(odcid) || odcid || retry packet, so
    // use a bounded stack buffer.
    let mut aad = [0u8; 1 + MAX_CID_LEN + MAX_RETRY_BODY];
    if odcid.len() > MAX_CID_LEN || retry_without_tag.len() > MAX_RETRY_BODY {
        return None;
    }
    let total = 1 + odcid.len() + retry_without_tag.len();
    aad[0] = odcid.len() as u8;
    aad[1..1 + odcid.len()].copy_from_slice(odcid);
    aad[1 + odcid.len()..total].copy_from_slice(retry_without_tag);
    let (key, nonce) = match version {
        Version::V1 => (RETRY_KEY_V1, RETRY_NONCE_V1),
        Version::V2 => (RETRY_KEY_V2, RETRY_NONCE_V2),
    };
    Some(aead_seal::<Aes128Gcm>(&key, nonce, &aad[..total], &mut []))
}

/// Constant-time equality for secrets (tokens, tags). Lengths are public.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s.replace(char::is_whitespace, "")).unwrap()
    }

    /// RFC 9001 §6.1 / RFC 9369 §3.3.2 key-update derivation over a raw secret.
    fn next_secret(version: Version, s: &Secret) -> Secret {
        let label: &[u8] = match version {
            Version::V1 => b"quic ku",
            Version::V2 => b"quicv2 ku",
        };
        let mut n = [0u8; 32];
        hkdf_expand_label(s, label, &[], &mut n);
        n
    }

    // Independent Python/OpenSSL-derived vectors: HKDF, AEAD, HP and key updates.
    // Both QUIC versions use different labels; use a maximum counter for ChaCha HP.
    #[test]
    fn aes128gcmsha256_packet_vectors() {
        let secret: Secret = h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            .try_into()
            .unwrap();
        let keys = DirectionalKeys::from_secret(Version::V1, &secret);
        #[cfg(feature = "aes-128-gcm")]
        {
            let negotiated = TrafficSecret::from_slice(CipherSuite::Aes128GcmSha256, &secret);
            let tls_keys = DirectionalKeys::from_traffic_secret(Version::V1, &negotiated);
            assert_eq!(tls_keys.packet.key, keys.packet.key);
            assert_eq!(tls_keys.packet.iv, keys.packet.iv);
            assert_eq!(tls_keys.header.0, keys.header.0);
        }
        let mut payload = *b"packet payload";
        let tag = keys.packet.seal(12345, b"header", &mut payload);
        assert_eq!(payload.as_slice(), h("c6883623be6f1fd2a13a4390706d"));
        assert_eq!(tag.as_slice(), h("3833f82d08018f2ecd6ce4b51620e8e8"));
        assert_eq!(
            keys.header
                .mask(&h("ffffffff0102030405060708090a0b0c"))
                .as_slice(),
            h("050bac8bf7").as_slice()
        );
        assert_eq!(
            next_secret(Version::V1, &secret).as_slice(),
            h("6a4ca349a77d8643fc3d19b944d2c3de71cfc6727dff1962e00a30a6c5f4a7cd")
        );
        keys.packet
            .open(12345, b"header", &mut payload, &tag)
            .unwrap();
        assert_eq!(&payload, b"packet payload");
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(
            keys.packet
                .open(12345, b"header", &mut payload, &bad)
                .is_err()
        );
        let keys = DirectionalKeys::from_secret(Version::V2, &secret);
        let mut payload = *b"packet payload";
        let tag = keys.packet.seal(12345, b"header", &mut payload);
        assert_eq!(payload.as_slice(), h("9999fff455abb84ca03f6ccbe9b7"));
        assert_eq!(tag.as_slice(), h("44d8264e1accb373740bb612074b782c"));
        assert_eq!(
            keys.header
                .mask(&h("ffffffff0102030405060708090a0b0c"))
                .as_slice(),
            h("1cc215dcbd").as_slice()
        );
        assert_eq!(
            next_secret(Version::V2, &secret).as_slice(),
            h("48d47d0f9ab5b339758d7e26751d9425e1d81b7d4c216f71894f383fc9b246e9")
        );
        keys.packet
            .open(12345, b"header", &mut payload, &tag)
            .unwrap();
        assert_eq!(&payload, b"packet payload");
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(
            keys.packet
                .open(12345, b"header", &mut payload, &bad)
                .is_err()
        );
    }

    #[cfg(feature = "aes-256-gcm")]
    #[test]
    fn aes256gcmsha384_packet_vectors() {
        let secret = TrafficSecret::from_slice(
            CipherSuite::Aes256GcmSha384,
            &h(
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
            ),
        );
        let keys = DirectionalKeys::from_traffic_secret(Version::V1, &secret);
        let mut payload = *b"packet payload";
        let tag = keys.packet.seal(12345, b"header", &mut payload);
        assert_eq!(payload.as_slice(), h("644aa7a819ab53e06a9445a753d9"));
        assert_eq!(tag.as_slice(), h("4cc07ebafdcf636c76461b1c051b6a79"));
        assert_eq!(
            keys.header
                .mask(&h("ffffffff0102030405060708090a0b0c"))
                .as_slice(),
            h("bc84c9cee7").as_slice()
        );
        assert_eq!(
            secret.next(Version::V1).as_slice(),
            h(
                "d21f524277390ba96b86484d9c687f850f1e4d1f997033bba06051129179a762a94067d065f3f715e83d65a7bf8c79b9"
            )
        );
        keys.packet
            .open(12345, b"header", &mut payload, &tag)
            .unwrap();
        assert_eq!(&payload, b"packet payload");
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(
            keys.packet
                .open(12345, b"header", &mut payload, &bad)
                .is_err()
        );
        let keys = DirectionalKeys::from_traffic_secret(Version::V2, &secret);
        let mut payload = *b"packet payload";
        let tag = keys.packet.seal(12345, b"header", &mut payload);
        assert_eq!(payload.as_slice(), h("6ff038b60e310ab89fcd9e9cebff"));
        assert_eq!(tag.as_slice(), h("94a23060e50921552bdd315cefee2cf1"));
        assert_eq!(
            keys.header
                .mask(&h("ffffffff0102030405060708090a0b0c"))
                .as_slice(),
            h("89719b14e7").as_slice()
        );
        assert_eq!(
            secret.next(Version::V2).as_slice(),
            h(
                "5d745f2979be4db8e0cee23c76e261c7dd642f4181be807cef5b222c3d249eea8aef3941a4bb072775e4cf0bf1eae44c"
            )
        );
        keys.packet
            .open(12345, b"header", &mut payload, &tag)
            .unwrap();
        assert_eq!(&payload, b"packet payload");
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(
            keys.packet
                .open(12345, b"header", &mut payload, &bad)
                .is_err()
        );
    }

    #[cfg(feature = "chacha20-poly1305")]
    #[test]
    fn chacha20poly1305sha256_packet_vectors() {
        let secret = TrafficSecret::from_slice(
            CipherSuite::ChaCha20Poly1305Sha256,
            &h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        );
        let keys = DirectionalKeys::from_traffic_secret(Version::V1, &secret);
        let mut payload = *b"packet payload";
        let tag = keys.packet.seal(12345, b"header", &mut payload);
        assert_eq!(payload.as_slice(), h("9d8aacbc0364a07b47efef911de3"));
        assert_eq!(tag.as_slice(), h("7ceaee64235609d0db3d7013b18200eb"));
        assert_eq!(
            keys.header
                .mask(&h("ffffffff0102030405060708090a0b0c"))
                .as_slice(),
            h("79d0e7900c").as_slice()
        );
        assert_eq!(
            secret.next(Version::V1).as_slice(),
            h("6a4ca349a77d8643fc3d19b944d2c3de71cfc6727dff1962e00a30a6c5f4a7cd")
        );
        keys.packet
            .open(12345, b"header", &mut payload, &tag)
            .unwrap();
        assert_eq!(&payload, b"packet payload");
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(
            keys.packet
                .open(12345, b"header", &mut payload, &bad)
                .is_err()
        );
        let keys = DirectionalKeys::from_traffic_secret(Version::V2, &secret);
        let mut payload = *b"packet payload";
        let tag = keys.packet.seal(12345, b"header", &mut payload);
        assert_eq!(payload.as_slice(), h("c9f670db186bf6bfa3e43fc0f818"));
        assert_eq!(tag.as_slice(), h("4ec7e5eddbcb9944e717dddf13454b47"));
        assert_eq!(
            keys.header
                .mask(&h("ffffffff0102030405060708090a0b0c"))
                .as_slice(),
            h("1efb9ca1fa").as_slice()
        );
        assert_eq!(
            secret.next(Version::V2).as_slice(),
            h("48d47d0f9ab5b339758d7e26751d9425e1d81b7d4c216f71894f383fc9b246e9")
        );
        keys.packet
            .open(12345, b"header", &mut payload, &tag)
            .unwrap();
        assert_eq!(&payload, b"packet payload");
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(
            keys.packet
                .open(12345, b"header", &mut payload, &bad)
                .is_err()
        );
    }

    #[test]
    fn rfc10069_nonce_example() {
        let mut key = DirectionalKeys::from_secret(Version::V1, &[0; 32]).packet;
        key.iv.copy_from_slice(&h("6b26114b9cba2b63a9e8dd4f"));
        assert_eq!(key.nonce(3, 54321)[..], h("6b2611489cba2b63a9e8097e")[..]);
        // Path ID 0 keeps the RFC 9001 nonce.
        assert_eq!(key.nonce(0, 54321)[..], h("6b26114b9cba2b63a9e8097e")[..]);
    }

    #[test]
    fn rfc9369_initial_keys() {
        let (c, s) = initial_secrets(Version::V2, &h("8394c8f03e515708"));
        assert_eq!(
            c.to_vec(),
            h("14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b")
        );
        assert_eq!(
            s.to_vec(),
            h("0263db1782731bf4588e7e4d93b7463907cb8cd8200b5da55a8bd488eafc37c1")
        );
        let ck = DirectionalKeys::from_secret(Version::V2, &c);
        assert_eq!(
            ck.packet.key[..16].to_vec(),
            h("8b1a0bc121284290a29e0971b5cd045d")
        );
        assert_eq!(ck.packet.iv.to_vec(), h("91f73e2351d8fa91660e909f"));
        assert_eq!(
            ck.header.0[..16].to_vec(),
            h("45b95e15235d6f45a6b19cbcb0294ba9")
        );
        let sk = DirectionalKeys::from_secret(Version::V2, &s);
        assert_eq!(
            sk.packet.key[..16].to_vec(),
            h("82db637861d55e1d011f19ea71d5d2a7")
        );
        assert_eq!(sk.packet.iv.to_vec(), h("dd13c276499c0249d3310652"));
        assert_eq!(
            sk.header.0[..16].to_vec(),
            h("edf6d05c83121201b436e16877593c3a")
        );
    }

    #[test]
    fn rfc9369_server_initial_packet() {
        use crate::packet::{self, HeaderForm, LongType, VERSION_2};
        let (_, secret) = initial_secrets(Version::V2, &h("8394c8f03e515708"));
        let keys = DirectionalKeys::from_secret(Version::V2, &secret);
        let mut pkt = h(
            "dc6b3343cf0008f067a5502a4262b5004075d92faaf16f05d8a4398c47089698
            baeea26b91eb761d9b89237bbf87263017915358230035f7fd3945d88965cf17
            f9af6e16886c61bfc703106fbaf3cb4cfa52382dd16a393e42757507698075b2
            c984c707f0a0812d8cd5a6881eaf21ceda98f4bd23f6fe1a3e2c43edd9ce7ca8
            4bed8521e2e140",
        );
        let header = packet::parse_header(&pkt, 8).unwrap();
        assert_eq!(
            header.form,
            HeaderForm::Long {
                ty: LongType::Initial,
                version: VERSION_2
            }
        );
        let off = header.pn_offset;
        let (_, pn, pn_len) = packet::unprotect_header(&mut pkt, off, &keys.header).unwrap();
        assert_eq!((pn, pn_len), (1, 2));
        let (header, protected) = pkt.split_at_mut(off + pn_len);
        let (payload, tag) = protected.split_at_mut(protected.len() - TAG_LEN);
        keys.packet.open(pn as u64, header, payload, tag).unwrap();
        assert_eq!(
            &*payload,
            h(
                "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739
            88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94
            0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304"
            )
            .as_slice()
        );
    }

    #[test]
    fn rfc9369_retry_and_key_update() {
        let pkt = h("cf6b3343cf0008f067a5502a4262b5746f6b656ec8646ce8bfe33952d955543665dcc7b6");
        let body = &pkt[..pkt.len() - TAG_LEN];
        let dcid = h("8394c8f03e515708");
        let tag = retry_tag(Version::V2, &dcid, body).unwrap();
        assert_eq!(tag.as_slice(), &pkt[pkt.len() - TAG_LEN..]);
        assert_ne!(retry_tag(Version::V1, &dcid, body).unwrap(), tag);
        // Appendix A.5 uses ChaCha20 for packets, but the SHA-256 KU is identical.
        let secret: Secret = h("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
            .try_into()
            .unwrap();
        assert_eq!(
            next_secret(Version::V2, &secret).to_vec(),
            h("c69374c49e3d2a9466fa689e49d476db5d0dfbc87d32ceeaa6343fd0ae4c7d88")
        );
    }

    #[test]
    fn rfc9001_initial_keys() {
        let (c, s) = initial_secrets(Version::V1, &h("8394c8f03e515708"));
        assert_eq!(
            c.to_vec(),
            h("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
        );
        let ck = DirectionalKeys::from_secret(Version::V1, &c);
        assert_eq!(
            ck.packet.key[..16].to_vec(),
            h("1f369613dd76d5467730efcbe3b1a22d")
        );
        assert_eq!(ck.packet.iv.to_vec(), h("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(
            ck.header.0[..16].to_vec(),
            h("9f50449e04a0e810283a1e9933adedd2")
        );
        let sk = DirectionalKeys::from_secret(Version::V1, &s);
        assert_eq!(
            sk.packet.key[..16].to_vec(),
            h("cf3a5331653c364c88f0f379b6067e37")
        );
        assert_eq!(sk.packet.iv.to_vec(), h("0ac1493ca1905853b0bba03e"));
        assert_eq!(
            sk.header.0[..16].to_vec(),
            h("c206b8d9b9f0f37644430b490eeaa314")
        );
    }

    #[test]
    fn rfc9001_header_masks() {
        let (c, s) = initial_secrets(Version::V1, &h("8394c8f03e515708"));
        let ck = DirectionalKeys::from_secret(Version::V1, &c);
        assert_eq!(
            ck.header
                .mask(&h("d1b1c98dd7689fb8ec11d242b123dc9b"))
                .to_vec(),
            h("437b9aec36")
        );
        let sk = DirectionalKeys::from_secret(Version::V1, &s);
        assert_eq!(
            sk.header
                .mask(&h("2cd0991cd25b0aac406a5816b6394100"))
                .to_vec(),
            h("2ec0d8356a")
        );
    }

    #[test]
    fn rfc9001_retry_tag() {
        let pkt = h("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba");
        let tag = retry_tag(Version::V1, &h("8394c8f03e515708"), &pkt[..pkt.len() - 16]);
        assert_eq!(tag.unwrap().to_vec(), pkt[pkt.len() - 16..].to_vec());
    }
}
