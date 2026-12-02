//! QUIC packet protection (RFC 9001 §5) for TLS_AES_128_GCM_SHA256.
//!
//! Only raw key material (44 bytes per direction) is stored; AES key schedules
//! are expanded on use to keep per-connection RAM small.

use crate::packet::Version;
use crate::types::MAX_CID_LEN;
use aes::Aes128;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes128Gcm, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;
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

/// HKDF-Expand-Label from TLS 1.3 (RFC 8446 §7.1), SHA-256.
pub fn hkdf_expand_label(secret: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) {
    let hk = Hkdf::<Sha256>::from_prk(secret).expect("prk length");
    let len = (out.len() as u16).to_be_bytes();
    let llen = [(b"tls13 ".len() + label.len()) as u8];
    let clen = [context.len() as u8];
    hk.expand_multi_info(&[&len, &llen, b"tls13 ", label, &clen, context], out)
        .expect("hkdf output length");
}

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Secret {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut s = [0u8; 32];
    s.copy_from_slice(&prk);
    s
}

/// Derive v1 (client, server) Initial secrets from the client's first DCID.
pub fn initial_secrets(dcid: &[u8]) -> (Secret, Secret) {
    initial_secrets_for_version(Version::V1, dcid)
}

/// Derive Initial secrets using the selected QUIC version's salt.
pub fn initial_secrets_for_version(version: Version, dcid: &[u8]) -> (Secret, Secret) {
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

/// Next-generation v1 1-RTT secret for key updates (RFC 9001 §6).
pub fn next_secret(s: &Secret) -> Secret {
    next_secret_for_version(Version::V1, s)
}

/// Derive the next 1-RTT secret for the selected version.
pub fn next_secret_for_version(version: Version, s: &Secret) -> Secret {
    let mut n = [0u8; 32];
    let label: &[u8] = match version {
        Version::V1 => b"quic ku",
        Version::V2 => b"quicv2 ku",
    };
    hkdf_expand_label(s, label, &[], &mut n);
    n
}

/// Packet protection keys for one direction.
#[derive(Clone)]
pub struct PacketKey {
    key: [u8; 16],
    iv: [u8; 12],
}

/// Header protection key for one direction.
#[derive(Clone)]
pub struct HeaderKey([u8; 16]);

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

    pub fn from_secret(s: &Secret) -> Self {
        Self::from_secret_for_version(Version::V1, s)
    }

    pub fn from_secret_for_version(version: Version, s: &Secret) -> Self {
        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        let label: &[u8] = match version {
            Version::V1 => b"quic key",
            Version::V2 => b"quicv2 key",
        };
        hkdf_expand_label(s, label, &[], &mut key);
        let label: &[u8] = match version {
            Version::V1 => b"quic iv",
            Version::V2 => b"quicv2 iv",
        };
        hkdf_expand_label(s, label, &[], &mut iv);
        Self { key, iv }
    }

    fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut n = self.iv;
        // RFC 9001 §5.3: XOR the IV with the packet number, left-padded to IV length.
        for (i, b) in pn.to_be_bytes().iter().enumerate() {
            n[4 + i] ^= b;
        }
        n
    }

    /// Encrypt `payload` in place; returns the 16-byte tag to append.
    pub fn seal(&self, pn: u64, header: &[u8], payload: &mut [u8]) -> [u8; TAG_LEN] {
        let c = Aes128Gcm::new(&Array(self.key));
        let n = self.nonce(pn);
        let tag = c
            .encrypt_inout_detached(&Nonce::from(n), header, payload.into())
            .expect("payload length");
        tag.into()
    }

    /// Decrypt `payload` (ciphertext without tag) in place.
    pub fn open(
        &self,
        pn: u64,
        header: &[u8],
        payload: &mut [u8],
        tag: &[u8],
    ) -> Result<(), DecryptError> {
        let c = Aes128Gcm::new(&Array(self.key));
        let n = self.nonce(pn);
        let tag = Tag::try_from(tag).map_err(|_| DecryptError)?;
        c.decrypt_inout_detached(&Nonce::from(n), header, payload.into(), &tag)
            .map_err(|_| DecryptError)
    }
}

impl HeaderKey {
    pub(crate) fn clear(&mut self) {
        self.0.zeroize();
    }

    pub fn from_secret(s: &Secret) -> Self {
        Self::from_secret_for_version(Version::V1, s)
    }

    pub fn from_secret_for_version(version: Version, s: &Secret) -> Self {
        let mut hp = [0u8; 16];
        let label: &[u8] = match version {
            Version::V1 => b"quic hp",
            Version::V2 => b"quicv2 hp",
        };
        hkdf_expand_label(s, label, &[], &mut hp);
        Self(hp)
    }
    /// First five bytes of the encrypted sample: first-byte mask plus up to four PN bytes.
    pub fn mask(&self, sample: &[u8]) -> [u8; 5] {
        let c = Aes128::new(&Array(self.0));
        let mut block = Array([0u8; 16]);
        block.copy_from_slice(&sample[..SAMPLE_LEN]);
        c.encrypt_block(&mut block);
        let mut m = [0u8; 5];
        m.copy_from_slice(&block[..5]);
        m
    }
}

/// Packet + header keys for one direction at one encryption level.
#[derive(Clone)]
pub struct DirectionalKeys {
    pub packet: PacketKey,
    pub header: HeaderKey,
}

impl DirectionalKeys {
    pub fn from_secret(s: &Secret) -> Self {
        Self::from_secret_for_version(Version::V1, s)
    }

    pub fn from_secret_for_version(version: Version, s: &Secret) -> Self {
        Self {
            packet: PacketKey::from_secret_for_version(version, s),
            header: HeaderKey::from_secret_for_version(version, s),
        }
    }
}

/// Largest Retry packet (without its tag) that [`retry_tag`] accepts.
pub const MAX_RETRY_BODY: usize = 512;

/// Compute the v1 Retry integrity tag (RFC 9001 §5.8) over `odcid` + `retry_without_tag`.
/// Returns `None` if `odcid` exceeds 20 bytes or the packet exceeds
/// [`MAX_RETRY_BODY`]; callers must treat that as "no valid tag".
pub fn retry_tag(odcid: &[u8], retry_without_tag: &[u8]) -> Option<[u8; TAG_LEN]> {
    retry_tag_for_version(Version::V1, odcid, retry_without_tag)
}

/// Compute Retry integrity using the selected QUIC version.
pub fn retry_tag_for_version(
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
    let c = Aes128Gcm::new(&Array(key));
    let tag = c
        .encrypt_inout_detached(&Nonce::from(nonce), &aad[..total], (&mut [][..]).into())
        .expect("empty payload");
    Some(tag.into())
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

    #[test]
    fn rfc9369_initial_keys() {
        let (c, s) = initial_secrets_for_version(Version::V2, &h("8394c8f03e515708"));
        assert_eq!(
            c.to_vec(),
            h("14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b")
        );
        assert_eq!(
            s.to_vec(),
            h("0263db1782731bf4588e7e4d93b7463907cb8cd8200b5da55a8bd488eafc37c1")
        );
        let ck = DirectionalKeys::from_secret_for_version(Version::V2, &c);
        assert_eq!(
            ck.packet.key.to_vec(),
            h("8b1a0bc121284290a29e0971b5cd045d")
        );
        assert_eq!(ck.packet.iv.to_vec(), h("91f73e2351d8fa91660e909f"));
        assert_eq!(ck.header.0.to_vec(), h("45b95e15235d6f45a6b19cbcb0294ba9"));
        let sk = DirectionalKeys::from_secret_for_version(Version::V2, &s);
        assert_eq!(
            sk.packet.key.to_vec(),
            h("82db637861d55e1d011f19ea71d5d2a7")
        );
        assert_eq!(sk.packet.iv.to_vec(), h("dd13c276499c0249d3310652"));
        assert_eq!(sk.header.0.to_vec(), h("edf6d05c83121201b436e16877593c3a"));
    }

    #[test]
    fn rfc9369_server_initial_packet() {
        use crate::packet::{self, HeaderForm, LongType, VERSION_2};
        let (_, secret) = initial_secrets_for_version(Version::V2, &h("8394c8f03e515708"));
        let keys = DirectionalKeys::from_secret_for_version(Version::V2, &secret);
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
        let tag = retry_tag_for_version(Version::V2, &dcid, body).unwrap();
        assert_eq!(tag.as_slice(), &pkt[pkt.len() - TAG_LEN..]);
        assert_ne!(retry_tag(&dcid, body).unwrap(), tag);
        // Appendix A.5 uses ChaCha20 for packets, but the SHA-256 KU is identical.
        let secret: Secret = h("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
            .try_into()
            .unwrap();
        assert_eq!(
            next_secret_for_version(Version::V2, &secret).to_vec(),
            h("c69374c49e3d2a9466fa689e49d476db5d0dfbc87d32ceeaa6343fd0ae4c7d88")
        );
    }

    #[test]
    fn rfc9001_initial_keys() {
        let (c, s) = initial_secrets(&h("8394c8f03e515708"));
        assert_eq!(
            c.to_vec(),
            h("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
        );
        let ck = DirectionalKeys::from_secret(&c);
        assert_eq!(
            ck.packet.key.to_vec(),
            h("1f369613dd76d5467730efcbe3b1a22d")
        );
        assert_eq!(ck.packet.iv.to_vec(), h("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(ck.header.0.to_vec(), h("9f50449e04a0e810283a1e9933adedd2"));
        let sk = DirectionalKeys::from_secret(&s);
        assert_eq!(
            sk.packet.key.to_vec(),
            h("cf3a5331653c364c88f0f379b6067e37")
        );
        assert_eq!(sk.packet.iv.to_vec(), h("0ac1493ca1905853b0bba03e"));
        assert_eq!(sk.header.0.to_vec(), h("c206b8d9b9f0f37644430b490eeaa314"));
    }

    #[test]
    fn rfc9001_header_masks() {
        let (c, s) = initial_secrets(&h("8394c8f03e515708"));
        let ck = DirectionalKeys::from_secret(&c);
        assert_eq!(
            ck.header
                .mask(&h("d1b1c98dd7689fb8ec11d242b123dc9b"))
                .to_vec(),
            h("437b9aec36")
        );
        let sk = DirectionalKeys::from_secret(&s);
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
        let tag = retry_tag(&h("8394c8f03e515708"), &pkt[..pkt.len() - 16]);
        assert_eq!(tag.unwrap().to_vec(), pkt[pkt.len() - 16..].to_vec());
    }
}
