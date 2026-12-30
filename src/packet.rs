//! Packet header parsing, packet number coding and header protection
//! (RFC 9000 §17, RFC 9001 §5.4).

use crate::codec::Reader;
use crate::crypto::{HeaderKey, SAMPLE_LEN, TAG_LEN};
use crate::types::MAX_CID_LEN;

/// QUIC v1 version identifier (RFC 9000 §15).
pub const VERSION_1: u32 = 0x0000_0001;
/// QUIC v2 version identifier (RFC 9369 §3.1).
pub const VERSION_2: u32 = 0x6b33_43cf;

/// Supported QUIC wire versions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Version {
    #[default]
    V1,
    V2,
}

impl Version {
    pub const fn wire(self) -> u32 {
        match self {
            Self::V1 => VERSION_1,
            Self::V2 => VERSION_2,
        }
    }

    pub const fn from_wire(wire: u32) -> Option<Self> {
        match wire {
            VERSION_1 => Some(Self::V1),
            VERSION_2 => Some(Self::V2),
            _ => None,
        }
    }

    /// Long-header type bits before shifting into the first byte.
    pub(crate) const fn long_type(self, ty: LongType) -> u8 {
        let v1 = match ty {
            LongType::Initial => INITIAL_TYPE,
            LongType::ZeroRtt => ZERO_RTT_TYPE,
            LongType::Handshake => HANDSHAKE_TYPE,
            LongType::Retry => RETRY_TYPE,
        };
        match self {
            Self::V1 => v1,
            Self::V2 => (v1 + 1) & LONG_TYPE_MASK,
        }
    }
}

/// Distinct supported versions, in order of preference.
///
/// Unused slots always hold `Version::V1`, so derived equality is exact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VersionList {
    list: [Version; Self::CAPACITY],
    len: u8,
}

impl VersionList {
    /// One slot per [`Version`] variant.
    const CAPACITY: usize = 2;
    pub(crate) const EMPTY: Self = Self {
        list: [Version::V1; Self::CAPACITY],
        len: 0,
    };

    pub(crate) fn new(versions: &[Version]) -> Self {
        let mut l = Self::EMPTY;
        for &v in versions {
            l.push(v);
        }
        l
    }

    /// Append `v` unless it is already listed (so this cannot overflow).
    pub(crate) fn push(&mut self, v: Version) {
        if !self.contains(v) {
            self.list[self.len as usize] = v;
            self.len += 1;
        }
    }

    pub(crate) fn as_slice(&self) -> &[Version] {
        &self.list[..self.len as usize]
    }

    pub(crate) fn contains(&self, v: Version) -> bool {
        self.as_slice().contains(&v)
    }

    /// The first of `preferred` that this list contains.
    pub(crate) fn select(&self, preferred: &[Version]) -> Option<Version> {
        preferred.iter().copied().find(|&v| self.contains(v))
    }
}

/// Minimum size of datagrams carrying ack-eliciting Initial packets.
pub const MIN_INITIAL_SIZE: usize = 1200;

// First-byte layout of QUIC v1 packets (RFC 9000 §17.2–17.3).
pub(crate) const LONG_HEADER_BIT: u8 = 0x80;
pub(crate) const FIXED_BIT: u8 = 0x40;
pub(crate) const KEY_PHASE_BIT: u8 = 0x04;
pub(crate) const KEY_PHASE_SHIFT: u8 = 2;
pub(crate) const LONG_RESERVED_BITS: u8 = 0x0c;
pub(crate) const SHORT_RESERVED_BITS: u8 = 0x18;
pub(crate) const LONG_TYPE_SHIFT: u8 = 4;
pub(crate) const INITIAL_TYPE: u8 = 0;
const ZERO_RTT_TYPE: u8 = 1;
pub(crate) const HANDSHAKE_TYPE: u8 = 2;
pub(crate) const RETRY_TYPE: u8 = 3;
const LONG_TYPE_MASK: u8 = 0x03;
// Encoded packet number length is stored minus one.
const PN_LENGTH_MASK: u8 = 0x03;
// Header protection masks the low four (long) or five (short) first-byte bits.
const LONG_PROTECTED_BITS: u8 = 0x0f;
const SHORT_PROTECTED_BITS: u8 = 0x1f;
/// Sample starts after the maximum possible encoded packet number (RFC 9001 §5.4.2).
pub(crate) const MAX_PN_LEN: usize = 4;
/// Version Negotiation uses version zero (RFC 9000 §17.2.1).
const VERSION_NEGOTIATION: u32 = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LongType {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderForm {
    Long {
        ty: LongType,
        version: u32,
    },
    Short,
    VersionNegotiation,
    /// Long header with a version we don't speak (only dcid/scid parsed).
    UnsupportedVersion {
        version: u32,
    },
}

#[derive(Clone, Copy, Debug)]
pub struct Header<'a> {
    pub form: HeaderForm,
    pub dcid: &'a [u8],
    pub scid: &'a [u8],
    pub token: &'a [u8],
    /// Offset of the packet number field from the packet start (protected packets).
    pub pn_offset: usize,
    /// Total bytes this packet occupies in the datagram.
    pub len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

/// Parse the invariant + version-specific header fields of the packet at the start of `buf`.
/// `short_dcid_len` is the length of our locally issued connection IDs.
pub fn parse_header(buf: &[u8], short_dcid_len: usize) -> Result<Header<'_>, Malformed> {
    let mut r = Reader::new(buf);
    let first = r.u8().map_err(|_| Malformed)?;
    if first & LONG_HEADER_BIT == 0 {
        // short header
        if first & FIXED_BIT == 0 {
            return Err(Malformed); // fixed bit
        }
        let dcid = r.bytes(short_dcid_len).map_err(|_| Malformed)?;
        return Ok(Header {
            form: HeaderForm::Short,
            dcid,
            scid: &[],
            token: &[],
            pn_offset: 1 + short_dcid_len,
            len: buf.len(),
        });
    }
    let version = r.u32().map_err(|_| Malformed)?;
    let dcid_len = r.u8().map_err(|_| Malformed)? as usize;
    let dcid = r.bytes(dcid_len).map_err(|_| Malformed)?;
    let scid_len = r.u8().map_err(|_| Malformed)? as usize;
    let scid = r.bytes(scid_len).map_err(|_| Malformed)?;
    if version == VERSION_NEGOTIATION {
        return Ok(Header {
            form: HeaderForm::VersionNegotiation,
            dcid,
            scid,
            token: &[],
            pn_offset: 0,
            len: buf.len(),
        });
    }
    let Some(wire_version) = Version::from_wire(version) else {
        return Ok(Header {
            form: HeaderForm::UnsupportedVersion { version },
            dcid,
            scid,
            token: &[],
            pn_offset: 0,
            len: buf.len(),
        });
    };
    if dcid_len > MAX_CID_LEN || scid_len > MAX_CID_LEN || first & FIXED_BIT == 0 {
        return Err(Malformed);
    }
    let bits = (first >> LONG_TYPE_SHIFT) & LONG_TYPE_MASK;
    let v1_bits = match wire_version {
        Version::V1 => bits,
        Version::V2 => (bits + 3) & LONG_TYPE_MASK,
    };
    let ty = match v1_bits {
        INITIAL_TYPE => LongType::Initial,
        ZERO_RTT_TYPE => LongType::ZeroRtt,
        HANDSHAKE_TYPE => LongType::Handshake,
        _ => LongType::Retry,
    };
    if ty == LongType::Retry {
        let token = r.rest();
        if token.len() < TAG_LEN {
            return Err(Malformed);
        }
        return Ok(Header {
            form: HeaderForm::Long { ty, version },
            dcid,
            scid,
            token: &token[..token.len() - TAG_LEN],
            pn_offset: 0,
            len: buf.len(),
        });
    }
    let token = if ty == LongType::Initial {
        let tl = r.varint_usize().map_err(|_| Malformed)?;
        r.bytes(tl).map_err(|_| Malformed)?
    } else {
        &[]
    };
    let length = r.varint_usize().map_err(|_| Malformed)?;
    let pn_offset = r.position();
    // Minimum length (pn + sample) is checked when removing header protection.
    if length > r.remaining() {
        return Err(Malformed);
    }
    Ok(Header {
        form: HeaderForm::Long { ty, version },
        dcid,
        scid,
        token,
        pn_offset,
        len: pn_offset + length,
    })
}

/// Remove header protection in place. `pkt` is exactly this packet's bytes.
/// Returns (first_byte, truncated_pn, pn_len).
pub fn unprotect_header(
    pkt: &mut [u8],
    pn_offset: usize,
    hk: &HeaderKey,
) -> Result<(u8, u32, usize), Malformed> {
    let sample_at = pn_offset + MAX_PN_LEN;
    if pkt.len() < sample_at + SAMPLE_LEN {
        return Err(Malformed);
    }
    let mask = hk.mask(&pkt[sample_at..sample_at + SAMPLE_LEN]);
    let long = pkt[0] & LONG_HEADER_BIT != 0;
    pkt[0] ^= mask[0]
        & if long {
            LONG_PROTECTED_BITS
        } else {
            SHORT_PROTECTED_BITS
        };
    let pn_len = (pkt[0] & PN_LENGTH_MASK) as usize + 1;
    let mut pn = 0u32;
    for i in 0..pn_len {
        pkt[pn_offset + i] ^= mask[1 + i];
        pn = (pn << 8) | pkt[pn_offset + i] as u32;
    }
    Ok((pkt[0], pn, pn_len))
}

/// Apply header protection to a fully sealed packet.
pub fn protect_header(pkt: &mut [u8], pn_offset: usize, pn_len: usize, hk: &HeaderKey) {
    let sample_at = pn_offset + MAX_PN_LEN;
    let mask = hk.mask(&pkt[sample_at..sample_at + SAMPLE_LEN]);
    let long = pkt[0] & LONG_HEADER_BIT != 0;
    pkt[0] ^= mask[0]
        & if long {
            LONG_PROTECTED_BITS
        } else {
            SHORT_PROTECTED_BITS
        };
    for i in 0..pn_len {
        pkt[pn_offset + i] ^= mask[1 + i];
    }
}

/// RFC 9000 Appendix A.3.
pub fn decode_pn(largest: Option<u64>, truncated: u32, pn_len: usize) -> u64 {
    let expected = largest.map_or(0, |l| l + 1);
    let nbits = pn_len * 8;
    let win = 1u64 << nbits;
    let hwin = win / 2;
    let mask = win - 1;
    let candidate = (expected & !mask) | truncated as u64;
    // The RFC's `candidate_pn <= expected_pn - pn_hwin`, rearranged to avoid
    // underflow. The window is (expected - hwin, expected + hwin], so a
    // candidate exactly at expected - hwin lies outside it and moves up.
    if candidate + hwin <= expected && candidate < (crate::codec::VARINT_MAX + 1) - win {
        candidate + win
    } else if candidate > expected + hwin && candidate >= win {
        candidate - win
    } else {
        candidate
    }
}

/// Number of bytes needed to encode `pn` given the largest acknowledged (RFC 9000 A.2).
pub fn pn_len(pn: u64, largest_acked: Option<u64>) -> usize {
    let unacked = match largest_acked {
        Some(l) => pn - l,
        None => pn + 1,
    };
    // The encoded range must be more than twice the unacknowledged span.
    let bits = 64 - (unacked * 2).leading_zeros() as usize;
    bits.div_ceil(8).clamp(1, MAX_PN_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_header_types_both_versions() {
        for (version, types) in [
            (
                Version::V1,
                [
                    LongType::Initial,
                    LongType::ZeroRtt,
                    LongType::Handshake,
                    LongType::Retry,
                ],
            ),
            (
                Version::V2,
                [
                    LongType::Retry,
                    LongType::Initial,
                    LongType::ZeroRtt,
                    LongType::Handshake,
                ],
            ),
        ] {
            for (bits, ty) in types.into_iter().enumerate() {
                let mut pkt = [0u8; 24];
                pkt[0] = 0xc0 | ((bits as u8) << LONG_TYPE_SHIFT);
                pkt[1..5].copy_from_slice(&version.wire().to_be_bytes());
                // Empty CIDs and token, zero length (only parsing is tested).
                let header = parse_header(&pkt, 8).unwrap();
                assert_eq!(
                    header.form,
                    HeaderForm::Long {
                        ty,
                        version: version.wire()
                    }
                );
                assert_eq!(version.long_type(ty), bits as u8);
            }
        }
    }

    #[test]
    fn pn_decode_rfc_example() {
        assert_eq!(decode_pn(Some(0xa82f30ea), 0x9b32, 2), 0xa82f9b32);
        assert_eq!(decode_pn(None, 0, 1), 0);
        assert_eq!(decode_pn(Some(255), 1, 1), 257);
    }

    #[test]
    fn pn_decode_half_window_boundary() {
        // expected = 0x80, hwin = 0x80: candidate 0 equals expected - hwin,
        // which is outside (expected - hwin, expected + hwin] per RFC 9000 A.3.
        assert_eq!(decode_pn(Some(0x7f), 0x00, 1), 0x100);
        assert_eq!(decode_pn(Some(0x7f), 0x01, 1), 0x01);
        // Upper edge: expected + hwin is inside, one more is not.
        assert_eq!(decode_pn(Some(0x17f), 0x00, 1), 0x200);
        assert_eq!(decode_pn(Some(0x17f), 0x80, 1), 0x180);
        assert_eq!(decode_pn(Some(0x17f), 0x81, 1), 0x181);
        assert_eq!(decode_pn(Some(0x100), 0x81, 1), 0x181);
        assert_eq!(decode_pn(Some(0x100), 0x82, 1), 0x082);
    }

    #[test]
    fn pn_len_rfc_example() {
        assert_eq!(pn_len(0xac5c02, Some(0xabe8b3)), 2);
        assert_eq!(pn_len(0xace8fe, Some(0xabe8b3)), 3);
        assert_eq!(pn_len(0, None), 1);
    }
}
