//! Stateless datagram classification and version negotiation.

use crate::packet::{self, HeaderForm, LongType, MIN_INITIAL_SIZE, Version, VersionList};
use crate::types::{ConnectionId, LOCAL_CID_LEN, MIN_INITIAL_DCID_LEN};

/// Routing-relevant facts about a received datagram (its first packet).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// QUIC Initial: may create a new connection if no existing one matches `dcid`
    /// and the endpoint uses `version`. `acceptable` is true if it meets the size/CID-length rules for a new connection.
    Initial {
        dcid: ConnectionId,
        version: Version,
        acceptable: bool,
    },
    /// Any other supported QUIC packet for connection `dcid`.
    Existing { dcid: ConnectionId },
    /// A long header with an unsupported version; answer with
    /// [`write_version_negotiation`] if `respond` is true.
    UnsupportedVersion { respond: bool },
    /// Not routable (garbage, Version Negotiation, ...): drop.
    Drop,
}

/// Classify a datagram without decrypting it.
pub fn peek(datagram: &[u8]) -> Route {
    let Ok(h) = packet::parse_header(datagram, LOCAL_CID_LEN) else {
        return Route::Drop;
    };
    let dcid = ConnectionId::new(h.dcid).unwrap_or_default();
    match h.form {
        HeaderForm::Long {
            ty: LongType::Initial,
            version,
        } => Route::Initial {
            dcid,
            version: Version::from_wire(version).expect("parsed as a supported version"),
            acceptable: datagram.len() >= MIN_INITIAL_SIZE && h.dcid.len() >= MIN_INITIAL_DCID_LEN,
        },
        HeaderForm::Long { .. } | HeaderForm::Short => Route::Existing { dcid },
        HeaderForm::UnsupportedVersion { .. } => Route::UnsupportedVersion {
            respond: datagram.len() >= MIN_INITIAL_SIZE,
        },
        HeaderForm::VersionNegotiation => Route::Drop,
    }
}

/// Write a Version Negotiation packet answering `datagram` (RFC 9000 §17.2.1),
/// advertising `versions`. Returns the length, or `None` if `datagram` is not a
/// long-header packet or `out` is too small.
pub fn write_version_negotiation(
    versions: &[Version],
    datagram: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    // Invariant prefix: first byte, four-byte version, two CID lengths (§17.2.1).
    if datagram.len() < 7 || datagram[0] & packet::LONG_HEADER_BIT == 0 {
        return None;
    }
    let dl = datagram[5] as usize;
    let dcid = datagram.get(6..6 + dl)?;
    let sl = *datagram.get(6 + dl)? as usize;
    let scid = datagram.get(7 + dl..7 + dl + sl)?;
    let versions = VersionList::new(versions);
    let versions = versions.as_slice();
    // The versions and a reserved one, four bytes each, follow the swapped
    // connection IDs.
    let n = 1 + 4 + 1 + sl + 1 + dl + 4 * versions.len() + 4;
    if out.len() < n {
        return None;
    }
    // RFC 9000 §17.2.1: the seven Unused bits are "set to an arbitrary value by
    // the server", and "Where QUIC might be multiplexed with other protocols
    // (see [RFC7983]), servers SHOULD set the most significant bit of this field
    // (0x40) to 1 so that Version Negotiation packets appear to have the Fixed
    // Bit field." Always set 0x40; the remaining six bits vary with the input.
    out[0] = packet::LONG_HEADER_BIT | packet::FIXED_BIT | ((datagram[0] ^ 0x2a) & 0x3f);
    out[1..5].fill(0);
    out[5] = sl as u8;
    out[6..6 + sl].copy_from_slice(scid);
    out[6 + sl] = dl as u8;
    out[7 + sl..7 + sl + dl].copy_from_slice(dcid);
    let mut at = 7 + sl + dl;
    for v in versions {
        out[at..at + 4].copy_from_slice(&v.wire().to_be_bytes());
        at += 4;
    }
    // a reserved "greasing" version (RFC 9000 §15) so clients don't ossify
    out[at..at + 4].copy_from_slice(&0x1a2a_3a4au32.to_be_bytes());
    Some(n)
}
