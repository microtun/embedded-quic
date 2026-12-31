//! QUIC frame parsing and encoding (RFC 9000 §19).

use crate::codec::{BufferFull, Reader, Truncated, Writer, varint_len};
use crate::types::{
    MAX_CID_LEN, MAX_STREAMS_LIMIT, PunchStatus, RESET_TOKEN_LEN, TransportError, code,
};
use core::net::{IpAddr, SocketAddr};

// STREAM frame type flags (RFC 9000 §19.8).
const STREAM_OFF_BIT: u64 = 0x04;
const STREAM_LEN_BIT: u64 = 0x02;
const STREAM_FIN_BIT: u64 = 0x01;
const STREAM_TYPE_MAX: u64 = 0x0f;
/// PATH_CHALLENGE / PATH_RESPONSE data length (RFC 9000 §19.17–19.18).
pub(crate) const PATH_DATA_LEN: usize = 8;
/// One-byte type followed by eight opaque challenge/response bytes.
pub(crate) const PATH_FRAME_LEN: usize = 1 + PATH_DATA_LEN;
/// Local cap on outgoing CONNECTION_CLOSE reason text, in bytes.
pub(crate) const MAX_CLOSE_REASON_LEN: usize = 64;
// Conservative space reservations: one-byte frame type and maximum-width varints.
pub(crate) const ONE_VARINT_FRAME_LEN: usize = 1 + crate::codec::MAX_VARINT_LEN;
pub(crate) const TWO_VARINT_FRAME_LEN: usize = 1 + 2 * crate::codec::MAX_VARINT_LEN;
pub(crate) const THREE_VARINT_FRAME_LEN: usize = 1 + 3 * crate::codec::MAX_VARINT_LEN;
/// Encoded size of the multipath frame types 0x3e75..=0x3e7c.
const MP_TYPE_LEN: usize = 2;
/// Upper bound for a multipath frame with one path ID (at most 2^32-1).
pub(crate) const MP_PATH_FRAME_LEN: usize = MP_TYPE_LEN + 8;
/// Upper bound for a multipath frame with a path ID and one other varint.
pub(crate) const MP_PATH_VARINT_FRAME_LEN: usize = MP_PATH_FRAME_LEN + crate::codec::MAX_VARINT_LEN;

/// Encoded size of the frame types of the address discovery, alternative
/// address and NAT traversal extensions.
const EXT_TYPE_LEN: usize = 4;
/// Longest IP address and a port.
const ADDRESS_LEN: usize = 16 + 2;
pub(crate) const OBSERVED_ADDRESS_LEN: usize =
    EXT_TYPE_LEN + crate::codec::MAX_VARINT_LEN + ADDRESS_LEN;
/// Upper bound for the NAT traversal frames that consist of varints.
pub(crate) const PUNCH_VARINTS_LEN: usize = EXT_TYPE_LEN + 2 * crate::codec::MAX_VARINT_LEN;
/// Upper bound for a PUNCH_GRANT we send.
pub(crate) const PUNCH_GRANT_LEN: usize =
    EXT_TYPE_LEN + crate::codec::MAX_VARINT_LEN + 2 * (1 + crate::types::LOCAL_CID_LEN);
/// Upper bound for a PUNCH_REQUEST we send.
pub(crate) const PUNCH_REQUEST_LEN: usize = EXT_TYPE_LEN
    + 3 * crate::codec::MAX_VARINT_LEN
    + 1
    + crate::types::LOCAL_CID_LEN
    + 1
    + ADDRESS_LEN;
// Address types in ALTERNATIVE_ADDRESS and PUNCH_REQUEST.
const CURRENT_PATH: u64 = 0;
const IPV4: u64 = 1;
const IPV6: u64 = 2;

/// Frame type registry (RFC 9000 §19).
pub mod ty {
    pub const PADDING: u64 = 0x00;
    pub const PING: u64 = 0x01;
    pub const ACK: u64 = 0x02;
    pub const ACK_ECN: u64 = 0x03;
    pub const RESET_STREAM: u64 = 0x04;
    pub const STOP_SENDING: u64 = 0x05;
    pub const CRYPTO: u64 = 0x06;
    pub const NEW_TOKEN: u64 = 0x07;
    pub const STREAM: u64 = 0x08; // ..=0x0f
    pub const MAX_DATA: u64 = 0x10;
    pub const MAX_STREAM_DATA: u64 = 0x11;
    pub const MAX_STREAMS_BIDI: u64 = 0x12;
    pub const MAX_STREAMS_UNI: u64 = 0x13;
    pub const DATA_BLOCKED: u64 = 0x14;
    pub const STREAM_DATA_BLOCKED: u64 = 0x15;
    pub const STREAMS_BLOCKED_BIDI: u64 = 0x16;
    pub const STREAMS_BLOCKED_UNI: u64 = 0x17;
    pub const NEW_CONNECTION_ID: u64 = 0x18;
    pub const RETIRE_CONNECTION_ID: u64 = 0x19;
    pub const PATH_CHALLENGE: u64 = 0x1a;
    pub const PATH_RESPONSE: u64 = 0x1b;
    pub const CONNECTION_CLOSE: u64 = 0x1c;
    pub const CONNECTION_CLOSE_APP: u64 = 0x1d;
    pub const HANDSHAKE_DONE: u64 = 0x1e;
    /// DATAGRAM without a Length field: the payload runs to the end of the
    /// packet (RFC 9221 §4).
    pub const DATAGRAM: u64 = 0x30;
    /// DATAGRAM with a Length field (RFC 9221 §4).
    pub const DATAGRAM_LEN: u64 = 0x31;
    // Multipath frames (RFC 10069 §4).
    pub const PATH_ACK: u64 = 0x3e;
    pub const PATH_ACK_ECN: u64 = 0x3f;
    pub const PATH_ABANDON: u64 = 0x3e75;
    pub const PATH_STATUS_BACKUP: u64 = 0x3e76;
    pub const PATH_STATUS_AVAILABLE: u64 = 0x3e77;
    pub const PATH_NEW_CONNECTION_ID: u64 = 0x3e78;
    pub const PATH_RETIRE_CONNECTION_ID: u64 = 0x3e79;
    pub const MAX_PATH_ID: u64 = 0x3e7a;
    pub const PATHS_BLOCKED: u64 = 0x3e7b;
    pub const PATH_CIDS_BLOCKED: u64 = 0x3e7c;
    // draft-ietf-quic-address-discovery-01 §4.1
    pub const OBSERVED_ADDRESS_V4: u64 = 0x9f81a6;
    pub const OBSERVED_ADDRESS_V6: u64 = 0x9f81a7;
    // draft-munizaga-quic-alternative-server-address-02 (provisional)
    pub const ALTERNATIVE_ADDRESS: u64 = 0x1d58_45e2;
    // draft-seemann-quic-nat-traversal-04 §8
    pub const PUNCH_REQUEST: u64 = 0x3d_7e92;
    pub const PUNCH_DONE: u64 = 0x3d_7e95;
    pub const PUNCH_GRANT: u64 = 0x3d_7e96;
    pub const MAX_PUNCH_GRANTS: u64 = 0x3d_7e97;
}

/// Raw ACK range data; iterate with [`AckFrame::ranges`].
#[derive(Clone, Copy, Debug)]
pub struct AckFrame<'a> {
    pub largest: u64,
    pub delay: u64,
    pub first_range: u64,
    range_count: u64,
    raw_ranges: &'a [u8],
}

impl<'a> AckFrame<'a> {
    /// Iterate acknowledged packet-number ranges (inclusive), largest first.
    pub fn ranges(&self) -> AckRangeIter<'a> {
        AckRangeIter {
            r: Reader::new(self.raw_ranges),
            left: self.range_count,
            next: Some((self.largest - self.first_range, self.largest)),
        }
    }
}

pub struct AckRangeIter<'a> {
    r: Reader<'a>,
    left: u64,
    next: Option<(u64, u64)>,
}

impl Iterator for AckRangeIter<'_> {
    type Item = (u64, u64);
    fn next(&mut self) -> Option<(u64, u64)> {
        let cur = self.next.take()?;
        if self.left > 0 {
            self.left -= 1;
            // validated during parse
            let gap = self.r.varint().ok()?;
            let len = self.r.varint().ok()?;
            // Gap encodes missing packets minus one; ranges are inclusive (§19.3.1).
            let hi = cur.0 - gap - 2;
            self.next = Some((hi - len, hi));
        }
        Some(cur)
    }
}

/// Entries of an ALTERNATIVE_ADDRESS frame, validated by the parser.
#[derive(Clone, Copy, Debug)]
pub struct AddressEntries<'a> {
    count: u64,
    raw: &'a [u8],
}

impl<'a> AddressEntries<'a> {
    /// Priority hint and address of each entry in order, `None` being the
    /// one for the current path.
    pub fn iter(&self) -> impl Iterator<Item = Option<(u64, SocketAddr)>> + 'a {
        let mut r = Reader::new(self.raw);
        (0..self.count).map_while(move |_| parse_entry(&mut r).ok())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PunchRequest<'a> {
    pub grant: u64,
    pub cid: &'a [u8],
    pub client: SocketAddr,
    pub seq: u64,
    pub index: u64,
}

#[derive(Clone, Copy, Debug)]
pub enum Frame<'a> {
    Padding,
    Ping,
    Ack(AckFrame<'a>),
    ResetStream {
        id: u64,
        code: u64,
        final_size: u64,
    },
    StopSending {
        id: u64,
        code: u64,
    },
    Crypto {
        offset: u64,
        data: &'a [u8],
    },
    NewToken,
    Stream {
        id: u64,
        offset: u64,
        data: &'a [u8],
        fin: bool,
    },
    MaxData(u64),
    MaxStreamData {
        id: u64,
        max: u64,
    },
    MaxStreams {
        bidi: bool,
        max: u64,
    },
    DataBlocked,
    StreamDataBlocked {
        id: u64,
    },
    StreamsBlocked,
    NewConnectionId {
        seq: u64,
        retire_prior_to: u64,
        cid: &'a [u8],
        reset_token: [u8; RESET_TOKEN_LEN],
    },
    RetireConnectionId {
        seq: u64,
    },
    PathChallenge([u8; PATH_DATA_LEN]),
    PathResponse([u8; PATH_DATA_LEN]),
    ConnectionClose {
        app: bool,
        code: u64,
    },
    HandshakeDone,
    /// RFC 9221 DATAGRAM. `frame_len` is the encoded size of the whole frame
    /// (type, optional length and payload), which the receiver compares with
    /// its advertised `max_datagram_frame_size`.
    Datagram {
        data: &'a [u8],
        frame_len: usize,
    },
    // RFC 10069. Path IDs are as received: the connection checks them
    // against the limit it announced.
    PathAck {
        path: u64,
        ack: AckFrame<'a>,
    },
    PathAbandon {
        path: u64,
        code: u64,
    },
    /// PATH_STATUS_BACKUP or PATH_STATUS_AVAILABLE.
    PathStatus {
        path: u64,
        seq: u64,
        backup: bool,
    },
    PathNewConnectionId {
        path: u64,
        seq: u64,
        retire_prior_to: u64,
        cid: &'a [u8],
        reset_token: [u8; RESET_TOKEN_LEN],
    },
    PathRetireConnectionId {
        path: u64,
        seq: u64,
    },
    MaxPathId(u64),
    PathsBlocked(u64),
    PathCidsBlocked {
        path: u64,
        next_seq: u64,
    },
    ObservedAddress {
        seq: u64,
        address: SocketAddr,
    },
    AlternativeAddress {
        seq: u64,
        entries: AddressEntries<'a>,
    },
    PunchGrant {
        grant: u64,
        cids: [&'a [u8]; 2],
    },
    MaxPunchGrants(u64),
    PunchRequest(PunchRequest<'a>),
    PunchDone {
        grant: u64,
        status: PunchStatus,
    },
}

impl Frame<'_> {
    /// Frames allowed in Initial/Handshake packets (RFC 9000 §12.4).
    pub fn allowed_in_handshake(&self) -> bool {
        matches!(
            self,
            Frame::Padding
                | Frame::Ping
                | Frame::Ack(_)
                | Frame::Crypto { .. }
                | Frame::ConnectionClose { app: false, .. }
        )
    }
    /// Frames that do not make a packet "non-probing" (RFC 9000 §9.1).
    pub fn is_probing(&self) -> bool {
        matches!(
            self,
            Frame::Padding
                | Frame::PathChallenge(_)
                | Frame::PathResponse(_)
                | Frame::NewConnectionId { .. }
                | Frame::PathNewConnectionId { .. }
                | Frame::ObservedAddress { .. }
                | Frame::PunchRequest(_)
        )
    }
    /// Whether receipt requires an acknowledgement.
    pub fn ack_eliciting(&self) -> bool {
        !matches!(
            self,
            Frame::Padding | Frame::Ack(_) | Frame::PathAck { .. } | Frame::ConnectionClose { .. }
        )
    }
}

fn trunc(_: Truncated) -> TransportError {
    TransportError::frame("truncated frame")
}

/// Parse a single frame. Returns the frame and its type code.
pub fn parse<'a>(r: &mut Reader<'a>) -> Result<(Frame<'a>, u64), TransportError> {
    let start = r.position();
    let t = r.varint().map_err(trunc)?;
    let mut f = parse_body(t, r).map_err(|mut e| {
        e.frame_type = t;
        e
    })?;
    if let Frame::Datagram { frame_len, .. } = &mut f {
        *frame_len = r.position() - start;
    }
    Ok((f, t))
}

/// The fields that ACK and PATH_ACK share, after the type and path ID.
fn parse_ack<'a>(r: &mut Reader<'a>, ecn: bool) -> Result<AckFrame<'a>, TransportError> {
    let largest = r.varint().map_err(trunc)?;
    let delay = r.varint().map_err(trunc)?;
    let range_count = r.varint().map_err(trunc)?;
    let first_range = r.varint().map_err(trunc)?;
    if first_range > largest {
        return Err(TransportError::frame("ack range underflow"));
    }
    let start = r.position();
    let raw = r.clone().rest();
    let mut lo = largest - first_range;
    for _ in 0..range_count {
        let gap = r.varint().map_err(trunc)?;
        let len = r.varint().map_err(trunc)?;
        let hi = lo
            .checked_sub(gap + 2)
            .ok_or(TransportError::frame("ack gap underflow"))?;
        lo = hi
            .checked_sub(len)
            .ok_or(TransportError::frame("ack len underflow"))?;
    }
    let used = r.position() - start;
    if ecn {
        // Three ECN counters: ECT(0), ECT(1), CE (RFC 9000 §19.3.2).
        for _ in 0..3 {
            r.varint().map_err(trunc)?;
        }
    }
    Ok(AckFrame {
        largest,
        delay,
        first_range,
        range_count,
        raw_ranges: &raw[..used],
    })
}

/// Sequence number, Retire Prior To, connection ID and reset token, as in
/// NEW_CONNECTION_ID and PATH_NEW_CONNECTION_ID.
#[allow(clippy::type_complexity)]
fn parse_new_cid<'a>(
    r: &mut Reader<'a>,
) -> Result<(u64, u64, &'a [u8], [u8; RESET_TOKEN_LEN]), TransportError> {
    let seq = r.varint().map_err(trunc)?;
    let retire_prior_to = r.varint().map_err(trunc)?;
    let cid = r.vec8().map_err(trunc)?;
    if cid.is_empty() || cid.len() > MAX_CID_LEN || retire_prior_to > seq {
        return Err(TransportError::frame("bad NEW_CONNECTION_ID"));
    }
    let mut reset_token = [0; RESET_TOKEN_LEN];
    reset_token.copy_from_slice(r.bytes(RESET_TOKEN_LEN).map_err(trunc)?);
    Ok((seq, retire_prior_to, cid, reset_token))
}

fn parse_address(r: &mut Reader, v6: bool) -> Result<SocketAddr, TransportError> {
    let ip: IpAddr = if v6 {
        let mut ip = [0; 16];
        ip.copy_from_slice(r.bytes(16).map_err(trunc)?);
        ip.into()
    } else {
        let mut ip = [0; 4];
        ip.copy_from_slice(r.bytes(4).map_err(trunc)?);
        ip.into()
    };
    Ok(SocketAddr::new(ip, r.u16().map_err(trunc)?))
}

/// An entry of an ALTERNATIVE_ADDRESS frame.
fn parse_entry(r: &mut Reader) -> Result<Option<(u64, SocketAddr)>, TransportError> {
    let t = r.varint().map_err(trunc)?;
    if t == CURRENT_PATH {
        return Ok(None);
    }
    if t != IPV4 && t != IPV6 {
        return Err(TransportError::frame("unknown address type"));
    }
    let priority = r.varint().map_err(trunc)?;
    Ok(Some((priority, parse_address(r, t == IPV6)?)))
}

fn parse_entries<'a>(r: &mut Reader<'a>) -> Result<AddressEntries<'a>, TransportError> {
    let count = r.varint().map_err(trunc)?;
    let start = r.position();
    let raw = r.clone().rest();
    let mut current = false;
    // The highest priority hint so far on this side of the current path.
    let mut last = 0;
    // Bounded: every entry takes up at least a byte.
    for _ in 0..count {
        match parse_entry(r)? {
            None if current => return Err(TransportError::frame("second current path entry")),
            None => (current, last) = (true, 0),
            Some((priority, _)) if priority < last => {
                return Err(TransportError::frame("address entries out of order"));
            }
            Some((priority, _)) => last = priority,
        }
    }
    if !current {
        return Err(TransportError::frame("no current path entry"));
    }
    Ok(AddressEntries {
        count,
        raw: &raw[..r.position() - start],
    })
}

/// Length-prefixed connection ID of a NAT traversal frame.
fn parse_punch_cid<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], TransportError> {
    let cid = r.vec8().map_err(trunc)?;
    if cid.is_empty() || cid.len() > MAX_CID_LEN {
        return Err(TransportError::frame("bad punching connection id length"));
    }
    Ok(cid)
}

fn parse_body<'a>(t: u64, r: &mut Reader<'a>) -> Result<Frame<'a>, TransportError> {
    use ty::*;
    let f = match t {
        PADDING => {
            // swallow runs of padding cheaply
            while r.peek_u8() == Ok(0) {
                r.u8().ok();
            }
            Frame::Padding
        }
        PING => Frame::Ping,
        ACK | ACK_ECN => Frame::Ack(parse_ack(r, t == ACK_ECN)?),
        PATH_ACK | PATH_ACK_ECN => Frame::PathAck {
            path: r.varint().map_err(trunc)?,
            ack: parse_ack(r, t == PATH_ACK_ECN)?,
        },
        RESET_STREAM => Frame::ResetStream {
            id: r.varint().map_err(trunc)?,
            code: r.varint().map_err(trunc)?,
            final_size: r.varint().map_err(trunc)?,
        },
        STOP_SENDING => Frame::StopSending {
            id: r.varint().map_err(trunc)?,
            code: r.varint().map_err(trunc)?,
        },
        CRYPTO => {
            let offset = r.varint().map_err(trunc)?;
            let len = r.varint().map_err(trunc)?;
            if offset + len > crate::codec::VARINT_MAX {
                return Err(TransportError::new(
                    code::FRAME_ENCODING_ERROR,
                    "crypto offset overflow",
                ));
            }
            Frame::Crypto {
                offset,
                data: r
                    .bytes(usize::try_from(len).map_err(|_| trunc(crate::codec::Truncated))?)
                    .map_err(trunc)?,
            }
        }
        NEW_TOKEN => {
            let len = r.varint().map_err(trunc)?;
            if len == 0 {
                return Err(TransportError::frame("empty token"));
            }
            r.bytes(usize::try_from(len).map_err(|_| trunc(crate::codec::Truncated))?)
                .map_err(trunc)?;
            Frame::NewToken
        }
        STREAM..=STREAM_TYPE_MAX => {
            let id = r.varint().map_err(trunc)?;
            let offset = if t & STREAM_OFF_BIT != 0 {
                r.varint().map_err(trunc)?
            } else {
                0
            };
            let data = if t & STREAM_LEN_BIT != 0 {
                let len = r.varint().map_err(trunc)?;
                r.bytes(usize::try_from(len).map_err(|_| trunc(crate::codec::Truncated))?)
                    .map_err(trunc)?
            } else {
                r.rest()
            };
            if offset + data.len() as u64 > crate::codec::VARINT_MAX {
                return Err(TransportError::new(
                    code::FRAME_ENCODING_ERROR,
                    "stream offset overflow",
                ));
            }
            Frame::Stream {
                id,
                offset,
                data,
                fin: t & STREAM_FIN_BIT != 0,
            }
        }
        MAX_DATA => Frame::MaxData(r.varint().map_err(trunc)?),
        MAX_STREAM_DATA => Frame::MaxStreamData {
            id: r.varint().map_err(trunc)?,
            max: r.varint().map_err(trunc)?,
        },
        MAX_STREAMS_BIDI | MAX_STREAMS_UNI => {
            let max = r.varint().map_err(trunc)?;
            if max > MAX_STREAMS_LIMIT {
                return Err(TransportError::frame("max_streams too large"));
            }
            Frame::MaxStreams {
                bidi: t == MAX_STREAMS_BIDI,
                max,
            }
        }
        DATA_BLOCKED => {
            r.varint().map_err(trunc)?;
            Frame::DataBlocked
        }
        STREAM_DATA_BLOCKED => {
            let id = r.varint().map_err(trunc)?;
            r.varint().map_err(trunc)?;
            Frame::StreamDataBlocked { id }
        }
        STREAMS_BLOCKED_BIDI | STREAMS_BLOCKED_UNI => {
            let max = r.varint().map_err(trunc)?;
            if max > MAX_STREAMS_LIMIT {
                return Err(TransportError::frame("streams_blocked too large"));
            }
            Frame::StreamsBlocked
        }
        NEW_CONNECTION_ID => {
            let (seq, retire_prior_to, cid, reset_token) = parse_new_cid(r)?;
            Frame::NewConnectionId {
                seq,
                retire_prior_to,
                cid,
                reset_token,
            }
        }
        PATH_NEW_CONNECTION_ID => {
            let path = r.varint().map_err(trunc)?;
            let (seq, retire_prior_to, cid, reset_token) = parse_new_cid(r)?;
            Frame::PathNewConnectionId {
                path,
                seq,
                retire_prior_to,
                cid,
                reset_token,
            }
        }
        PATH_RETIRE_CONNECTION_ID => Frame::PathRetireConnectionId {
            path: r.varint().map_err(trunc)?,
            seq: r.varint().map_err(trunc)?,
        },
        PATH_ABANDON => Frame::PathAbandon {
            path: r.varint().map_err(trunc)?,
            code: r.varint().map_err(trunc)?,
        },
        PATH_STATUS_BACKUP | PATH_STATUS_AVAILABLE => Frame::PathStatus {
            path: r.varint().map_err(trunc)?,
            seq: r.varint().map_err(trunc)?,
            backup: t == PATH_STATUS_BACKUP,
        },
        MAX_PATH_ID => Frame::MaxPathId(r.varint().map_err(trunc)?),
        PATHS_BLOCKED => Frame::PathsBlocked(r.varint().map_err(trunc)?),
        PATH_CIDS_BLOCKED => Frame::PathCidsBlocked {
            path: r.varint().map_err(trunc)?,
            next_seq: r.varint().map_err(trunc)?,
        },
        RETIRE_CONNECTION_ID => Frame::RetireConnectionId {
            seq: r.varint().map_err(trunc)?,
        },
        PATH_CHALLENGE | PATH_RESPONSE => {
            let mut d = [0; PATH_DATA_LEN];
            d.copy_from_slice(r.bytes(PATH_DATA_LEN).map_err(trunc)?);
            if t == PATH_CHALLENGE {
                Frame::PathChallenge(d)
            } else {
                Frame::PathResponse(d)
            }
        }
        CONNECTION_CLOSE | CONNECTION_CLOSE_APP => {
            let app = t == CONNECTION_CLOSE_APP;
            let code = r.varint().map_err(trunc)?;
            // The offending frame type and reason phrase are not surfaced.
            if !app {
                r.varint().map_err(trunc)?;
            }
            let len = r.varint().map_err(trunc)?;
            r.bytes(usize::try_from(len).map_err(|_| trunc(crate::codec::Truncated))?)
                .map_err(trunc)?;
            Frame::ConnectionClose { app, code }
        }
        HANDSHAKE_DONE => Frame::HandshakeDone,
        DATAGRAM | DATAGRAM_LEN => {
            let data = if t == DATAGRAM_LEN {
                let len = r.varint().map_err(trunc)?;
                r.bytes(usize::try_from(len).map_err(|_| trunc(crate::codec::Truncated))?)
                    .map_err(trunc)?
            } else {
                r.rest()
            };
            // `parse` fills in the encoded frame length.
            Frame::Datagram { data, frame_len: 0 }
        }
        OBSERVED_ADDRESS_V4 | OBSERVED_ADDRESS_V6 => Frame::ObservedAddress {
            seq: r.varint().map_err(trunc)?,
            address: parse_address(r, t == OBSERVED_ADDRESS_V6)?,
        },
        ALTERNATIVE_ADDRESS => Frame::AlternativeAddress {
            seq: r.varint().map_err(trunc)?,
            entries: parse_entries(r)?,
        },
        PUNCH_GRANT => Frame::PunchGrant {
            grant: r.varint().map_err(trunc)?,
            cids: [parse_punch_cid(r)?, parse_punch_cid(r)?],
        },
        MAX_PUNCH_GRANTS => Frame::MaxPunchGrants(r.varint().map_err(trunc)?),
        PUNCH_REQUEST => {
            let grant = r.varint().map_err(trunc)?;
            let cid = parse_punch_cid(r)?;
            // One byte here, unlike in ALTERNATIVE_ADDRESS.
            let v6 = match r.u8().map_err(trunc)?.into() {
                IPV4 => false,
                IPV6 => true,
                _ => return Err(TransportError::frame("unknown address type")),
            };
            Frame::PunchRequest(PunchRequest {
                grant,
                cid,
                client: parse_address(r, v6)?,
                seq: r.varint().map_err(trunc)?,
                index: r.varint().map_err(trunc)?,
            })
        }
        PUNCH_DONE => Frame::PunchDone {
            grant: r.varint().map_err(trunc)?,
            status: PunchStatus::from_wire(r.varint().map_err(trunc)?)
                .ok_or(TransportError::frame("unknown PUNCH_DONE status"))?,
        },
        _ => return Err(TransportError::frame("unknown frame type")),
    };
    Ok(f)
}

// ---------------------------------------------------------------------------
// Encoding

/// Encode an ACK frame from ascending ranges (half-open), emitting as many
/// of the highest ranges as fit in `max_len` bytes. Returns the largest acked.
pub fn write_ack<I>(
    w: &mut Writer,
    ranges: I,
    delay: u64,
    max_len: usize,
) -> Result<u64, BufferFull>
where
    I: DoubleEndedIterator<Item = core::ops::Range<u64>> + Clone,
{
    write_ack_for(w, None, ranges, delay, max_len)
}

/// [`write_ack`], as a PATH_ACK for the packet number space of path `path`.
pub fn write_path_ack<I>(
    w: &mut Writer,
    path: u32,
    ranges: I,
    delay: u64,
    max_len: usize,
) -> Result<u64, BufferFull>
where
    I: DoubleEndedIterator<Item = core::ops::Range<u64>> + Clone,
{
    write_ack_for(w, Some(path), ranges, delay, max_len)
}

fn write_ack_for<I>(
    w: &mut Writer,
    path: Option<u32>,
    ranges: I,
    delay: u64,
    max_len: usize,
) -> Result<u64, BufferFull>
where
    I: DoubleEndedIterator<Item = core::ops::Range<u64>> + Clone,
{
    let mut it = ranges.clone().rev();
    let first = it.next().ok_or(BufferFull)?;
    let largest = first.end - 1;
    let first_range = first.end - 1 - first.start;
    // count how many extra ranges fit
    let mut size = 1
        + path.map_or(0, |p| varint_len(p.into()))
        + varint_len(largest)
        + varint_len(delay)
        + varint_len(first_range)
        + 1;
    if size > max_len {
        return Err(BufferFull);
    }
    let mut count = 0u64;
    let mut prev_lo = first.start;
    for r in it.clone() {
        let gap = prev_lo - r.end - 1;
        let len = r.end - 1 - r.start;
        let add = varint_len(gap) + varint_len(len);
        if size + add > max_len || count >= 32 {
            break;
        }
        size += add;
        count += 1;
        prev_lo = r.start;
    }
    match path {
        Some(path) => {
            w.varint(ty::PATH_ACK)?;
            w.varint(path.into())?;
        }
        None => w.varint(ty::ACK)?,
    }
    w.varint(largest)?;
    w.varint(delay)?;
    w.varint(count)?;
    w.varint(first_range)?;
    let mut prev_lo = first.start;
    for r in it.take(count as usize) {
        w.varint(prev_lo - r.end - 1)?;
        w.varint(r.end - 1 - r.start)?;
        prev_lo = r.start;
    }
    Ok(largest)
}

fn write_address(w: &mut Writer, address: SocketAddr) -> Result<(), BufferFull> {
    match address.ip() {
        IpAddr::V4(ip) => w.bytes(&ip.octets())?,
        IpAddr::V6(ip) => w.bytes(&ip.octets())?,
    }
    w.u16(address.port())
}

fn address_type(address: SocketAddr) -> u64 {
    if address.is_ipv4() { IPV4 } else { IPV6 }
}

pub fn write_observed_address(
    w: &mut Writer,
    seq: u64,
    address: SocketAddr,
) -> Result<(), BufferFull> {
    w.varint(if address.is_ipv4() {
        ty::OBSERVED_ADDRESS_V4
    } else {
        ty::OBSERVED_ADDRESS_V6
    })?;
    w.varint(seq)?;
    write_address(w, address)
}

/// Write an ALTERNATIVE_ADDRESS frame. `entries` are priority hints and
/// addresses in order, with `None` for the current path.
pub fn write_alternative_address(
    w: &mut Writer,
    seq: u64,
    entries: impl Iterator<Item = Option<(u64, SocketAddr)>> + Clone,
) -> Result<(), BufferFull> {
    w.varint(ty::ALTERNATIVE_ADDRESS)?;
    w.varint(seq)?;
    w.varint(entries.clone().count() as u64)?;
    for entry in entries {
        match entry {
            None => w.varint(CURRENT_PATH)?,
            Some((priority, address)) => {
                w.varint(address_type(address))?;
                w.varint(priority)?;
                write_address(w, address)?;
            }
        }
    }
    Ok(())
}

pub fn write_punch_grant(w: &mut Writer, grant: u64, cids: [&[u8]; 2]) -> Result<(), BufferFull> {
    w.varint(ty::PUNCH_GRANT)?;
    w.varint(grant)?;
    for cid in cids {
        w.u8(cid.len() as u8)?;
        w.bytes(cid)?;
    }
    Ok(())
}

pub fn write_punch_request(w: &mut Writer, r: &PunchRequest) -> Result<(), BufferFull> {
    w.varint(ty::PUNCH_REQUEST)?;
    w.varint(r.grant)?;
    w.u8(r.cid.len() as u8)?;
    w.bytes(r.cid)?;
    w.u8(address_type(r.client) as u8)?;
    write_address(w, r.client)?;
    w.varint(r.seq)?;
    w.varint(r.index)
}

/// Overhead of a CRYPTO frame header for given offset/len.
pub fn crypto_header_len(offset: u64, len: usize) -> usize {
    1 + varint_len(offset) + varint_len(len as u64)
}

pub fn write_crypto_header(w: &mut Writer, offset: u64, len: usize) -> Result<(), BufferFull> {
    w.varint(ty::CRYPTO)?;
    w.varint(offset)?;
    w.varint(len as u64)
}

/// Max header size of a STREAM frame with explicit length.
pub fn stream_header_len(id: u64, offset: u64, len: usize) -> usize {
    1 + varint_len(id) + if offset > 0 { varint_len(offset) } else { 0 } + varint_len(len as u64)
}

pub fn write_stream_header(
    w: &mut Writer,
    id: u64,
    offset: u64,
    len: usize,
    fin: bool,
) -> Result<(), BufferFull> {
    let mut t = ty::STREAM | STREAM_LEN_BIT;
    if offset > 0 {
        t |= STREAM_OFF_BIT;
    }
    if fin {
        t |= STREAM_FIN_BIT;
    }
    w.varint(t)?;
    w.varint(id)?;
    if offset > 0 {
        w.varint(offset)?;
    }
    w.varint(len as u64)
}

/// Encoded size of a DATAGRAM frame with a Length field carrying `len` bytes.
pub fn datagram_frame_len(len: usize) -> usize {
    1 + varint_len(len as u64) + len
}

/// Largest payload whose length-prefixed DATAGRAM frame fits in `frame_len`
/// bytes, or 0 if not even an empty frame fits.
pub fn datagram_payload_limit(frame_len: usize) -> usize {
    let mut len = frame_len.saturating_sub(1 + varint_len(frame_len as u64));
    while datagram_frame_len(len + 1) <= frame_len {
        len += 1;
    }
    len
}

/// Write a DATAGRAM frame header with a Length field; the payload follows.
pub fn write_datagram_header(w: &mut Writer, len: usize) -> Result<(), BufferFull> {
    w.varint(ty::DATAGRAM_LEN)?;
    w.varint(len as u64)
}

pub fn write_close(
    w: &mut Writer,
    app: bool,
    code: u64,
    frame_type: u64,
    reason: &[u8],
) -> Result<(), BufferFull> {
    // Local bound on transmitted reason text, not a QUIC wire limit.
    let reason = &reason[..reason.len().min(MAX_CLOSE_REASON_LEN)];
    if app {
        w.varint(ty::CONNECTION_CLOSE_APP)?;
        w.varint(code)?;
    } else {
        w.varint(ty::CONNECTION_CLOSE)?;
        w.varint(code)?;
        w.varint(frame_type)?;
    }
    w.varint(reason.len() as u64)?;
    w.bytes(reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;

    #[test]
    fn ack_roundtrip() {
        let mut rs = crate::ranges::RangeSet::<8>::new();
        rs.insert(0, 3);
        rs.insert(5, 6);
        rs.insert(10, 20);
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        let largest = write_ack(&mut w, rs.iter(), 7, 64).unwrap();
        assert_eq!(largest, 19);
        let n = w.len();
        let mut r = Reader::new(&buf[..n]);
        let (f, _) = parse(&mut r).unwrap();
        let Frame::Ack(a) = f else { panic!() };
        let got: Vec<_> = a.ranges().collect();
        assert_eq!(got, [(10, 19), (5, 5), (0, 2)]);
        assert!(r.is_empty());
    }

    #[test]
    fn multipath_frames() {
        let encode = |words: &[u64], tail: &[u8]| {
            let mut buf = [0u8; 96];
            let mut w = Writer::new(&mut buf);
            for &v in words {
                w.varint(v).unwrap();
            }
            w.bytes(tail).unwrap();
            w.written().to_vec()
        };
        // Type codepoints as assigned by IANA (RFC 10069 §6), all two bytes.
        assert_eq!(encode(&[ty::PATH_ABANDON], &[]), [0x7e, 0x75]);
        assert_eq!(encode(&[ty::PATH_CIDS_BLOCKED], &[]), [0x7e, 0x7c]);

        let mut rs = crate::ranges::RangeSet::<8>::new();
        rs.insert(0, 3);
        rs.insert(5, 6);
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        assert_eq!(write_path_ack(&mut w, 300, rs.iter(), 7, 64).unwrap(), 5);
        let (f, t) = parse(&mut Reader::new(w.written())).unwrap();
        assert_eq!(t, 0x3e);
        assert!(!f.ack_eliciting() && !f.allowed_in_handshake());
        let Frame::PathAck { path: 300, ack } = f else {
            panic!("{f:?}")
        };
        assert_eq!(ack.ranges().collect::<Vec<_>>(), [(5, 5), (0, 2)]);
        // The size bound covers the path ID.
        let mut w = Writer::new(&mut buf);
        assert!(write_path_ack(&mut w, u32::MAX, rs.iter(), 7, 8).is_err());

        // PATH_ACK with ECN counts, followed by another frame.
        let bytes = encode(&[0x3f, 2, 9, 0, 0, 1, 4, 5, 6, ty::PING], &[]);
        let mut r = Reader::new(&bytes);
        assert!(matches!(
            parse(&mut r).unwrap().0,
            Frame::PathAck { path: 2, ack } if ack.largest == 9
        ));
        assert!(matches!(parse(&mut r).unwrap().0, Frame::Ping));

        let mut cid = std::vec![4u8, 1, 2, 3, 4];
        cid.extend([9; RESET_TOKEN_LEN]);
        for bytes in [
            encode(&[0x3e75, 1, 0x3e], &[]),
            encode(&[0x3e76, 1, 2], &[]),
            encode(&[0x3e77, 1, 2], &[]),
            encode(&[0x3e78, 1, 2, 1], &cid),
            encode(&[0x3e79, 1, 2], &[]),
            encode(&[0x3e7a, 1], &[]),
            encode(&[0x3e7b, 1], &[]),
            encode(&[0x3e7c, 1, 2], &[]),
        ] {
            let mut r = Reader::new(&bytes);
            let (f, _) = parse(&mut r).unwrap();
            assert!(r.is_empty(), "{f:?}");
            assert!(f.ack_eliciting() && !f.allowed_in_handshake());
            match f {
                Frame::PathAbandon {
                    path: 1,
                    code: code::APPLICATION_ABANDON_PATH,
                }
                | Frame::PathStatus {
                    path: 1, seq: 2, ..
                }
                | Frame::PathNewConnectionId {
                    path: 1,
                    seq: 2,
                    retire_prior_to: 1,
                    cid: [1, 2, 3, 4],
                    ..
                }
                | Frame::PathRetireConnectionId { path: 1, seq: 2 }
                | Frame::MaxPathId(1)
                | Frame::PathsBlocked(1)
                | Frame::PathCidsBlocked {
                    path: 1,
                    next_seq: 2,
                } => {}
                f => panic!("{f:?}"),
            }
            for cut in 0..bytes.len() {
                let e = parse(&mut Reader::new(&bytes[..cut])).unwrap_err();
                assert_eq!(e.code, code::FRAME_ENCODING_ERROR);
            }
        }
        // The same connection ID rules as NEW_CONNECTION_ID.
        for bad in [
            encode(&[0x3e78, 1, 0, 1], &cid),
            encode(&[0x3e78, 1, 0, 0], &[0; 17]),
        ] {
            assert!(parse(&mut Reader::new(&bad)).is_err());
        }
    }

    #[test]
    fn address_frames() {
        let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:4433".parse().unwrap();
        let encode = |f: &dyn Fn(&mut Writer) -> Result<(), BufferFull>| {
            let mut buf = [0u8; 128];
            let mut w = Writer::new(&mut buf);
            f(&mut w).unwrap();
            w.written().to_vec()
        };
        // Octets from the draft's figures.
        assert_eq!(
            encode(&|w| write_observed_address(w, 5, v4)),
            [0x80, 0x9f, 0x81, 0xa6, 5, 192, 0, 2, 1, 1, 0xbb]
        );
        assert_eq!(
            encode(&|w| write_punch_grant(w, 1, [&[7], &[8, 9]])),
            [0x80, 0x3d, 0x7e, 0x96, 1, 1, 7, 2, 8, 9]
        );
        let request = |client| PunchRequest {
            grant: 1,
            cid: &[7, 8],
            client,
            seq: 3,
            index: 4,
        };
        assert_eq!(
            encode(&|w| write_punch_request(w, &request(v4))),
            [
                0x80, 0x3d, 0x7e, 0x92, 1, 2, 7, 8, 1, 192, 0, 2, 1, 1, 0xbb, 3, 4
            ]
        );
        let entries = [Some((1, v4)), Some((1, v6)), None, Some((0, v4))];
        let done = |status: u64| {
            encode(&|w| {
                w.varint(ty::PUNCH_DONE)?;
                w.varint(1)?;
                w.varint(status)
            })
        };
        let alternative = encode(&|w| write_alternative_address(w, 9, entries.into_iter()));
        assert_eq!(alternative[..7], [0x9d, 0x58, 0x45, 0xe2, 9, 4, 1]);

        for (bytes, probing) in [
            (encode(&|w| write_observed_address(w, 5, v4)), true),
            (encode(&|w| write_observed_address(w, 5, v6)), true),
            (encode(&|w| write_punch_request(w, &request(v4))), true),
            (encode(&|w| write_punch_request(w, &request(v6))), true),
            (encode(&|w| write_punch_grant(w, 1, [&[7], &[8, 9]])), false),
            (alternative, false),
            (done(3), false),
        ] {
            let mut r = Reader::new(&bytes);
            let (f, _) = parse(&mut r).unwrap();
            assert!(r.is_empty(), "{f:?}");
            assert!(f.ack_eliciting() && !f.allowed_in_handshake());
            assert_eq!(f.is_probing(), probing, "{f:?}");
            match f {
                Frame::ObservedAddress { seq: 5, address } => {
                    assert!(address == v4 || address == v6)
                }
                Frame::PunchRequest(p) => {
                    assert_eq!((p.grant, p.cid, p.seq, p.index), (1, &[7, 8][..], 3, 4));
                    assert!(p.client == v4 || p.client == v6);
                }
                Frame::PunchGrant {
                    grant: 1,
                    cids: [[7], [8, 9]],
                } => {}
                Frame::AlternativeAddress { seq: 9, entries: e } => {
                    assert_eq!(e.iter().collect::<Vec<_>>(), entries)
                }
                Frame::PunchDone {
                    grant: 1,
                    status: PunchStatus::StaleAdvertisement,
                } => {}
                f => panic!("{f:?}"),
            }
            for cut in 0..bytes.len() {
                let e = parse(&mut Reader::new(&bytes[..cut])).unwrap_err();
                assert_eq!(e.code, code::FRAME_ENCODING_ERROR);
            }
        }

        let entries = |list: &[Option<(u64, SocketAddr)>]| {
            encode(&|w| write_alternative_address(w, 9, list.iter().copied()))
        };
        let mut unknown_type = entries(&[None]);
        *unknown_type.last_mut().unwrap() = 3;
        let mut bad_family = encode(&|w| write_punch_request(w, &request(v4)));
        bad_family[8] = 0;
        let long = [1; MAX_CID_LEN + 1];
        for bad in [
            entries(&[]),
            entries(&[Some((0, v4))]),
            entries(&[None, None]),
            entries(&[Some((2, v4)), Some((1, v4)), None]),
            entries(&[None, Some((2, v4)), Some((1, v4))]),
            unknown_type,
            bad_family,
            encode(&|w| write_punch_grant(w, 1, [&[], &[8]])),
            encode(&|w| write_punch_grant(w, 1, [&[7], &long])),
            done(4),
        ] {
            let e = parse(&mut Reader::new(&bad)).unwrap_err();
            assert_eq!(e.code, code::FRAME_ENCODING_ERROR, "{bad:x?}");
        }
    }

    #[test]
    fn stream_frame() {
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        write_stream_header(&mut w, 4, 100, 3, true).unwrap();
        w.bytes(b"abc").unwrap();
        let n = w.len();
        let (f, _) = parse(&mut Reader::new(&buf[..n])).unwrap();
        match f {
            Frame::Stream {
                id: 4,
                offset: 100,
                data: b"abc",
                fin: true,
            } => {}
            _ => panic!("{f:?}"),
        }
    }

    #[test]
    fn datagram_frames() {
        // With a Length field, followed by another frame.
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        write_datagram_header(&mut w, 3).unwrap();
        w.bytes(b"abc").unwrap();
        w.varint(ty::PING).unwrap();
        let n = w.len();
        let mut r = Reader::new(&buf[..n]);
        let (f, t) = parse(&mut r).unwrap();
        assert_eq!(t, ty::DATAGRAM_LEN);
        match f {
            Frame::Datagram {
                data: b"abc",
                frame_len: 5,
            } => {}
            _ => panic!("{f:?}"),
        }
        assert!(f.ack_eliciting());
        assert!(!f.allowed_in_handshake());
        assert!(matches!(parse(&mut r).unwrap().0, Frame::Ping));

        // Without a Length field the payload runs to the end of the packet.
        let raw = [0x30, 1, 2, 3, 4];
        let mut r = Reader::new(&raw);
        match parse(&mut r).unwrap().0 {
            Frame::Datagram {
                data: [1, 2, 3, 4],
                frame_len: 5,
            } => {}
            f => panic!("{f:?}"),
        }
        assert!(r.is_empty());

        // An empty payload is valid; a length past the packet is not.
        assert!(matches!(
            parse(&mut Reader::new(&[0x30])).unwrap().0,
            Frame::Datagram {
                data: [],
                frame_len: 1
            }
        ));
        let e = parse(&mut Reader::new(&[0x31, 4, 1, 2])).unwrap_err();
        assert_eq!(e.code, code::FRAME_ENCODING_ERROR);
        assert_eq!(e.frame_type, ty::DATAGRAM_LEN);
    }

    #[test]
    fn datagram_payload_limit_is_tight() {
        for frame_len in 0..20_000 {
            let len = datagram_payload_limit(frame_len);
            if frame_len < 2 {
                assert_eq!(len, 0);
                continue;
            }
            assert!(datagram_frame_len(len) <= frame_len, "{frame_len}");
            assert!(datagram_frame_len(len + 1) > frame_len, "{frame_len}");
        }
    }
}
