//! QUIC transport parameters (RFC 9000 §18).

use crate::codec::{BufferFull, Reader, Writer, varint_len};
use crate::config::AddressDiscovery;
use crate::packet::{MIN_INITIAL_SIZE, Version, VersionList};
use crate::types::{ConnectionId, MAX_STREAMS_LIMIT, RESET_TOKEN_LEN, TransportError, code};

// Defaults and validity bounds for transport parameters (RFC 9000 §18.2).
pub(crate) const MAX_UDP_PAYLOAD_SIZE: u64 = 65_527;
pub(crate) const DEFAULT_ACK_DELAY_EXPONENT: u64 = 3;
pub(crate) const DEFAULT_MAX_ACK_DELAY_MS: u64 = 25;
pub(crate) const MIN_ACTIVE_CID_LIMIT: u64 = 2;
const MAX_ACK_DELAY_EXPONENT: u64 = 20;
// The upper bound is exclusive; max_ack_delay is expressed in milliseconds.
const MAX_ACK_DELAY_BOUND_MS: u64 = 1 << 14;
// Parameters with one-byte identifiers (0x00..=0x3f) are tracked in a bitmask.
// At most this many parameters with larger identifiers are accepted, so
// duplicate detection stays bounded in time and stack (cf. tls::MAX_EXTENSIONS).
const MAX_WIDE_PARAMS: usize = 32;

// Transport parameter identifiers (RFC 9000 §18.2).
mod id {
    pub const ORIGINAL_DCID: u64 = 0x00;
    pub const MAX_IDLE_TIMEOUT: u64 = 0x01;
    pub const STATELESS_RESET_TOKEN: u64 = 0x02;
    pub const MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
    pub const INITIAL_MAX_DATA: u64 = 0x04;
    pub const INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
    pub const INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
    pub const INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
    pub const INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
    pub const INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
    pub const ACK_DELAY_EXPONENT: u64 = 0x0a;
    pub const MAX_ACK_DELAY: u64 = 0x0b;
    pub const DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
    pub const PREFERRED_ADDRESS: u64 = 0x0d;
    pub const ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
    pub const INITIAL_SCID: u64 = 0x0f;
    pub const RETRY_SCID: u64 = 0x10;
    pub const VERSION_INFORMATION: u64 = 0x11; // RFC 9368 §10.1
    pub const MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20; // RFC 9221 §3
    pub const INITIAL_MAX_PATH_ID: u64 = 0x3e; // RFC 10069 §2.1
    pub const ADDRESS_DISCOVERY: u64 = 0x9f81_a176; // draft-ietf-quic-address-discovery-01
    // draft-munizaga-quic-alternative-server-address-02 (provisional)
    pub const ALTERNATIVE_ADDRESS: u64 = 0xff_0969_d85c;
    pub const NAT_TRAVERSAL: u64 = 0x3d7e_9f0b_ca12_fea6; // draft-seemann-quic-nat-traversal-04
}

/// RFC 9368 §3 Version Information. Only the available versions we support are
/// retained; unknown versions are parsed and validated without allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionInformation {
    pub chosen: u32,
    /// Supported versions from the sender's Available Versions, in its order.
    pub(crate) available: VersionList,
    /// The sender listed no available versions at all, not even unknown ones.
    /// Only a server may do so (RFC 9368 §3).
    pub(crate) none_available: bool,
}

impl VersionInformation {
    pub(crate) fn local(chosen: Version, available: &[Version]) -> Self {
        Self {
            chosen: chosen.wire(),
            available: VersionList::new(available),
            none_available: available.is_empty(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportParams {
    pub original_dcid: Option<ConnectionId>,
    /// Milliseconds; 0 = disabled.
    pub max_idle_timeout: u64,
    pub stateless_reset_token: Option<[u8; RESET_TOKEN_LEN]>,
    pub max_udp_payload_size: u64,
    pub initial_max_data: u64,
    pub initial_max_stream_data_bidi_local: u64,
    pub initial_max_stream_data_bidi_remote: u64,
    pub initial_max_stream_data_uni: u64,
    pub initial_max_streams_bidi: u64,
    pub initial_max_streams_uni: u64,
    pub ack_delay_exponent: u64,
    /// Milliseconds.
    pub max_ack_delay: u64,
    pub disable_active_migration: bool,
    pub active_connection_id_limit: u64,
    pub initial_scid: Option<ConnectionId>,
    pub retry_scid: Option<ConnectionId>,
    pub version_information: Option<VersionInformation>,
    /// Largest DATAGRAM frame accepted, in bytes (RFC 9221 §3); 0 means
    /// DATAGRAM frames are not supported.
    pub max_datagram_frame_size: u64,
    /// Highest path ID the sender accepts at first (RFC 10069 §2.1); `None`
    /// means it does not support multipath.
    pub initial_max_path_id: Option<u32>,
    pub address_discovery: AddressDiscovery,
    /// Client only: ALTERNATIVE_ADDRESS frames are welcome.
    pub alternative_address: bool,
    pub nat_traversal: Option<NatTraversal>,
}

/// The nat_traversal parameter, whose value depends on the sender's role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatTraversal {
    /// The initial limit on the number of grants.
    Client(u64),
    Server,
}

impl TransportParams {
    /// Protocol defaults for absent parameters.
    pub const DEFAULT: Self = Self {
        original_dcid: None,
        max_idle_timeout: 0,
        stateless_reset_token: None,
        max_udp_payload_size: MAX_UDP_PAYLOAD_SIZE,
        initial_max_data: 0,
        initial_max_stream_data_bidi_local: 0,
        initial_max_stream_data_bidi_remote: 0,
        initial_max_stream_data_uni: 0,
        initial_max_streams_bidi: 0,
        initial_max_streams_uni: 0,
        ack_delay_exponent: DEFAULT_ACK_DELAY_EXPONENT,
        max_ack_delay: DEFAULT_MAX_ACK_DELAY_MS,
        disable_active_migration: false,
        active_connection_id_limit: MIN_ACTIVE_CID_LIMIT,
        initial_scid: None,
        retry_scid: None,
        version_information: None,
        max_datagram_frame_size: 0,
        initial_max_path_id: None,
        address_discovery: AddressDiscovery::Disabled,
        alternative_address: false,
        nat_traversal: None,
    };

    pub fn encode(&self, w: &mut Writer) -> Result<(), BufferFull> {
        fn int(w: &mut Writer, id: u64, v: u64) -> Result<(), BufferFull> {
            w.varint(id)?;
            w.varint(varint_len(v) as u64)?;
            w.varint(v)
        }
        fn bytes(w: &mut Writer, id: u64, b: &[u8]) -> Result<(), BufferFull> {
            w.varint(id)?;
            w.varint(b.len() as u64)?;
            w.bytes(b)
        }
        let d = &Self::DEFAULT;
        if let Some(c) = &self.original_dcid {
            bytes(w, id::ORIGINAL_DCID, c.as_slice())?;
        }
        if self.max_idle_timeout != 0 {
            int(w, id::MAX_IDLE_TIMEOUT, self.max_idle_timeout)?;
        }
        if let Some(t) = &self.stateless_reset_token {
            bytes(w, id::STATELESS_RESET_TOKEN, t)?;
        }
        if self.max_udp_payload_size != d.max_udp_payload_size {
            int(w, id::MAX_UDP_PAYLOAD_SIZE, self.max_udp_payload_size)?;
        }
        int(w, id::INITIAL_MAX_DATA, self.initial_max_data)?;
        int(
            w,
            id::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
            self.initial_max_stream_data_bidi_local,
        )?;
        int(
            w,
            id::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
            self.initial_max_stream_data_bidi_remote,
        )?;
        int(
            w,
            id::INITIAL_MAX_STREAM_DATA_UNI,
            self.initial_max_stream_data_uni,
        )?;
        int(
            w,
            id::INITIAL_MAX_STREAMS_BIDI,
            self.initial_max_streams_bidi,
        )?;
        int(w, id::INITIAL_MAX_STREAMS_UNI, self.initial_max_streams_uni)?;
        if self.ack_delay_exponent != d.ack_delay_exponent {
            int(w, id::ACK_DELAY_EXPONENT, self.ack_delay_exponent)?;
        }
        if self.max_ack_delay != d.max_ack_delay {
            int(w, id::MAX_ACK_DELAY, self.max_ack_delay)?;
        }
        if self.disable_active_migration {
            w.varint(id::DISABLE_ACTIVE_MIGRATION)?;
            w.varint(0)?;
        }
        if self.active_connection_id_limit != d.active_connection_id_limit {
            int(
                w,
                id::ACTIVE_CONNECTION_ID_LIMIT,
                self.active_connection_id_limit,
            )?;
        }
        if let Some(c) = &self.initial_scid {
            bytes(w, id::INITIAL_SCID, c.as_slice())?;
        }
        if let Some(c) = &self.retry_scid {
            bytes(w, id::RETRY_SCID, c.as_slice())?;
        }
        if let Some(v) = self.version_information {
            w.varint(id::VERSION_INFORMATION)?;
            let available = v.available.as_slice();
            w.varint(4 + 4 * available.len() as u64)?;
            w.u32(v.chosen)?;
            for a in available {
                w.u32(a.wire())?;
            }
        }
        if self.max_datagram_frame_size != 0 {
            int(w, id::MAX_DATAGRAM_FRAME_SIZE, self.max_datagram_frame_size)?;
        }
        if let Some(max) = self.initial_max_path_id {
            int(w, id::INITIAL_MAX_PATH_ID, max.into())?;
        }
        if let Some(v) = self.address_discovery.wire() {
            int(w, id::ADDRESS_DISCOVERY, v)?;
        }
        if self.alternative_address {
            // No address types beyond the ones that are always supported.
            bytes(w, id::ALTERNATIVE_ADDRESS, &[])?;
        }
        match self.nat_traversal {
            Some(NatTraversal::Client(grants)) => int(w, id::NAT_TRAVERSAL, grants)?,
            Some(NatTraversal::Server) => bytes(w, id::NAT_TRAVERSAL, &[])?,
            None => {}
        }
        Ok(())
    }

    /// Decode parameters sent by the peer. `from_server` enables checks on
    /// server-only parameters.
    pub fn decode(buf: &[u8], from_server: bool) -> Result<Self, TransportError> {
        let err = |r| TransportError::new(code::TRANSPORT_PARAMETER_ERROR, r);
        let mut p = Self::DEFAULT;
        let mut r = Reader::new(buf);
        // Every parameter, known or not, must be unique (RFC 9000 §7.4).
        let mut seen: u64 = 0;
        let mut wide = [0u64; MAX_WIDE_PARAMS];
        let mut wide_count = 0;
        while !r.is_empty() {
            let pid = r.varint().map_err(|_| err("truncated id"))?;
            let len = r.varint_usize().map_err(|_| err("invalid len"))?;
            let val = r.bytes(len).map_err(|_| err("truncated value"))?;
            if pid < 64 {
                if seen & (1 << pid) != 0 {
                    return Err(err("duplicate parameter"));
                }
                seen |= 1 << pid;
            } else {
                if wide[..wide_count].contains(&pid) {
                    return Err(err("duplicate parameter"));
                }
                if wide_count == MAX_WIDE_PARAMS {
                    return Err(err("too many transport parameters"));
                }
                wide[wide_count] = pid;
                wide_count += 1;
            }
            let int = || -> Result<u64, TransportError> {
                let mut vr = Reader::new(val);
                let v = vr.varint().map_err(|_| err("bad integer"))?;
                if !vr.is_empty() {
                    return Err(err("bad integer length"));
                }
                Ok(v)
            };
            let cid = || ConnectionId::new(val).ok_or(err("cid too long"));
            match pid {
                id::ORIGINAL_DCID
                | id::STATELESS_RESET_TOKEN
                | id::PREFERRED_ADDRESS
                | id::RETRY_SCID
                    if !from_server =>
                {
                    return Err(err("server-only parameter from client"));
                }
                id::ORIGINAL_DCID => p.original_dcid = Some(cid()?),
                id::MAX_IDLE_TIMEOUT => p.max_idle_timeout = int()?,
                id::STATELESS_RESET_TOKEN => {
                    let t: [u8; RESET_TOKEN_LEN] =
                        val.try_into().map_err(|_| err("bad reset token"))?;
                    p.stateless_reset_token = Some(t);
                }
                id::MAX_UDP_PAYLOAD_SIZE => {
                    p.max_udp_payload_size = int()?;
                    if p.max_udp_payload_size < MIN_INITIAL_SIZE as u64 {
                        return Err(err("max_udp_payload_size < 1200"));
                    }
                }
                id::INITIAL_MAX_DATA => p.initial_max_data = int()?,
                id::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
                    p.initial_max_stream_data_bidi_local = int()?
                }
                id::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                    p.initial_max_stream_data_bidi_remote = int()?
                }
                id::INITIAL_MAX_STREAM_DATA_UNI => p.initial_max_stream_data_uni = int()?,
                id::INITIAL_MAX_STREAMS_BIDI => {
                    p.initial_max_streams_bidi = int()?;
                    if p.initial_max_streams_bidi > MAX_STREAMS_LIMIT {
                        return Err(err("max_streams_bidi too large"));
                    }
                }
                id::INITIAL_MAX_STREAMS_UNI => {
                    p.initial_max_streams_uni = int()?;
                    if p.initial_max_streams_uni > MAX_STREAMS_LIMIT {
                        return Err(err("max_streams_uni too large"));
                    }
                }
                id::ACK_DELAY_EXPONENT => {
                    p.ack_delay_exponent = int()?;
                    if p.ack_delay_exponent > MAX_ACK_DELAY_EXPONENT {
                        return Err(err("ack_delay_exponent > 20"));
                    }
                }
                id::MAX_ACK_DELAY => {
                    p.max_ack_delay = int()?;
                    if p.max_ack_delay >= MAX_ACK_DELAY_BOUND_MS {
                        return Err(err("max_ack_delay too large"));
                    }
                }
                id::DISABLE_ACTIVE_MIGRATION => {
                    if len != 0 {
                        return Err(err("disable_active_migration not empty"));
                    }
                    p.disable_active_migration = true;
                }
                id::PREFERRED_ADDRESS => {
                    // We do not use preferred addresses, but validate their wire format.
                    let mut a = Reader::new(val);
                    a.bytes(4 + 2 + 16 + 2)
                        .map_err(|_| err("truncated preferred address"))?;
                    let cid_len =
                        a.u8().map_err(|_| err("missing preferred address cid"))? as usize;
                    if !(1..=crate::types::MAX_CID_LEN).contains(&cid_len) {
                        return Err(err("invalid preferred address cid length"));
                    }
                    a.bytes(cid_len + RESET_TOKEN_LEN)
                        .map_err(|_| err("truncated preferred address"))?;
                    if !a.is_empty() {
                        return Err(err("trailing preferred address data"));
                    }
                }
                id::ACTIVE_CONNECTION_ID_LIMIT => {
                    p.active_connection_id_limit = int()?;
                    if p.active_connection_id_limit < MIN_ACTIVE_CID_LIMIT {
                        return Err(err("active_connection_id_limit < 2"));
                    }
                }
                id::INITIAL_SCID => p.initial_scid = Some(cid()?),
                id::RETRY_SCID => p.retry_scid = Some(cid()?),
                id::VERSION_INFORMATION => {
                    if len < 4 || !len.is_multiple_of(4) {
                        return Err(err("bad version_information length"));
                    }
                    let mut versions = Reader::new(val);
                    let chosen = versions.u32().map_err(|_| err("missing chosen version"))?;
                    if chosen == 0 {
                        return Err(err("zero chosen version"));
                    }
                    let mut info = VersionInformation {
                        chosen,
                        available: VersionList::EMPTY,
                        none_available: versions.is_empty(),
                    };
                    let mut contains_chosen = false;
                    while !versions.is_empty() {
                        let v = versions.u32().map_err(|_| err("bad available version"))?;
                        if v == 0 {
                            return Err(err("zero available version"));
                        }
                        contains_chosen |= v == chosen;
                        if let Some(v) = Version::from_wire(v) {
                            info.available.push(v);
                        }
                    }
                    if !from_server && !contains_chosen {
                        return Err(err("chosen version missing from client offer"));
                    }
                    p.version_information = Some(info);
                }
                id::MAX_DATAGRAM_FRAME_SIZE => p.max_datagram_frame_size = int()?,
                id::INITIAL_MAX_PATH_ID => {
                    let max = u32::try_from(int()?)
                        .map_err(|_| err("initial_max_path_id above 2^32-1"))?;
                    p.initial_max_path_id = Some(max);
                }
                id::ADDRESS_DISCOVERY => {
                    p.address_discovery =
                        AddressDiscovery::from_wire(int()?).ok_or(err("bad address_discovery"))?;
                }
                id::ALTERNATIVE_ADDRESS => {
                    if from_server {
                        return Err(err("alternative_address from server"));
                    }
                    // Further address types: strictly increasing, and of no
                    // use to us.
                    let mut types = Reader::new(val);
                    let mut last = None;
                    while !types.is_empty() {
                        let t = types.varint().map_err(|_| err("bad address type"))?;
                        if last.is_some_and(|l| t <= l) {
                            return Err(err("address types out of order"));
                        }
                        last = Some(t);
                    }
                    p.alternative_address = true;
                }
                id::NAT_TRAVERSAL => {
                    p.nat_traversal = Some(if !from_server {
                        NatTraversal::Client(int()?)
                    } else if val.is_empty() {
                        NatTraversal::Server
                    } else {
                        return Err(err("nat_traversal from server not empty"));
                    });
                }
                _ => {} // unknown / GREASE: ignore
            }
        }
        if p.initial_scid.is_none() {
            return Err(err("missing initial_source_connection_id"));
        }
        if seen & (1 << id::PREFERRED_ADDRESS) != 0
            && p.initial_scid.is_some_and(|cid| cid.is_empty())
        {
            return Err(err("preferred address with zero-length initial cid"));
        }
        if !from_server && p.nat_traversal.is_some() && !p.alternative_address {
            return Err(err("nat_traversal without alternative_address"));
        }
        if from_server && p.original_dcid.is_none() {
            return Err(err("missing original_destination_connection_id"));
        }
        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_unknown_parameters_are_rejected() {
        let mut buf = [0; 128];
        let mut w = Writer::new(&mut buf);
        w.varint(id::INITIAL_SCID).unwrap();
        w.varint(0).unwrap();
        w.varint(0x1234).unwrap();
        w.varint(0).unwrap();
        assert!(TransportParams::decode(w.written(), false).is_ok());
        w.varint(0x1234).unwrap();
        w.varint(0).unwrap();
        assert_eq!(
            TransportParams::decode(w.written(), false)
                .unwrap_err()
                .reason,
            "duplicate parameter"
        );
    }

    #[test]
    fn address_extensions() {
        // The parameters after an empty initial_source_connection_id (and for
        // a server, original_destination_connection_id).
        let decode = |params: &[(u64, &[u8])], from_server: bool| {
            let mut buf = [0; 128];
            let mut w = Writer::new(&mut buf);
            for (id, v) in [(id::INITIAL_SCID, &[][..]), (id::ORIGINAL_DCID, &[])]
                .iter()
                .take(1 + from_server as usize)
                .chain(params)
            {
                w.varint(*id).unwrap();
                w.varint(v.len() as u64).unwrap();
                w.bytes(v).unwrap();
            }
            let p = TransportParams::decode(w.written(), from_server);
            if let Err(e) = &p {
                assert_eq!(e.code, code::TRANSPORT_PARAMETER_ERROR);
            } else {
                // Survives re-encoding.
                let mut buf = [0; 128];
                let mut w = Writer::new(&mut buf);
                p.unwrap().encode(&mut w).unwrap();
                assert_eq!(TransportParams::decode(w.written(), from_server), p);
            }
            p
        };
        let ad = |v: &'static [u8]| decode(&[(0x9f81a176, v)], true).map(|p| p.address_discovery);
        assert_eq!(ad(&[0]), Ok(AddressDiscovery::Provide));
        assert_eq!(ad(&[1]), Ok(AddressDiscovery::Receive));
        assert_eq!(ad(&[2]), Ok(AddressDiscovery::Both));
        for bad in [&[][..], &[3], &[0, 0]] {
            assert!(ad(bad).is_err());
        }

        const ALT: u64 = 0xff0969d85c;
        const NAT: u64 = 0x3d7e9f0bca12fea6;
        for (types, ok) in [
            (&[][..], true),
            (&[3, 9], true),
            (&[3, 3], false),
            (&[4, 3], false),
            (&[0x40], false),
        ] {
            assert_eq!(decode(&[(ALT, types)], false).is_ok(), ok, "{types:?}");
        }
        assert!(decode(&[(ALT, &[])], true).is_err());
        let p = decode(&[(NAT, &[7]), (ALT, &[])], false).unwrap();
        assert_eq!(p.nat_traversal, Some(NatTraversal::Client(7)));
        assert!(decode(&[(NAT, &[7])], false).is_err());
        assert!(decode(&[(NAT, &[]), (ALT, &[])], false).is_err());
        assert!(decode(&[(NAT, &[7, 7]), (ALT, &[])], false).is_err());
        let p = decode(&[(NAT, &[])], true).unwrap();
        assert_eq!(p.nat_traversal, Some(NatTraversal::Server));
        assert!(decode(&[(NAT, &[7])], true).is_err());
    }

    #[test]
    fn initial_max_path_id_bounds() {
        let decode = |v: u64| {
            let mut buf = [0; 32];
            let mut w = Writer::new(&mut buf);
            w.varint(id::INITIAL_SCID).unwrap();
            w.varint(0).unwrap();
            w.varint(id::INITIAL_MAX_PATH_ID).unwrap();
            w.varint(varint_len(v) as u64).unwrap();
            w.varint(v).unwrap();
            TransportParams::decode(w.written(), false)
        };
        assert_eq!(decode(0).unwrap().initial_max_path_id, Some(0));
        assert_eq!(
            decode(u32::MAX as u64).unwrap().initial_max_path_id,
            Some(u32::MAX)
        );
        assert_eq!(
            decode(1 << 32).unwrap_err().code,
            code::TRANSPORT_PARAMETER_ERROR
        );
        let mut p = TransportParams::DEFAULT;
        p.initial_scid = Some(ConnectionId::EMPTY);
        p.initial_max_path_id = Some(3);
        let mut buf = [0; 64];
        let mut w = Writer::new(&mut buf);
        p.encode(&mut w).unwrap();
        assert_eq!(TransportParams::decode(w.written(), false).unwrap(), p);
    }

    /// `initial_scid` followed by `count` empty parameters with distinct
    /// two-byte identifiers starting at `first`.
    fn wide_params(buf: &mut [u8], first: u64, count: u64) -> usize {
        let mut w = Writer::new(buf);
        w.varint(id::INITIAL_SCID).unwrap();
        w.varint(0).unwrap();
        for pid in first..first + count {
            w.varint_fixed(pid, 2).unwrap();
            w.varint(0).unwrap();
        }
        w.len()
    }

    #[test]
    fn wide_parameter_count_is_bounded() {
        let mut buf = [0; 3 * 4096];
        let n = wide_params(&mut buf, 0x40, MAX_WIDE_PARAMS as u64);
        assert!(TransportParams::decode(&buf[..n], false).is_ok());
        let n = wide_params(&mut buf, 0x40, MAX_WIDE_PARAMS as u64 + 1);
        assert_eq!(
            TransportParams::decode(&buf[..n], false)
                .unwrap_err()
                .reason,
            "too many transport parameters"
        );
        // A ClientHello-sized block of distinct parameters is rejected after
        // at most MAX_WIDE_PARAMS + 1 entries rather than scanned quadratically.
        let n = wide_params(&mut buf, 0x40, 4000);
        assert_eq!(
            TransportParams::decode(&buf[..n], false)
                .unwrap_err()
                .reason,
            "too many transport parameters"
        );
    }

    #[test]
    fn one_byte_identifiers_do_not_count_toward_wide_limit() {
        // Every unknown one-byte identifier (0x12..=0x3f, except the known
        // max_datagram_frame_size and initial_max_path_id) plus a full set of
        // wide identifiers.
        let mut buf = [0; 512];
        let mut w = Writer::new(&mut buf);
        w.varint(id::INITIAL_SCID).unwrap();
        w.varint(0).unwrap();
        for pid in (0x12..0x40)
            .filter(|&p| p != id::MAX_DATAGRAM_FRAME_SIZE && p != id::INITIAL_MAX_PATH_ID)
        {
            w.varint(pid).unwrap();
            w.varint(0).unwrap();
        }
        for pid in 0x1000..0x1000 + MAX_WIDE_PARAMS as u64 {
            w.varint(pid).unwrap();
            w.varint(0).unwrap();
        }
        assert!(TransportParams::decode(w.written(), false).is_ok());
    }

    #[test]
    fn duplicates_detected_across_encodings_and_ranges() {
        for (first, second) in [
            // Same one-byte identifier, the second non-minimally encoded.
            (&[0x12, 0x00][..], &[0x40, 0x12, 0x00][..]),
            // Same wide identifier in two- and four-byte encodings.
            (&[0x7a, 0xbd, 0x00], &[0x80, 0x00, 0x3a, 0xbd, 0x00]),
            // GREASE-style eight-byte identifier.
            (
                &[0xc0, 0, 0, 0, 0, 0, 0x01, 0x1b, 0x00],
                &[0xc0, 0, 0, 0, 0, 0, 0x01, 0x1b, 0x00],
            ),
        ] {
            let mut buf = [0u8; 32];
            buf[..2].copy_from_slice(&[0x0f, 0x00]);
            let mut n = 2;
            buf[n..n + first.len()].copy_from_slice(first);
            n += first.len();
            assert!(TransportParams::decode(&buf[..n], false).is_ok());
            buf[n..n + second.len()].copy_from_slice(second);
            n += second.len();
            assert_eq!(
                TransportParams::decode(&buf[..n], false)
                    .unwrap_err()
                    .reason,
                "duplicate parameter"
            );
        }
    }

    #[test]
    fn preferred_address_is_validated_even_when_unused() {
        let mut buf = [0; 128];
        let mut w = Writer::new(&mut buf);
        for id in [id::INITIAL_SCID, id::ORIGINAL_DCID] {
            w.varint(id).unwrap();
            w.varint(1).unwrap();
            w.u8(1).unwrap();
        }
        w.varint(id::PREFERRED_ADDRESS).unwrap();
        w.varint(42).unwrap();
        let mut address = [0u8; 42];
        address[0..4].copy_from_slice(&[192, 0, 2, 1]);
        address[4..6].copy_from_slice(&443u16.to_be_bytes());
        address[24] = 1;
        w.bytes(&address).unwrap();
        let n = w.len();
        assert!(TransportParams::decode(&buf[..n], true).is_ok());
        // The CID length field is the eighteenth byte from the end.
        buf[n - 18] = 0;
        assert_eq!(
            TransportParams::decode(&buf[..n], true).unwrap_err().code,
            code::TRANSPORT_PARAMETER_ERROR
        );
        assert!(TransportParams::decode(&buf[..n - 1], true).is_err());
    }

    #[test]
    fn version_information_validation() {
        for version in [Version::V1, Version::V2] {
            for is_client in [true, false] {
                let mut p = TransportParams::DEFAULT;
                p.initial_scid = ConnectionId::new(&[1; 8]);
                if !is_client {
                    p.original_dcid = ConnectionId::new(&[2; 8]);
                }
                for available in [
                    &[version][..],
                    &[Version::V1, Version::V2],
                    &[Version::V2, Version::V1],
                ] {
                    p.version_information = Some(VersionInformation::local(version, available));
                    let mut buf = [0; 128];
                    let mut w = Writer::new(&mut buf);
                    p.encode(&mut w).unwrap();
                    let n = w.len();
                    assert_eq!(TransportParams::decode(&buf[..n], !is_client).unwrap(), p);
                }
            }
        }
        // Unknown and repeated available versions are accepted and dropped.
        let offer = [
            0x0f, 0x00, 0x11, 0x14, 0, 0, 0, 1, 0x1a, 0x2a, 0x3a, 0x4a, 0, 0, 0, 1, 0x6b, 0x33,
            0x43, 0xcf, 0, 0, 0, 1,
        ];
        assert_eq!(
            TransportParams::decode(&offer, false)
                .unwrap()
                .version_information,
            Some(VersionInformation::local(
                Version::V1,
                &[Version::V1, Version::V2]
            ))
        );
        // Only a server may leave its list empty or omit its chosen version.
        for (server_info, none_available) in [
            (&[0x11, 0x04, 0, 0, 0, 1][..], true),
            (&[0x11, 0x08, 0, 0, 0, 1, 0x1a, 0x2a, 0x3a, 0x4a], false),
        ] {
            let mut buf = [0; 32];
            buf[..4].copy_from_slice(&[0x0f, 0x00, 0x00, 0x00]);
            let n = 4 + server_info.len();
            buf[4..n].copy_from_slice(server_info);
            let info = TransportParams::decode(&buf[..n], true)
                .unwrap()
                .version_information
                .unwrap();
            assert_eq!(info.available, VersionList::EMPTY);
            assert_eq!(info.none_available, none_available);
            // The same value from a client (without the original DCID).
            buf[2..n - 2].copy_from_slice(server_info);
            assert!(TransportParams::decode(&buf[..n - 2], false).is_err());
        }
        // initial_scid followed by malformed version_information values.
        let base = [0x0f, 0x00];
        for bad in [
            &[0x11, 0x03, 0, 0, 1][..],                        // too short
            &[0x11, 0x05, 0, 0, 0, 1, 0],                      // unaligned
            &[0x11, 0x08, 0, 0, 0, 0, 0, 0, 0, 1],             // zero chosen
            &[0x11, 0x08, 0, 0, 0, 1, 0, 0, 0, 0],             // zero available
            &[0x11, 0x08, 0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf], // missing chosen
            &[
                0x11, 0x08, 0, 0, 0, 1, 0, 0, 0, 1, 0x11, 0x08, 0, 0, 0, 1, 0, 0, 0, 1,
            ], // duplicate
        ] {
            let mut buf = [0; 32];
            buf[..2].copy_from_slice(&base);
            buf[2..2 + bad.len()].copy_from_slice(bad);
            assert_eq!(
                TransportParams::decode(&buf[..2 + bad.len()], false)
                    .unwrap_err()
                    .code,
                code::TRANSPORT_PARAMETER_ERROR
            );
        }
    }

    #[test]
    fn roundtrip() {
        let mut p = TransportParams::DEFAULT;
        p.original_dcid = ConnectionId::new(&[1, 2, 3, 4, 5, 6, 7, 8]);
        p.initial_scid = ConnectionId::new(&[9; 8]);
        p.max_idle_timeout = 30_000;
        p.initial_max_data = 1 << 20;
        p.initial_max_streams_bidi = 4;
        p.disable_active_migration = true;
        p.max_datagram_frame_size = 1200;
        let mut b = [0u8; 256];
        let mut w = Writer::new(&mut b);
        p.encode(&mut w).unwrap();
        let n = w.len();
        let q = TransportParams::decode(&b[..n], true).unwrap();
        assert_eq!(p, q);
        assert!(TransportParams::decode(&b[..n], false).is_err());
    }

    #[test]
    fn max_datagram_frame_size() {
        // Absent means 0 (unsupported); an explicit 0 is accepted and also
        // means unsupported. Duplicates are rejected like any parameter.
        let base = [0x0f, 0x00];
        let p = TransportParams::decode(&base, false).unwrap();
        assert_eq!(p.max_datagram_frame_size, 0);
        let mut buf = [0u8; 16];
        buf[..2].copy_from_slice(&base);
        for (value, expected) in [
            (&[0x20, 0x01, 0x00][..], Ok(0)),
            (&[0x20, 0x02, 0x44, 0xb0], Ok(1200)),
        ] {
            buf[2..2 + value.len()].copy_from_slice(value);
            let got = TransportParams::decode(&buf[..2 + value.len()], false)
                .map(|p| p.max_datagram_frame_size)
                .map_err(|e| e.code);
            assert_eq!(got, expected);
        }
        let dup = [0x0f, 0x00, 0x20, 0x01, 0x01, 0x20, 0x01, 0x01];
        assert_eq!(
            TransportParams::decode(&dup, false).unwrap_err().reason,
            "duplicate parameter"
        );
        let bad = [0x0f, 0x00, 0x20, 0x02, 0x01];
        assert!(TransportParams::decode(&bad, false).is_err());
    }
}
