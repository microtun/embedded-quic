//! QUIC transport parameters (RFC 9000 §18).

use crate::codec::{BufferFull, Reader, Writer, varint_len};
use crate::packet::MIN_INITIAL_SIZE;
use crate::types::{ConnectionId, MAX_STREAMS_LIMIT, RESET_TOKEN_LEN, TransportError, code};

// Defaults and validity bounds for transport parameters (RFC 9000 §18.2).
pub(crate) const MAX_UDP_PAYLOAD_SIZE: u64 = 65_527;
pub(crate) const DEFAULT_ACK_DELAY_EXPONENT: u64 = 3;
pub(crate) const DEFAULT_MAX_ACK_DELAY_MS: u64 = 25;
pub(crate) const MIN_ACTIVE_CID_LIMIT: u64 = 2;
const MAX_ACK_DELAY_EXPONENT: u64 = 20;
// The upper bound is exclusive; max_ack_delay is expressed in milliseconds.
const MAX_ACK_DELAY_BOUND_MS: u64 = 1 << 14;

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
        Ok(())
    }

    /// Decode parameters sent by the peer. `from_server` enables checks on
    /// server-only parameters.
    pub fn decode(buf: &[u8], from_server: bool) -> Result<Self, TransportError> {
        let err = |r| TransportError::new(code::TRANSPORT_PARAMETER_ERROR, r);
        let mut p = Self::DEFAULT;
        let mut r = Reader::new(buf);
        let mut seen: u32 = 0;
        while !r.is_empty() {
            let pid = r.varint().map_err(|_| err("truncated id"))?;
            let len = r.varint_usize().map_err(|_| err("invalid len"))?;
            let val = r.bytes(len).map_err(|_| err("truncated value"))?;
            if pid <= id::RETRY_SCID {
                if seen & (1 << pid) != 0 {
                    return Err(err("duplicate parameter"));
                }
                seen |= 1 << pid;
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
                    // Accepted but never used: we don't migrate.
                }
                id::ACTIVE_CONNECTION_ID_LIMIT => {
                    p.active_connection_id_limit = int()?;
                    if p.active_connection_id_limit < MIN_ACTIVE_CID_LIMIT {
                        return Err(err("active_connection_id_limit < 2"));
                    }
                }
                id::INITIAL_SCID => p.initial_scid = Some(cid()?),
                id::RETRY_SCID => p.retry_scid = Some(cid()?),
                _ => {} // unknown / GREASE: ignore
            }
        }
        if p.initial_scid.is_none() {
            return Err(err("missing initial_source_connection_id"));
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
    fn roundtrip() {
        let mut p = TransportParams::DEFAULT;
        p.original_dcid = ConnectionId::new(&[1, 2, 3, 4, 5, 6, 7, 8]);
        p.initial_scid = ConnectionId::new(&[9; 8]);
        p.max_idle_timeout = 30_000;
        p.initial_max_data = 1 << 20;
        p.initial_max_streams_bidi = 4;
        p.disable_active_migration = true;
        let mut b = [0u8; 256];
        let mut w = Writer::new(&mut b);
        p.encode(&mut w).unwrap();
        let n = w.len();
        let q = TransportParams::decode(&b[..n], true).unwrap();
        assert_eq!(p, q);
        assert!(TransportParams::decode(&b[..n], false).is_err());
    }
}
