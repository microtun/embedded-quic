//! Wire helpers for the datagram benchmark, shared verbatim by host and MCU.
//!
//! Data is unreliable; the control stream carries a reliable end marker with
//! the number of datagrams offered and the sender's measured offer duration.

pub const REQUEST_MAGIC: &[u8] = b"EQD1";
pub const HEADER_LEN: usize = 8;
pub const MIN_SIZE: u16 = HEADER_LEN as u16 + 1;
pub const MAX_SIZE: u16 = 1150;
pub const DEFAULT_SIZE: u16 = 1100;
/// Allow in-flight/reordered datagrams to arrive after the reliable end marker.
pub const DRAIN_US: u64 = 1_000_000;
/// For reverse runs, the receiver confirms READY before the server queues
/// any DATAGRAM frames (which have priority over stream frames).
pub const GO: &[u8] = b"GO01";
pub const END_LEN: usize = 20;
/// Bound sender backlog even when a host has a large receive ring.
pub const MAX_PENDING: u64 = 16;
const END_MAGIC: &[u8] = b"END1";

pub fn valid_size(size: u16) -> bool {
    (MIN_SIZE..=MAX_SIZE).contains(&size)
}

pub fn payload_size(size: u16) -> usize {
    usize::from(size) - HEADER_LEN
}

/// The payload pattern is indexed by sequence number, not arrival order.
pub fn offset(sequence: u64, size: u16) -> Result<u64, &'static str> {
    sequence
        .checked_mul(payload_size(size) as u64)
        .ok_or("datagram sequence overflow")
}

pub fn decode_header(data: &[u8], size: u16) -> Result<u64, &'static str> {
    if data.len() != usize::from(size) || !valid_size(size) {
        return Err("invalid datagram length");
    }
    let mut seq = [0; HEADER_LEN];
    seq.copy_from_slice(&data[..HEADER_LEN]);
    let sequence = u64::from_be_bytes(seq);
    // The entire payload, not only its starting offset, must fit in u64.
    let next = sequence
        .checked_add(1)
        .ok_or("datagram sequence overflow")?;
    offset(next, size)?;
    Ok(sequence)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct End {
    pub micros: u64,
    pub count: u64,
}

impl End {
    pub fn encode(self) -> [u8; END_LEN] {
        let mut b = [0; END_LEN];
        b[..4].copy_from_slice(END_MAGIC);
        b[4..12].copy_from_slice(&self.micros.to_be_bytes());
        b[12..].copy_from_slice(&self.count.to_be_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self, &'static str> {
        if b.len() != END_LEN || !b.starts_with(END_MAGIC) {
            return Err("invalid datagram end marker");
        }
        let mut field = [0; 8];
        field.copy_from_slice(&b[4..12]);
        let micros = u64::from_be_bytes(field);
        field.copy_from_slice(&b[12..]);
        let count = u64::from_be_bytes(field);
        if micros == 0 || count == 0 {
            return Err("invalid datagram end totals");
        }
        Ok(Self { micros, count })
    }

    pub fn bytes(self, size: u16) -> Result<u64, &'static str> {
        offset(self.count, size)
    }
}

/// Valid QUIC packets are duplicate-filtered by the transport, and the sender
/// queues each sequence once. Keep only the largest sequence seen, so gaps
/// and reordering need no per-datagram storage on microcontrollers.
#[derive(Default)]
pub struct Received {
    count: u64,
    highest: Option<u64>,
}

impl Received {
    pub fn record(&mut self, sequence: u64) {
        self.count += 1;
        self.highest = Some(self.highest.map_or(sequence, |n| n.max(sequence)));
    }

    pub fn validate(&self, end: End) -> Result<(), &'static str> {
        if self.count > end.count || self.highest.is_some_and(|n| n >= end.count) {
            return Err("received datagram outside sender totals");
        }
        Ok(())
    }

    pub fn complete(&self, end: End) -> bool {
        self.count == end.count
    }
}

/// Check the receiver's reported byte count and duration against the sender.
/// Zero delivered bytes is a valid result, as is any amount of loss.
pub fn validate_report(end: End, size: u16, micros: u64, bytes: u64) -> Result<(), &'static str> {
    if micros != end.micros
        || bytes > end.bytes(size)?
        || !bytes.is_multiple_of(payload_size(size) as u64)
    {
        return Err("invalid datagram receiver totals");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn end_marker_round_trip_and_malformed_inputs() {
        let end = End {
            micros: 1_000_000,
            count: 123,
        };
        assert_eq!(End::decode(&end.encode()), Ok(end));
        assert!(End::decode(&end.encode()[..19]).is_err());
        assert!(End::decode(&End { micros: 0, ..end }.encode()).is_err());
        assert!(End::decode(&End { count: 0, ..end }.encode()).is_err());
        assert!(
            End {
                count: u64::MAX,
                ..end
            }
            .bytes(DEFAULT_SIZE)
            .is_err()
        );
    }

    #[test]
    fn sequence_and_loss_are_independent_of_arrival_order() {
        let end = End {
            micros: 100,
            count: 5,
        };
        let mut rx = Received::default();
        for sequence in [3, 0, 4] {
            rx.record(sequence);
        }
        assert_eq!(rx.validate(end), Ok(()));
        assert!(!rx.complete(end));
        rx.record(1);
        rx.record(2);
        assert!(rx.complete(end));
        rx.record(5);
        assert!(rx.validate(end).is_err());
        assert!(Received::default().validate(end).is_ok());
    }

    #[test]
    fn valid_reports_include_total_loss_but_not_impossible_totals() {
        let size = DEFAULT_SIZE;
        let end = End {
            micros: 100,
            count: 5,
        };
        let bytes = end.bytes(size).unwrap();
        assert!(validate_report(end, size, 100, 0).is_ok());
        assert!(validate_report(end, size, 100, bytes).is_ok());
        assert!(validate_report(end, size, 100, bytes + 1).is_err());
        assert!(validate_report(end, size, 100, 1).is_err());
        assert!(validate_report(end, size, 101, bytes).is_err());
    }

    #[test]
    fn header_and_offset() {
        let mut data = [0; DEFAULT_SIZE as usize];
        data[..HEADER_LEN].copy_from_slice(&3u64.to_be_bytes());
        assert_eq!(decode_header(&data, DEFAULT_SIZE), Ok(3));
        assert_eq!(offset(3, DEFAULT_SIZE), Ok(3 * 1092));
        assert!(decode_header(&data[..10], DEFAULT_SIZE).is_err());
        assert!(offset(u64::MAX, DEFAULT_SIZE).is_err());
    }
}
