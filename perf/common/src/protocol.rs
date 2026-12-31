//! The `embedded-quic-perf/1` wire protocol, byte for byte as spoken by the
//! host `perf` tool in the embedded-quic repository.
//!
//! All on one connection:
//! 1. The client opens bidirectional stream 0 (the control stream) and sends
//!    a [`Request`]. The server replies [`READY`].
//! 2. The sender (the client, or the server with `--reverse`) writes to
//!    `streams` unidirectional streams for `seconds`, then finishes them.
//!    Every byte is a function of its stream and offset ([`Pattern`]), and
//!    the receiver checks each one.
//! 3. Once every data stream has finished, the receiver sends a [`Report`]
//!    with per-stream byte counts and FIN. The sender checks each count and
//!    replies [`ACK`] and FIN.
//! 4. The client closes the connection.
//! The datagram extension uses a separate request magic, sequence-indexed
//! messages, and a reliable end marker (see perf/README.md).

use embedded_quic::StreamId;

use crate::datagram;

/// ALPN of protocol version 1.
pub const ALPN: &[&[u8]] = &[b"embedded-quic-perf/1"];
pub const MAX_STREAMS: u8 = 8;
pub const MAX_SECONDS: u32 = 3600;
/// How long past the requested duration a test may run before it is aborted.
pub const WATCHDOG_SLACK_US: u64 = 60_000_000;

pub const CONTROL: StreamId = StreamId(0);
pub const REQUEST_MAGIC: &[u8] = b"EQP1";
pub const REQUEST_LEN: usize = 12;
pub const READY: &[u8] = b"RDY1";
pub const REPORT_MAGIC: &[u8] = b"RES1";
/// Magic, microseconds, stream count; then one byte count per stream.
pub const REPORT_HEADER_LEN: usize = 13;
pub const REPORT_MAX_LEN: usize = REPORT_HEADER_LEN + 8 * MAX_STREAMS as usize;
pub const ACK: &[u8] = b"ACK1";
/// The whole control transcript fits in this.
pub const MAX_CONTROL_LEN: usize = 128;
const _: () = assert!(READY.len() + REPORT_MAX_LEN <= MAX_CONTROL_LEN);

/// Period of the payload pattern. Prime, so it never lines up with chunk,
/// packet or buffer sizes.
pub const PATTERN_PERIOD: usize = 65_521;
/// Offset between the patterns of consecutive streams, so data delivered on
/// the wrong stream fails the check.
pub const PATTERN_STREAM_SKEW: usize = 4_099;
const _: () = assert!(PATTERN_STREAM_SKEW * (MAX_STREAMS as usize) < PATTERN_PERIOD);

/// Largest stream read or write this implementation does in one call. Unlike
/// the host tool's 64 KiB, this is sized for an MCU; it only sets how far the
/// pattern table is padded, not anything on the wire.
pub const CHUNK: usize = 4096;
/// Bytes in a pattern table: one period plus one chunk of padding.
pub const PATTERN_TABLE_LEN: usize = PATTERN_PERIOD + CHUNK;

/// A violation of the protocol by the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(target_os = "none", derive(defmt::Format))]
pub struct ProtocolError(pub &'static str);

/// The test the client asks the server to run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(target_os = "none", derive(defmt::Format))]
pub struct Request {
    pub seconds: u32,
    pub streams: u8,
    pub reverse: bool,
    pub datagram_size: Option<u16>,
}

impl Request {
    /// Stream requests retain the v1 layout; EQD1 instead carries a datagram size.
    pub fn encode(self) -> [u8; REQUEST_LEN] {
        let mut b = [0; REQUEST_LEN];
        if let Some(size) = self.datagram_size {
            b[..4].copy_from_slice(datagram::REQUEST_MAGIC);
            b[6..8].copy_from_slice(&size.to_be_bytes());
        } else {
            b[..4].copy_from_slice(REQUEST_MAGIC);
        }
        b[4] = self.reverse.into();
        b[5] = self.streams;
        b[8..].copy_from_slice(&self.seconds.to_be_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self, ProtocolError> {
        if b.len() != REQUEST_LEN
            || !(b.starts_with(REQUEST_MAGIC) || b.starts_with(datagram::REQUEST_MAGIC))
        {
            return Err(ProtocolError("invalid request magic/length"));
        }
        let size = u16::from_be_bytes([b[6], b[7]]);
        let datagram_size = b.starts_with(datagram::REQUEST_MAGIC).then_some(size);
        let valid_mode = match datagram_size {
            Some(size) => datagram::valid_size(size) && b[5] == 1,
            None => size == 0,
        };
        if b[4] > 1 || !valid_mode {
            return Err(ProtocolError("invalid request flags"));
        }
        let request = Self {
            reverse: b[4] == 1,
            datagram_size,
            streams: b[5],
            seconds: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
        };
        if !(1..=MAX_STREAMS).contains(&request.streams) {
            return Err(ProtocolError("invalid stream count"));
        }
        if !(1..=MAX_SECONDS).contains(&request.seconds) {
            return Err(ProtocolError("invalid duration"));
        }
        Ok(request)
    }
}

/// Bytes moved on each data stream, and how long it took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub micros: u64,
    pub count: u8,
    pub streams: [u64; MAX_STREAMS as usize],
}

impl Report {
    pub fn new(micros: u64, streams: &[u64]) -> Self {
        let mut report = Self {
            micros,
            count: streams.len() as u8,
            streams: [0; MAX_STREAMS as usize],
        };
        report.streams[..streams.len()].copy_from_slice(streams);
        report
    }

    pub fn streams(&self) -> &[u64] {
        &self.streams[..usize::from(self.count)]
    }

    pub fn bytes(&self) -> u64 {
        self.streams().iter().sum()
    }

    /// Magic, microseconds, stream count, then each stream's byte count.
    /// Returns the buffer and how much of it is used.
    pub fn encode(&self) -> ([u8; REPORT_MAX_LEN], usize) {
        let mut b = [0; REPORT_MAX_LEN];
        b[..4].copy_from_slice(REPORT_MAGIC);
        b[4..12].copy_from_slice(&self.micros.to_be_bytes());
        b[12] = self.count;
        for (i, bytes) in self.streams().iter().enumerate() {
            let at = REPORT_HEADER_LEN + 8 * i;
            b[at..at + 8].copy_from_slice(&bytes.to_be_bytes());
        }
        (b, REPORT_HEADER_LEN + 8 * self.streams().len())
    }

    pub fn decode(b: &[u8], streams: u8) -> Result<Self, ProtocolError> {
        if b.len() != REPORT_HEADER_LEN + 8 * usize::from(streams)
            || !b.starts_with(REPORT_MAGIC)
            || b[12] != streams
        {
            return Err(ProtocolError("invalid receiver report"));
        }
        let u64_at = |at: usize| {
            let mut x = [0; 8];
            x.copy_from_slice(&b[at..at + 8]);
            u64::from_be_bytes(x)
        };
        let mut report = Self::new(u64_at(4), &[]);
        report.count = streams;
        for i in 0..usize::from(streams) {
            report.streams[i] = u64_at(REPORT_HEADER_LEN + 8 * i);
        }
        if report.micros == 0 {
            return Err(ProtocolError("invalid receiver duration"));
        }
        Ok(report)
    }
}

/// Jain's fairness index, (Σx)² / (n·Σx²), in millionths: 1 000 000 when all
/// shares are equal, 1 000 000 / n when one stream has everything.
pub fn jain_index_ppm(shares: &[u64]) -> u32 {
    let sum: f64 = shares.iter().map(|&x| x as f64).sum();
    let squares: f64 = shares.iter().map(|&x| x as f64 * x as f64).sum();
    if squares == 0.0 {
        return 0;
    }
    (sum * sum / (shares.len() as f64 * squares) * 1e6 + 0.5) as u32
}

/// A payload mismatch: what the receiver got instead of the pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(target_os = "none", derive(defmt::Format))]
pub struct Mismatch {
    pub stream: u8,
    pub offset: u64,
    pub got: u8,
    pub expected: u8,
}

/// The payload: byte `o` of stream `s` is
/// `table[(o + s * PATTERN_STREAM_SKEW) % PATTERN_PERIOD]`, where `table` is
/// fixed pseudo-random bytes. The table is padded by one [`CHUNK`] past the
/// period, so any chunk is one contiguous slice to write or compare.
///
/// The check catches lost, duplicated, reordered, shifted or corrupted data,
/// and data delivered on the wrong stream. It cannot see a shift by an exact
/// multiple of the period.
#[derive(Clone, Copy)]
pub struct Pattern<'t>(&'t [u8; PATTERN_TABLE_LEN]);

impl<'t> Pattern<'t> {
    /// Fills `table` with the pattern. Bytes are identical to the host
    /// tool's, which uses the same generator and seed.
    pub fn generate(table: &'t mut [u8; PATTERN_TABLE_LEN]) -> Self {
        fill_pattern(table);
        Self(table)
    }

    /// Use a precomputed, immutable table (e.g. a static in memory-mapped flash).
    pub const fn from_table(table: &'t [u8; PATTERN_TABLE_LEN]) -> Self {
        Self(table)
    }

    /// The `len` (at most [`CHUNK`]) bytes of stream `stream` from `offset`.
    pub fn slice(&self, stream: usize, offset: u64, len: usize) -> &'t [u8] {
        let start = ((offset % PATTERN_PERIOD as u64) as usize + stream * PATTERN_STREAM_SKEW)
            % PATTERN_PERIOD;
        &self.0[start..start + len]
    }

    pub fn check(&self, stream: usize, offset: u64, data: &[u8]) -> Result<(), Mismatch> {
        let expected = self.slice(stream, offset, data.len());
        if data == expected {
            return Ok(());
        }
        let at = data
            .iter()
            .zip(expected)
            .position(|(a, b)| a != b)
            .unwrap_or_default();
        Err(Mismatch {
            stream: stream as u8,
            offset: offset + at as u64,
            got: data[at],
            expected: expected[at],
        })
    }
}

/// Generate the same table at compile time, keeping it out of scarce RAM.
pub const fn pattern_table() -> [u8; PATTERN_TABLE_LEN] {
    let mut table = [0; PATTERN_TABLE_LEN];
    fill_pattern(&mut table);
    table
}

const fn fill_pattern(table: &mut [u8; PATTERN_TABLE_LEN]) {
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut i = 0;
    while i < PATTERN_PERIOD {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        table[i] = (x >> 56) as u8;
        i += 1;
    }
    // CHUNK < PATTERN_PERIOD, so the padding never wraps twice.
    let mut i = 0;
    while i < CHUNK {
        table[PATTERN_PERIOD + i] = table[i];
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::boxed::Box;

    mod vectors {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../testdata/protocol_v1.rs"
        ));
    }

    #[test]
    fn datagram_request_matches_shared_vector() {
        let request = Request {
            seconds: 30,
            streams: 1,
            reverse: true,
            datagram_size: Some(1100),
        };
        assert_eq!(request.encode(), vectors::DATAGRAM_REQUEST);
        assert_eq!(Request::decode(&vectors::DATAGRAM_REQUEST).unwrap(), request);
        let mut bad = request.encode();
        bad[5] = 2;
        assert!(Request::decode(&bad).is_err());
        bad = request.encode();
        bad[6..8].copy_from_slice(&8u16.to_be_bytes());
        assert!(Request::decode(&bad).is_err());
        bad[6..8].copy_from_slice(&1151u16.to_be_bytes());
        assert!(Request::decode(&bad).is_err());
    }

    #[test]
    fn protocol_v1_matches_shared_vectors() {
        assert_eq!(ALPN, &[vectors::ALPN]);
        assert_eq!(READY, vectors::READY);
        assert_eq!(ACK, vectors::ACK);
        let request = Request {
            seconds: 30,
            streams: 4,
            reverse: true,
            datagram_size: None,
        };
        assert_eq!(request.encode(), vectors::REQUEST);
        assert_eq!(Request::decode(&vectors::REQUEST).unwrap(), request);
        let report = Report::new(1_000_000, &[1024, 2048]);
        let (encoded, len) = report.encode();
        assert_eq!(&encoded[..len], &vectors::REPORT[..]);
        assert_eq!(Report::decode(&vectors::REPORT, 2).unwrap(), report);
        let pattern = Pattern(table());
        for (stream, offset, bytes) in vectors::PAYLOAD {
            assert_eq!(pattern.slice(stream, offset, bytes.len()), &bytes[..]);
        }
    }

    #[test]
    fn flash_pattern_matches_runtime_table() {
        static FLASH: [u8; PATTERN_TABLE_LEN] = pattern_table();
        assert_eq!(&FLASH[..], &table()[..]);
        assert_eq!(
            Pattern::from_table(&FLASH).slice(0, (PATTERN_PERIOD - 2) as u64, CHUNK),
            Pattern(table()).slice(0, (PATTERN_PERIOD - 2) as u64, CHUNK)
        );
    }

    fn table() -> &'static [u8; PATTERN_TABLE_LEN] {
        let t = Box::leak(Box::new([0u8; PATTERN_TABLE_LEN]));
        Pattern::generate(t).0
    }

    /// The host tool's generator, written out independently: the first bytes
    /// and the padding must agree with it or every transfer fails the check.
    #[test]
    fn pattern_matches_host_generator() {
        let t = table();
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let host: std::vec::Vec<u8> = (0..PATTERN_PERIOD)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 56) as u8
            })
            .collect();
        assert_eq!(&t[..PATTERN_PERIOD], &host[..]);
        for i in 0..CHUNK {
            assert_eq!(t[PATTERN_PERIOD + i], host[i % PATTERN_PERIOD]);
        }
    }

    #[test]
    fn pattern_slices_are_continuous_across_the_period() {
        let p = Pattern(table());
        for stream in 0..usize::from(MAX_STREAMS) {
            let offset = PATTERN_PERIOD as u64 * 3 - 100;
            let slice = p.slice(stream, offset, CHUNK);
            for (i, &b) in slice.iter().enumerate() {
                let o = offset as usize + i;
                assert_eq!(b, p.0[(o + stream * PATTERN_STREAM_SKEW) % PATTERN_PERIOD]);
            }
        }
    }

    #[test]
    fn pattern_check_catches_shifts_and_wrong_streams() {
        let p = Pattern(table());
        let data = p.slice(1, 10_000, 1200).to_vec();
        p.check(1, 10_000, &data).unwrap();
        for shift in [1, 1200, 4096, 65_536] {
            assert!(p.check(1, 10_000 + shift, &data).is_err(), "shift {shift}");
        }
        assert!(p.check(0, 10_000, &data).is_err());
        assert!(p.check(2, 10_000, &data).is_err());
        let mut corrupt = data.clone();
        corrupt[700] ^= 1;
        assert_eq!(p.check(1, 10_000, &corrupt).unwrap_err().offset, 10_700);
    }

    #[test]
    fn request_round_trips_and_matches_host_layout() {
        let r = Request {
            seconds: 30,
            streams: 4,
            reverse: true,
            datagram_size: None,
        };
        let b = r.encode();
        assert_eq!(b, vectors::REQUEST);
        assert_eq!(Request::decode(&b).unwrap(), r);
        let mut bad = b;
        bad[6] = 1;
        assert!(Request::decode(&bad).is_err());
        bad = b;
        bad[5] = 9;
        assert!(Request::decode(&bad).is_err());
        bad = b;
        bad[8..].copy_from_slice(&0u32.to_be_bytes());
        assert!(Request::decode(&bad).is_err());
    }

    #[test]
    fn report_round_trips() {
        let report = Report::new(1_234_567, &[1, 2, u64::MAX / 8]);
        let (b, len) = report.encode();
        assert_eq!(len, REPORT_HEADER_LEN + 3 * 8);
        assert_eq!(Report::decode(&b[..len], 3).unwrap(), report);
        assert!(Report::decode(&b[..len], 2).is_err());
        assert!(Report::decode(&b[..len - 1], 3).is_err());
    }

    #[test]
    fn jain_index_bounds() {
        assert_eq!(jain_index_ppm(&[5, 5, 5, 5]), 1_000_000);
        assert_eq!(jain_index_ppm(&[8, 0, 0, 0]), 250_000);
        assert_eq!(jain_index_ppm(&[3, 1]), 800_000);
    }
}
