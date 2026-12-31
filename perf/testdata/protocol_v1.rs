// Golden embedded-quic-perf/1 wire and payload vectors, used by the host
// tool and device endpoints. Change these only when intentionally changing
// the benchmark protocol version.

pub const ALPN: &[u8] = b"embedded-quic-perf/1";
pub const READY: &[u8] = b"RDY1";
pub const ACK: &[u8] = b"ACK1";
pub const REQUEST: [u8; 12] = *b"EQP1\x01\x04\x00\x00\x00\x00\x00\x1e";
pub const REPORT: [u8; 29] = [
    b'R', b'E', b'S', b'1',
    0, 0, 0, 0, 0, 0x0f, 0x42, 0x40, // 1,000,000 microseconds
    2, // stream count
    0, 0, 0, 0, 0, 0, 0x04, 0x00, // 1024 bytes
    0, 0, 0, 0, 0, 0, 0x08, 0x00, // 2048 bytes
];

// (stream, offset, expected bytes): start, period wrap, and stream skew.
pub const PAYLOAD: [(usize, u64, [u8; 8]); 4] = [
    (0, 0, [0xdc, 0x64, 0x7b, 0x30, 0x2c, 0x97, 0x9a, 0xd9]),
    (0, 65517, [0xb3, 0x59, 0x66, 0x9d, 0xdc, 0x64, 0x7b, 0x30]),
    (3, 10000, [0x9e, 0x1d, 0xf1, 0x23, 0xbd, 0xbc, 0xd3, 0xe9]),
    (7, 196561, [0x43, 0x42, 0x59, 0x73, 0x24, 0xb6, 0xee, 0x24]),
];

// Golden EQD1 request: reverse, one logical flow, 1100-byte datagrams, 30 s.
pub const DATAGRAM_REQUEST: [u8; 12] = *b"EQD1\x01\x01\x04\x4c\x00\x00\x00\x1e";