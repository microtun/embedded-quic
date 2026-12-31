//! Shared small types: connection IDs, time, errors.

use core::fmt;
use core::net::SocketAddr;

/// Maximum QUIC v1 connection ID length (RFC 9000 §5.1).
pub const MAX_CID_LEN: usize = 20;
/// Length of connection IDs this implementation issues.
pub const LOCAL_CID_LEN: usize = 8;
/// Minimum client-chosen DCID length for the first Initial (RFC 9000 §7.2).
pub(crate) const MIN_INITIAL_DCID_LEN: usize = 8;
/// Stateless Reset Token length (RFC 9000 §10.3 and §19.15).
pub(crate) const RESET_TOKEN_LEN: usize = 16;
/// Maximum number of streams of one type (two low bits of a 62-bit stream ID
/// identify initiator and direction; RFC 9000 §4.6).
pub(crate) const MAX_STREAMS_LIMIT: u64 = 1 << 60;
/// Bytes an unvalidated address may receive per byte received (RFC 9000 §8.1).
pub(crate) const AMPLIFICATION_FACTOR: u64 = 3;

/// A QUIC connection ID (0..=20 bytes).
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct ConnectionId {
    len: u8,
    bytes: [u8; MAX_CID_LEN],
}

impl ConnectionId {
    pub const EMPTY: Self = Self {
        len: 0,
        bytes: [0; MAX_CID_LEN],
    };

    pub fn new(b: &[u8]) -> Option<Self> {
        if b.len() > MAX_CID_LEN {
            return None;
        }
        let mut bytes = [0; MAX_CID_LEN];
        bytes[..b.len()].copy_from_slice(b);
        Some(Self {
            len: b.len() as u8,
            bytes,
        })
    }
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
    #[inline]
    pub fn len(&self) -> usize {
        self.len as usize
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for ConnectionId {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(f, "{=[u8]:02x}", self.as_slice());
    }
}

impl fmt::Debug for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.as_slice() {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// Monotonic timestamp in microseconds. The origin is up to the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Instant(pub u64);

impl Instant {
    #[inline]
    pub const fn from_micros(us: u64) -> Self {
        Self(us)
    }
    #[inline]
    pub const fn from_millis(ms: u64) -> Self {
        Self(ms.saturating_mul(1000))
    }
    #[inline]
    pub const fn as_micros(self) -> u64 {
        self.0
    }
    #[inline]
    pub const fn add_us(self, us: u64) -> Self {
        Self(self.0.saturating_add(us))
    }
    #[inline]
    pub fn since(self, earlier: Instant) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
}

/// Opaque caller-assigned identifier of a local/remote network path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PathId(pub u64);
impl PathId {
    pub const INITIAL: Self = Self(0);
}

/// Identifies one of several simultaneous paths of a connection (RFC 10069).
///
/// Both endpoints know a path by the same ID. The initial path has ID 0, and
/// IDs are never reused within a connection. Not to be confused with
/// [`PathId`], your own name for a pair of network addresses: a path keeps its
/// ID when it migrates to other addresses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct MultipathId(pub u32);

/// How a path should be used (RFC 10069 §3.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PathStatus {
    /// Use the path along with the other available ones.
    #[default]
    Available,
    /// Use the path only if no available one works.
    Backup,
}

/// `address` as it goes on the wire: an IPv4-mapped IPv6 address, which is how
/// dual-stack sockets report IPv4 peers, becomes IPv4. Flow label and scope ID
/// mean nothing to the peer and are dropped.
pub(crate) fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

/// An address that a server offers its client besides the one in use. See
/// [`Connection::advertise_addresses`](crate::Connection::advertise_addresses).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct AlternativeAddress {
    pub address: SocketAddr,
    /// Lower is better, among the preferred or among the backup addresses.
    pub priority: u32,
    /// Your own name for the socket behind the address, returned in
    /// [`Event::PunchRequested`](crate::Event::PunchRequested). Not sent.
    pub base: u32,
}

/// An address that the server advertised. See
/// [`Connection::server_addresses`](crate::Connection::server_addresses).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ServerAddress {
    pub address: SocketAddr,
    /// Lower is better, among addresses with the same `preferred`.
    pub priority: u64,
    /// The server prefers this address to the path in use.
    pub preferred: bool,
    /// The advertisement that listed it, and its index there.
    pub(crate) seq: u64,
    pub(crate) index: u32,
}

/// How one endpoint's side of a NAT traversal attempt ended
/// (draft-seemann-quic-nat-traversal-04).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PunchStatus {
    /// It validated the direct path.
    Succeeded,
    /// Path validation timed out.
    Failed,
    /// The server declined. Do not try this pair of addresses again.
    Rejected,
    /// The server had meanwhile advertised other addresses. Try again with
    /// one of those.
    StaleAdvertisement,
}

impl PunchStatus {
    pub(crate) const fn wire(self) -> u64 {
        self as u64
    }

    pub(crate) const fn from_wire(v: u64) -> Option<Self> {
        Some(match v {
            0 => Self::Succeeded,
            1 => Self::Failed,
            2 => Self::Rejected,
            3 => Self::StaleAdvertisement,
            _ => return None,
        })
    }
}

/// QUIC transport error codes (RFC 9000 §20.1).
pub mod code {
    pub const NO_ERROR: u64 = 0x0;
    pub const INTERNAL_ERROR: u64 = 0x1;
    pub const CONNECTION_REFUSED: u64 = 0x2;
    pub const FLOW_CONTROL_ERROR: u64 = 0x3;
    pub const STREAM_LIMIT_ERROR: u64 = 0x4;
    pub const STREAM_STATE_ERROR: u64 = 0x5;
    pub const FINAL_SIZE_ERROR: u64 = 0x6;
    pub const FRAME_ENCODING_ERROR: u64 = 0x7;
    pub const TRANSPORT_PARAMETER_ERROR: u64 = 0x8;
    pub const CONNECTION_ID_LIMIT_ERROR: u64 = 0x9;
    pub const PROTOCOL_VIOLATION: u64 = 0xa;
    pub const INVALID_TOKEN: u64 = 0xb;
    pub const APPLICATION_ERROR: u64 = 0xc;
    pub const CRYPTO_BUFFER_EXCEEDED: u64 = 0xd;
    pub const KEY_UPDATE_ERROR: u64 = 0xe;
    pub const AEAD_LIMIT_REACHED: u64 = 0xf;
    pub const NO_VIABLE_PATH: u64 = 0x10;
    /// RFC 9368 §10.2.
    pub const VERSION_NEGOTIATION_ERROR: u64 = 0x11;
    // PATH_ABANDON reasons (RFC 10069 §4.2.1).
    /// The path was abandoned at the application's request.
    pub const APPLICATION_ABANDON_PATH: u64 = 0x3e;
    /// Not enough resources to maintain the path.
    pub const PATH_RESOURCE_LIMIT_REACHED: u64 = 0x3e75;
    /// The path is unstable or performs poorly, or failed validation.
    pub const PATH_UNSTABLE_OR_POOR: u64 = 0x3e76;
    /// The peer provided no connection ID for the path.
    pub const NO_CID_AVAILABLE_FOR_PATH: u64 = 0x3e77;
    /// TLS alerts are carried as `CRYPTO_ERROR + alert`.
    pub const CRYPTO_ERROR: u64 = 0x100;
}

/// A connection-fatal transport error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct TransportError {
    pub code: u64,
    pub frame_type: u64,
    pub reason: &'static str,
}

impl TransportError {
    pub const fn new(code: u64, reason: &'static str) -> Self {
        Self {
            code,
            frame_type: 0,
            reason,
        }
    }
    pub const fn proto(reason: &'static str) -> Self {
        Self::new(code::PROTOCOL_VIOLATION, reason)
    }
    pub const fn frame(reason: &'static str) -> Self {
        Self::new(code::FRAME_ENCODING_ERROR, reason)
    }
    pub const fn tls(alert: u8, reason: &'static str) -> Self {
        Self::new(code::CRYPTO_ERROR + alert as u64, reason)
    }
    pub const fn internal(reason: &'static str) -> Self {
        Self::new(code::INTERNAL_ERROR, reason)
    }
}

/// Errors returned from the public API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    /// The output buffer is too small.
    BufferTooSmall,
    /// The operation is not valid in the current connection state.
    InvalidState,
    /// Configuration is missing something required (e.g. server identity).
    InvalidConfig(&'static str),
    /// No stream with this ID exists (or it has been fully closed).
    UnknownStream,
    /// The peer's stream limit (or local slot capacity) prevents opening a stream.
    StreamLimit,
    /// Writing on a stream whose send side is finished or reset, or reading a
    /// receive-only side the wrong way.
    StreamClosed,
    /// Peer reset the stream with this application error code.
    StreamReset(u64),
    /// Peer asked us to stop sending (STOP_SENDING) with this code.
    StopSending(u64),
    /// Nothing can be done right now (no buffer space / no data).
    WouldBlock,
    /// The datagram exceeds [`Connection::datagram_max_size`](crate::Connection::datagram_max_size).
    DatagramTooLarge,
    /// The connection is closed.
    Closed,
}

impl From<crate::codec::BufferFull> for Error {
    fn from(_: crate::codec::BufferFull) -> Self {
        Error::BufferTooSmall
    }
}
