//! The sans-io QUIC connection state machine.

use crate::codec::{BufferFull, Reader, Writer};
use crate::collections::BoundedVec;
use crate::config::{Config, PeerAuth};
use crate::crypto::{self, DirectionalKeys, HeaderKey, PacketKey, TAG_LEN, TrafficSecret};
use crate::entropy::FillResult;
use crate::frame::{self, AckFrame, Frame};
use crate::packet::{self, HeaderForm, LongType, MIN_INITIAL_SIZE, Version, VersionList};
use crate::recovery::PacketSpace::{Application, Handshake, Initial};
use crate::recovery::{
    self, Congestion, DataRange, MAX_DATAGRAM, PacketSpace, RecoveryState, Rtt, SentPacket, ctrl,
};
use crate::stream::{Chunk, CryptoRecv, RecvBuf, RecvError, SendBuf, StreamId};
use crate::tls::{HandshakeSink, Level, Tls, client_hello_version_information};
use crate::transport_params::{
    DEFAULT_ACK_DELAY_EXPONENT, DEFAULT_MAX_ACK_DELAY_MS, MAX_UDP_PAYLOAD_SIZE,
    MIN_ACTIVE_CID_LIMIT, NatTraversal, TransportParams, VersionInformation,
};
use crate::types::*;
use core::net::SocketAddr;
use zeroize::{Zeroize, Zeroizing};

// CRYPTO send capacity per level: exactly the largest flight we encode at
// that level. The ring is indexed by offset modulo its size, so no rounding.
// Initial: a client's ClientHello, or a server's HelloRetryRequest plus
// ServerHello. A client's retried ClientHello needs no room beside the
// first: the HelloRetryRequest proves the server read it, so the sink
// releases it.
const INITIAL_CRYPTO_SEND: usize = {
    let client = crate::tls::CLIENT_HELLO_BUF;
    let server = crate::tls::HELLO_RETRY_BUF + crate::tls::SERVER_HELLO_BUF;
    if client > server { client } else { server }
};
// Handshake: the largest authentication flight (the server's; the client's
// is smaller).
const HANDSHAKE_CRYPTO_SEND: usize = crate::tls::AUTH_FLIGHT_BUF;
// Even a single-group endpoint must be able to receive a peer's ClientHello
// containing every supported group plus additional unsupported groups.
const CRYPTO_RECV: usize = {
    let mut n = 8 * 1024;
    if INITIAL_CRYPTO_SEND > n {
        n = INITIAL_CRYPTO_SEND;
    }
    if HANDSHAKE_CRYPTO_SEND > n {
        n = HANDSHAKE_CRYPTO_SEND;
    }
    n
};
// Reserve space for eight two-packet PTO rounds even when normal tracking is full.
const PTO_RESERVE: usize = 16;
#[cfg(test)]
const MAX_SENT: usize = 48;
// Conservative AES-GCM packet limit for every enabled suite (RFC 9001 §6.6).
const AEAD_CONFIDENTIALITY_LIMIT: u64 = 1 << 23;
// Failed packet authentications over the connection, across all keys (§6.6).
const AEAD_INTEGRITY_LIMIT: u64 = if cfg!(feature = "chacha20-poly1305") {
    1 << 36
} else {
    1 << 52
};
// Local receive ACK-range tracking capacity.
const ACK_RANGES: usize = 16;
// Advertise the RFC 9000 §18.2 default ACK settings.
const MAX_ACK_DELAY_US: u64 = DEFAULT_MAX_ACK_DELAY_MS * 1000;
const ACK_DELAY_EXPONENT: u64 = DEFAULT_ACK_DELAY_EXPONENT;
// Local maximum retained Retry token length, in bytes.
const MAX_TOKEN: usize = 256;
// ACK at least every second ack-eliciting application packet (RFC 9000 §13.2.2).
const ACK_PACKET_THRESHOLD: u16 = 2;
// Local cap on exponential PTO backoff (RFC 9002 §6.2.1 defines the backoff).
const MAX_PTO_BACKOFF_EXPONENT: u32 = 16;
// RFC 9002 §6.2.4 permits two probe datagrams per PTO expiration.
const PTO_PROBE_COUNT: u8 = 2;
// Bound normal transmission bursts even when the application drains polls.
const PACING_BURST: u8 = 2;
// Conservative local offset estimate for reserving at least four varint bytes.
const FRAME_OFFSET_ESTIMATE: u64 = 1 << 20;
// Local per-packet ACK frame byte budget.
const ACK_FRAME_BUDGET: usize = 128;
// Local buffer capacity for encoding our transport parameters.
const LOCAL_TP_CAPACITY: usize = 160;
// Local minimum payload space before attempting to build a packet.
const MIN_BUILD_PAYLOAD: usize = 24;
// RFC 9000 §10.3: minimum Stateless Reset size is 5 opaque bytes + token.
pub(crate) const MIN_STATELESS_RESET_LEN: usize = 5 + RESET_TOKEN_LEN;
/// Unacknowledged RETIRE_CONNECTION_IDs we track: twice our
/// active_connection_id_limit (RFC 9000 §5.1.2).
const RETIRE_LIMIT: usize = 2 * MIN_ACTIVE_CID_LIMIT as usize;
/// Initiate a key update after this many packets in one key phase
/// (well below the AES-GCM confidentiality limit of 2^23).
const KEY_UPDATE_INTERVAL: u64 = 1 << 22;

// Local maximum number of validation probes before abandoning a candidate path.
const PATH_ATTEMPTS: usize = 3;

#[derive(Clone, Copy)]
struct LocalCid {
    seq: u64,
    cid: ConnectionId,
    token: [u8; RESET_TOKEN_LEN],
    pending: Pending,
}

/// One bounded validation attempt. A separate budget prevents the old path's
/// address validation or congestion window from authorizing traffic here.
#[derive(Clone, Copy)]
struct CandidatePath {
    id: PathId,
    local: bool,
    migrate: bool,
    incoming_cid: ConnectionId,
    needs_fresh_cid: bool,
    fresh_seq: Option<u64>,
    rx: u64,
    tx: u64,
    response: Option<[u8; frame::PATH_DATA_LEN]>,
    tokens: [Option<([u8; frame::PATH_DATA_LEN], bool)>; PATH_ATTEMPTS],
    attempts: usize,
    reachable: bool,
    mtu_validated: bool,
    next_probe: Instant,
    retry_armed: bool,
    expires: Instant,
    interval: u64,
}

impl CandidatePath {
    fn new(
        id: PathId,
        local: bool,
        incoming_cid: ConnectionId,
        needs_fresh_cid: bool,
        now: Instant,
        interval: u64,
    ) -> Self {
        Self {
            id,
            local,
            migrate: local,
            incoming_cid,
            needs_fresh_cid,
            fresh_seq: None,
            rx: 0,
            tx: 0,
            response: None,
            tokens: [None; PATH_ATTEMPTS],
            attempts: 0,
            reachable: local,
            mtu_validated: false,
            next_probe: now,
            retry_armed: false,
            expires: now.add_us(interval.saturating_mul(PATH_ATTEMPTS as u64)),
            interval,
        }
    }

    /// When the attempt next needs attention.
    fn timer(&self) -> Instant {
        if !self.mtu_validated && self.attempts < PATH_ATTEMPTS && self.retry_armed {
            self.expires.min(self.next_probe)
        } else {
            self.expires
        }
    }

    fn allowance(&self) -> u64 {
        if self.reachable {
            u64::MAX
        } else {
            self.rx
                .saturating_mul(AMPLIFICATION_FACTOR)
                .saturating_sub(self.tx)
        }
    }
}

// The ephemeral seed doubles as the P-256 ECDHE scalar, so it must be in
// 1..n. The other groups derive their keys from it and accept any value.
#[cfg(feature = "secp256r1")]
fn try_valid_scalar(
    secret: &mut [u8; 32],
    rng: &mut impl FnMut(&mut [u8]) -> bool,
) -> Option<bool> {
    // Bound attempts even with a faulty RNG.
    for _ in 0..16 {
        if p256::SecretKey::from_slice(secret).is_ok() {
            return Some(true);
        }
        if !rng(secret) {
            return None;
        }
    }
    secret.zeroize();
    Some(false)
}

#[cfg(not(feature = "secp256r1"))]
fn try_valid_scalar(_: &mut [u8; 32], _: &mut impl FnMut(&mut [u8]) -> bool) -> Option<bool> {
    Some(true)
}

#[cfg(test)]
fn valid_scalar(secret: &mut [u8; 32], rng: &mut impl FnMut(&mut [u8])) -> bool {
    try_valid_scalar(secret, &mut |b| {
        rng(b);
        true
    })
    .unwrap()
}

fn entropy_error() -> Error {
    Error::InvalidConfig("cryptographic RNG failed")
}

fn level_of(space: PacketSpace) -> Level {
    match space {
        Initial => Level::Initial,
        Handshake => Level::Handshake,
        Application => Level::OneRtt,
    }
}

fn space_of(level: Level) -> PacketSpace {
    match level {
        Level::Initial => Initial,
        Level::Handshake => Handshake,
        Level::OneRtt => Application,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    Handshake,
    Established,
    Closing,
    Draining,
    Closed,
}

/// Why a connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum CloseReason {
    /// The application called [`Connection::close`].
    Local {
        code: u64,
    },
    /// We detected a protocol error and closed the connection.
    LocalError(TransportError),
    /// The peer closed the connection.
    Peer {
        app: bool,
        code: u64,
    },
    IdleTimeout,
    StatelessReset,
    /// The server does not support QUIC v1.
    VersionMismatch,
}

/// Events for the application, drained with [`Connection::poll_event`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Event {
    /// The handshake completed; streams may be used.
    Connected,
    /// The handshake is confirmed (keys for earlier levels were discarded).
    HandshakeConfirmed,
    /// The peer opened a new stream.
    StreamOpened(StreamId),
    /// Data (or FIN) is available to read.
    StreamReadable(StreamId),
    /// Send buffer space became available after a short write.
    StreamWritable(StreamId),
    /// All data written on the stream (including FIN) was acknowledged.
    StreamFinished(StreamId),
    /// The peer reset its sending side.
    StreamReset { id: StreamId, code: u64 },
    /// The peer asked us to stop sending (we automatically reset the stream).
    StopSending { id: StreamId, code: u64 },
    /// One or more datagrams arrived; drain them with
    /// [`Connection::datagram_recv`]. Reported again only after more arrive.
    DatagramReceived,
    /// A path besides the initial one passed validation and carries data. On a
    /// client it is one from [`Connection::open_path`], on a server one that
    /// the client opened.
    PathOpened(MultipathId),
    /// A path is no longer used: we or the peer abandoned it, or it could not
    /// be validated. `code` is the reason given, one of the codes for
    /// PATH_ABANDON in [`code`](crate::code) or `NO_ERROR`.
    PathClosed { id: MultipathId, code: u64 },
    /// The peer told us the address it sees us at on a network path, or a new
    /// one (see [`Config::address_discovery`]). Behind a NAT this is the
    /// address outside it.
    ObservedAddress { path: PathId, address: SocketAddr },
    /// Client: the server advertised a new set of addresses; see
    /// [`Connection::server_addresses`].
    ServerAddresses,
    /// Client: the server granted NAT traversal attempts; see
    /// [`Connection::punch`].
    PunchAvailable,
    /// Server: the client asks for a NAT traversal attempt between its address
    /// `client` and the advertised address `server` with this
    /// [`base`](AlternativeAddress::base). Answer soon with
    /// [`accept_punch`](Connection::accept_punch) or
    /// [`reject_punch`](Connection::reject_punch).
    PunchRequested {
        id: u64,
        client: SocketAddr,
        server: SocketAddr,
        base: u32,
    },
    /// Our side of a NAT traversal attempt succeeded or failed.
    PunchDone { id: u64, status: PunchStatus },
    /// So did the peer's, or it did not take part.
    PunchPeerDone { id: u64, status: PunchStatus },
    /// The connection ended. No further events follow.
    Closed(CloseReason),
}

enum PacketError {
    /// Discard the packet without acknowledging it.
    Drop(DropReason),
    Fatal(TransportError),
}

/// Why a received packet, or a whole datagram, was discarded. Counted in
/// [`Stats::dropped`]; with the `defmt` or `log` feature also logged at trace level.
///
/// Some drops are routine: packets for keys not yet installed or already
/// discarded, duplicates after a retransmission, or packets after a key
/// update. Steady growth in the others usually points at a misconfiguration
/// or an incompatible peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum DropReason {
    /// The datagram exceeds `Config::max_udp_payload_size`.
    TooLarge,
    /// The header or packet length could not be parsed, or the packet is
    /// too short for its header protection sample and tag.
    Malformed,
    /// A 0-RTT packet, or a long header packet for a QUIC version that this
    /// connection does not use (or, around a version switch, no longer uses).
    UnsupportedPacket,
    /// A Version Negotiation or Retry packet that does not apply at this
    /// point (RFC 9000 §§6.2 and 17.2.5).
    Ignored,
    /// The destination or source connection ID is not this connection's.
    UnknownConnectionId,
    /// Server: an Initial packet in a datagram shorter than 1200 bytes
    /// (RFC 9000 §14.1).
    ShortInitial,
    /// Keys for the packet's encryption level are not available: not yet
    /// derived, or already discarded.
    NoKeys,
    /// The packet failed authentication (AEAD), for example corruption, an
    /// attacker, or keys that do not match the peer's.
    DecryptionFailed,
    /// An authenticated packet that was already processed.
    Duplicate,
    /// Out-of-order STREAM or CRYPTO data needs more reassembly ranges than
    /// the buffer tracks. The packet is not acknowledged, so the peer resends it.
    Fragmented,
    /// A datagram from a network path this connection does not accept now.
    WrongPath,
}

/// Dropped packet counts by [`DropReason`]. A datagram dropped as a whole
/// (too large, wrong path) counts once; otherwise each packet counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub struct DropCounts {
    pub too_large: u64,
    pub malformed: u64,
    pub unsupported_packet: u64,
    pub ignored: u64,
    pub unknown_connection_id: u64,
    pub short_initial: u64,
    pub no_keys: u64,
    pub decryption_failed: u64,
    pub duplicate: u64,
    pub fragmented: u64,
    pub wrong_path: u64,
}

impl DropCounts {
    const ZERO: Self = Self {
        too_large: 0,
        malformed: 0,
        unsupported_packet: 0,
        ignored: 0,
        unknown_connection_id: 0,
        short_initial: 0,
        no_keys: 0,
        decryption_failed: 0,
        duplicate: 0,
        fragmented: 0,
        wrong_path: 0,
    };

    fn counter(&mut self, reason: DropReason) -> &mut u64 {
        match reason {
            DropReason::TooLarge => &mut self.too_large,
            DropReason::Malformed => &mut self.malformed,
            DropReason::UnsupportedPacket => &mut self.unsupported_packet,
            DropReason::Ignored => &mut self.ignored,
            DropReason::UnknownConnectionId => &mut self.unknown_connection_id,
            DropReason::ShortInitial => &mut self.short_initial,
            DropReason::NoKeys => &mut self.no_keys,
            DropReason::DecryptionFailed => &mut self.decryption_failed,
            DropReason::Duplicate => &mut self.duplicate,
            DropReason::Fragmented => &mut self.fragmented,
            DropReason::WrongPath => &mut self.wrong_path,
        }
    }

    /// The count for one reason.
    pub fn get(&self, reason: DropReason) -> u64 {
        let mut counts = *self;
        *counts.counter(reason)
    }

    /// All drops.
    pub fn total(&self) -> u64 {
        let Self {
            too_large,
            malformed,
            unsupported_packet,
            ignored,
            unknown_connection_id,
            short_initial,
            no_keys,
            decryption_failed,
            duplicate,
            fragmented,
            wrong_path,
        } = *self;
        [
            too_large,
            malformed,
            unsupported_packet,
            ignored,
            unknown_connection_id,
            short_initial,
            no_keys,
            decryption_failed,
            duplicate,
            fragmented,
            wrong_path,
        ]
        .into_iter()
        .fold(0u64, u64::saturating_add)
    }

    fn record(&mut self, reason: DropReason) {
        let c = self.counter(reason);
        *c = c.saturating_add(1);
    }
}

/// Whether received STREAM or CRYPTO data was stored.
#[derive(Debug, PartialEq, Eq)]
enum Reassembly {
    Stored,
    /// Storing it needs another disjoint range than the buffer can track.
    /// The packet is dropped unacknowledged so that the peer resends it.
    Fragmented,
}

impl Reassembly {
    fn or_drop(self) -> Result<(), PacketError> {
        match self {
            Self::Stored => Ok(()),
            Self::Fragmented => Err(PacketError::Drop(DropReason::Fragmented)),
        }
    }
}

impl From<TransportError> for PacketError {
    fn from(e: TransportError) -> Self {
        PacketError::Fatal(e)
    }
}

/// Per packet-number-space state.
struct Space {
    next_pn: u64,
    largest_acked: Option<u64>,
    largest_rx: Option<u64>,
    largest_rx_time: Instant,
    rx: crate::ranges::RangeSet<ACK_RANGES>,
    /// Packet numbers below this were forgotten (range tracking overflow).
    rx_floor: u64,
    ack_unsent: bool,
    ack_now: bool,
    ack_eliciting_rx: u16,
    ack_deadline: Option<Instant>,
    loss_time: Option<Instant>,
    last_ack_eliciting_tx: Instant,
    probes: u8,
}

impl Space {
    const NEW: Self = Self {
        next_pn: 0,
        largest_acked: None,
        largest_rx: None,
        largest_rx_time: Instant(0),
        rx: crate::ranges::RangeSet::new(),
        rx_floor: 0,
        ack_unsent: false,
        ack_now: false,
        ack_eliciting_rx: 0,
        ack_deadline: None,
        loss_time: None,
        last_ack_eliciting_tx: Instant(0),
        probes: 0,
    };

    fn ack_due(&self) -> bool {
        self.ack_unsent && self.ack_now
    }

    /// Whether `pn` was received before, or is too old to tell.
    fn is_duplicate(&self, pn: u64) -> bool {
        self.rx.contains(pn) || pn < self.rx_floor
    }

    /// ACK Delay field for an acknowledgment of 1-RTT packets sent now.
    fn app_ack_delay(&self, now: Instant) -> u64 {
        now.since(self.largest_rx_time) >> ACK_DELAY_EXPONENT
    }

    /// An ACK frame with everything received so far is on its way.
    fn on_ack_written(&mut self) {
        self.ack_unsent = false;
        self.ack_now = false;
        self.ack_eliciting_rx = 0;
        self.ack_deadline = None;
    }
}

struct LevelKeys {
    rx: DirectionalKeys,
    tx: DirectionalKeys,
}

struct AppKeys {
    version: Version,
    rx_secret: TrafficSecret,
    tx_secret: TrafficSecret,
    rx: PacketKey,
    tx: PacketKey,
    rx_hp: HeaderKey,
    tx_hp: HeaderKey,
    next_rx: PacketKey,
    prev_rx: Option<PacketKey>,
    prev_until: Instant,
    rx_phase: bool,
    tx_phase: bool,
    /// Lowest authenticated packet number in the current rx phase.
    rx_phase_first_pn: u64,
    rx_phase_max_pn: Option<u64>,
    /// Highest authenticated packet number from the preceding generation.
    prev_rx_max_pn: Option<u64>,
    /// First packet number sent in the current tx phase.
    tx_phase_first_pn: Option<u64>,
    tx_phase_acked: bool,
    /// A peer-initiated update still needs an ACK in the updated phase.
    rx_update_unacked: bool,
    tx_phase_count: u64,
}

impl Drop for AppKeys {
    fn drop(&mut self) {
        self.clear_secrets();
    }
}

impl AppKeys {
    fn new(version: Version, rx_secret: TrafficSecret, tx_secret: TrafficSecret) -> Self {
        let rx = DirectionalKeys::from_traffic_secret(version, &rx_secret);
        let tx = DirectionalKeys::from_traffic_secret(version, &tx_secret);
        let mut next_rx_secret = rx_secret.next(version);
        let next_rx = PacketKey::from_traffic_secret(version, &next_rx_secret);
        next_rx_secret.zeroize();
        Self {
            version,
            rx_secret,
            tx_secret,
            rx: rx.packet,
            tx: tx.packet,
            rx_hp: rx.header,
            tx_hp: tx.header,
            next_rx,
            prev_rx: None,
            prev_until: Instant(0),
            rx_phase: false,
            tx_phase: false,
            rx_phase_first_pn: 0,
            rx_phase_max_pn: None,
            prev_rx_max_pn: None,
            tx_phase_first_pn: None,
            tx_phase_acked: false,
            rx_update_unacked: false,
            tx_phase_count: 0,
        }
    }

    fn clear_secrets(&mut self) {
        self.rx_secret.zeroize();
        self.tx_secret.zeroize();
        self.rx.clear();
        self.tx.clear();
        self.rx_hp.clear();
        self.tx_hp.clear();
        self.next_rx.clear();
        if let Some(p) = &mut self.prev_rx {
            p.clear();
        }
        self.prev_rx = None;
    }

    fn rotate_rx(&mut self, now: Instant, pn: u64, keep_prev_us: u64) {
        let mut next_secret = self.rx_secret.next(self.version);
        let old = core::mem::replace(&mut self.rx, self.next_rx.clone());
        self.prev_rx = Some(old);
        self.prev_until = now.add_us(keep_prev_us);
        self.rx_secret.zeroize();
        self.rx_secret = next_secret;
        next_secret.zeroize();
        let mut following = self.rx_secret.next(self.version);
        self.next_rx = PacketKey::from_traffic_secret(self.version, &following);
        following.zeroize();
        self.rx_phase = !self.rx_phase;
        self.rx_phase_first_pn = pn;
        self.prev_rx_max_pn = self.rx_phase_max_pn;
        self.rx_phase_max_pn = Some(pn);
    }

    fn rotate_tx(&mut self) {
        let mut next = self.tx_secret.next(self.version);
        self.tx_secret.zeroize();
        self.tx_secret = next;
        next.zeroize();
        self.tx = PacketKey::from_traffic_secret(self.version, &self.tx_secret);
        self.tx_phase = !self.tx_phase;
        self.tx_phase_first_pn = None;
        self.tx_phase_acked = false;
        self.tx_phase_count = 0;
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(clippy::enum_variant_names)]
enum Pending {
    None,
    Pending,
    Sent,
    Acked,
}

/// Delivery of a frame that must reach the peer reliably.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Delivery {
    Pending,
    Sent,
    Acked,
}

/// A RESET_STREAM we owe the peer (RFC 9000 §19.4).
#[derive(Clone, Copy, Debug)]
struct LocalReset {
    code: u64,
    final_size: u64,
    delivery: Delivery,
}

/// A STOP_SENDING we owe the peer (RFC 9000 §19.5).
#[derive(Clone, Copy, Debug)]
struct LocalStop {
    code: u64,
    delivery: Delivery,
}

/// A stream event awaiting [`Connection::poll_event`]. Discriminants are
/// bits, in delivery priority order (lowest first).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
enum StreamEvent {
    Opened = 1,
    Reset = 2,
    Stop = 4,
    Readable = 8,
    Writable = 16,
    Finished = 32,
}

/// Set of pending [`StreamEvent`]s.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct StreamEvents(u8);

impl StreamEvents {
    const NONE: Self = Self(0);

    fn set(&mut self, ev: StreamEvent, on: bool) {
        if on {
            self.0 |= ev as u8;
        } else {
            self.0 &= !(ev as u8);
        }
    }

    fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Remove and return the highest-priority pending event.
    fn take_next(&mut self) -> Option<StreamEvent> {
        let bit = self.0 & self.0.wrapping_neg();
        self.0 &= !bit;
        Some(match bit {
            0 => return None,
            1 => StreamEvent::Opened,
            2 => StreamEvent::Reset,
            4 => StreamEvent::Stop,
            8 => StreamEvent::Readable,
            16 => StreamEvent::Writable,
            _ => StreamEvent::Finished,
        })
    }
}

struct Stream<const B: usize> {
    active: bool,
    id: u64,
    has_send: bool,
    has_recv: bool,
    send: SendBuf<B>,
    recv: RecvBuf<B>,
    /// Peer's MAX_STREAM_DATA for our sending.
    peer_max: u64,
    /// Our advertised MAX_STREAM_DATA.
    local_max: u64,
    msd_pending: bool,
    reset: Option<LocalReset>,
    stop: Option<LocalStop>,
    /// The peer's RESET_STREAM error code.
    peer_reset: Option<u64>,
    peer_reset_read: bool,
    fin_read: bool,
    /// The peer's STOP_SENDING error code.
    peer_stop: Option<u64>,
    want_writable: bool,
    finished_reported: bool,
    events: StreamEvents,
}

impl<const B: usize> Stream<B> {
    const NEW: Self = Self {
        active: false,
        id: 0,
        has_send: false,
        has_recv: false,
        send: SendBuf::new(),
        recv: RecvBuf::new(),
        peer_max: 0,
        local_max: 0,
        msd_pending: false,
        reset: None,
        stop: None,
        peer_reset: None,
        peer_reset_read: false,
        fin_read: false,
        peer_stop: None,
        want_writable: false,
        finished_reported: false,
        events: StreamEvents::NONE,
    };

    fn allocate(&mut self) -> Result<(), ()> {
        self.send.allocate()?;
        self.recv.allocate()
    }

    fn init(&mut self, id: u64, has_send: bool, has_recv: bool, peer_max: u64) {
        self.active = true;
        self.id = id;
        self.has_send = has_send;
        self.has_recv = has_recv;
        self.send.reset();
        self.recv.reset();
        self.peer_max = peer_max;
        self.local_max = B as u64;
        self.msd_pending = false;
        self.reset = None;
        self.stop = None;
        self.peer_reset = None;
        self.peer_reset_read = false;
        self.fin_read = false;
        self.peer_stop = None;
        self.want_writable = false;
        self.finished_reported = false;
        self.events = StreamEvents::NONE;
    }

    /// Start resetting our sending side, unless it is already reset or done.
    fn reset_send(&mut self, code: u64) {
        if self.reset.is_none() && !self.send_done() {
            self.reset = Some(LocalReset {
                code,
                final_size: self.send.sent_offset(),
                delivery: Delivery::Pending,
            });
        }
    }

    fn reset_pending(&self) -> bool {
        self.reset.is_some_and(|r| r.delivery == Delivery::Pending)
    }
    fn stop_pending(&self) -> bool {
        self.stop.is_some_and(|s| s.delivery == Delivery::Pending)
    }

    fn send_done(&self) -> bool {
        !self.has_send
            || self.reset.is_some_and(|r| r.delivery == Delivery::Acked)
            || (self.reset.is_none() && self.send.fin && self.send.all_acked())
    }
    fn recv_done(&self) -> bool {
        !self.has_recv
            || self.peer_reset_read
            || (self.peer_reset.is_none() && self.fin_read)
            || (self.stop.is_some() && (self.peer_reset.is_some() || self.recv.fin_size.is_some()))
    }
    fn can_send_data(&self) -> bool {
        self.has_send && self.reset.is_none() && self.peer_stop.is_none()
    }
    fn has_pending_events(&self) -> bool {
        !self.events.is_empty()
    }
}

/// CRYPTO send buffers for the Initial and Handshake levels, each sized for
/// the largest flight at its level. Nothing is sent as 1-RTT CRYPTO data, so
/// queries for the application space report nothing and updates do nothing.
struct CryptoSend {
    initial: SendBuf<INITIAL_CRYPTO_SEND>,
    handshake: SendBuf<HANDSHAKE_CRYPTO_SEND>,
}

/// Evaluate `$body` with `$b` bound to `$initial` or `$handshake` for
/// packet space `$sp`, or `$app` for the application space. The two
/// buffers have different types, so a closure cannot take either.
macro_rules! with_crypto_buf {
    ($sp:expr, $initial:expr, $handshake:expr, $b:ident => $body:expr, $app:expr) => {
        match $sp {
            Initial => {
                let $b = $initial;
                $body
            }
            Handshake => {
                let $b = $handshake;
                $body
            }
            Application => $app,
        }
    };
}

impl CryptoSend {
    const NEW: Self = Self {
        initial: SendBuf::new(),
        handshake: SendBuf::new(),
    };

    fn allocate(&mut self) -> Result<(), ()> {
        self.initial.allocate()?;
        self.handshake.allocate()
    }

    fn reset(&mut self) {
        self.initial.reset();
        self.handshake.reset();
    }

    /// Empty both buffers and, with `alloc`, free their storage until the
    /// next `allocate`.
    fn release(&mut self) {
        self.initial.release();
        self.handshake.release();
    }

    fn written(&self, sp: PacketSpace) -> u64 {
        with_crypto_buf!(sp, &self.initial, &self.handshake, b => b.written(), 0)
    }

    fn has_pending(&self, sp: PacketSpace) -> bool {
        with_crypto_buf!(sp, &self.initial, &self.handshake, b => b.has_pending(u64::MAX), false)
    }

    fn next_chunk(&self, sp: PacketSpace, max_len: usize) -> Option<Chunk> {
        with_crypto_buf!(
            sp,
            &self.initial,
            &self.handshake,
            b => b.next_chunk(max_len, u64::MAX, u64::MAX),
            None
        )
    }

    fn copy_out(&self, sp: PacketSpace, offset: u64, out: &mut [u8]) {
        with_crypto_buf!(
            sp,
            &self.initial,
            &self.handshake,
            b => b.copy_out(offset, out),
            unreachable!("no 1-RTT CRYPTO data")
        )
    }

    fn on_sent(&mut self, sp: PacketSpace, c: &Chunk) {
        with_crypto_buf!(sp, &mut self.initial, &mut self.handshake, b => b.on_sent(c), ())
    }

    fn on_ack(&mut self, sp: PacketSpace, offset: u64, len: u64) {
        with_crypto_buf!(
            sp,
            &mut self.initial,
            &mut self.handshake,
            b => b.on_ack(offset, len, false),
            ()
        )
    }

    fn on_lost(&mut self, sp: PacketSpace, offset: u64, len: u64) {
        with_crypto_buf!(
            sp,
            &mut self.initial,
            &mut self.handshake,
            b => b.on_lost(offset, len, false),
            ()
        )
    }

    fn requeue_unacked(&mut self, sp: PacketSpace) {
        with_crypto_buf!(sp, &mut self.initial, &mut self.handshake, b => b.requeue_unacked(), ())
    }

    /// Append `data`; returns bytes accepted.
    fn write(&mut self, sp: PacketSpace, data: &[u8]) -> usize {
        with_crypto_buf!(sp, &mut self.initial, &mut self.handshake, b => b.write(data), 0)
    }
}

struct Sink<'b> {
    bufs: &'b mut CryptoSend,
}

impl HandshakeSink for Sink<'_> {
    fn write(&mut self, level: Level, data: &[u8]) -> Result<(), TransportError> {
        if level == Level::OneRtt {
            return Err(TransportError::internal("no 1-RTT handshake data"));
        }
        if self.bufs.write(space_of(level), data) != data.len() {
            return Err(TransportError::new(
                code::CRYPTO_BUFFER_EXCEEDED,
                "crypto send buffer full",
            ));
        }
        Ok(())
    }

    fn release(&mut self, level: Level) {
        // Treat everything sent so far as acknowledged. Bytes not yet sent
        // stay queued; on_ack never moves past the sent offset.
        let sp = space_of(level);
        let written = self.bufs.written(sp);
        self.bufs.on_ack(sp, 0, written);
    }
}

/// Statistics snapshot. The RTT and congestion figures are those of the
/// initial path or, once that is abandoned, of the path that data prefers;
/// see [`Connection::path_stats`] for each path's own. Counts cover all paths.
#[derive(Clone, Copy, Debug, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Stats {
    pub smoothed_rtt_us: u64,
    pub min_rtt_us: u64,
    pub cwnd: u64,
    pub bytes_in_flight: u64,
    pub packets_sent: u64,
    pub packets_lost: u64,
    pub packets_received: u64,
    /// Completed 1-RTT key updates (either side initiated).
    pub key_updates: u64,
    /// Times a connection had to close because recovery records were exhausted.
    pub recovery_capacity_exhaustions: u64,
    /// DATAGRAM frames sent (RFC 9221).
    pub datagrams_sent: u64,
    /// DATAGRAM frames received and queued for the application.
    pub datagrams_received: u64,
    /// DATAGRAM frames received but discarded because the receive queue was full.
    pub datagrams_dropped: u64,
    /// Received packets discarded without being processed, by reason.
    pub dropped: DropCounts,
}

/// A QUIC connection.
///
/// * `S`: number of concurrently open streams (stream slots), max 32.
/// * `B`: per-stream send buffer and receive window, in bytes (minimum 64).
/// * `P`: total sent-packet tracking slots, including 16 reserved for PTO;
///   at least 20 total (4 normal) are required. Default 48 (32 normal).
/// * `D`: bytes for each of the outgoing and incoming unreliable datagram
///   queues (RFC 9221), so `2 * D` in total. Each queued datagram also uses 2
///   bytes of the queue. 0 (the default) disables datagram support and
///   reserves no queue space; otherwise at least 64. See
///   [`datagram_send`](Self::datagram_send).
/// * `M`: paths that may be used besides the initial one, max 7 (RFC 10069).
///   0 (the default) disables multipath and reserves no space for it. See
///   [`open_path`](Self::open_path).
/// * `H`: NAT traversal ("hole punching") attempts at a time, and other
///   addresses a server may advertise, max 16. 0 (the default) disables both
///   and reserves no space for them. See [`punch`](Self::punch).
///
/// See the README for choosing capacities based on bandwidth-delay product.
///
/// The connection does no I/O and does not allocate without the `alloc` feature.
/// With `alloc` enabled, bounded collections allocate on demand. Feed it datagrams with
/// [`handle_datagram`](Self::handle_datagram), drain outgoing datagrams with
/// [`poll_transmit`](Self::poll_transmit), and drive timers with
/// [`poll_timeout`](Self::poll_timeout) / [`handle_timeout`](Self::handle_timeout).
pub struct Connection<
    'a,
    const S: usize = 4,
    const B: usize = 2048,
    const P: usize = 48,
    const D: usize = 0,
    const M: usize = 0,
    const H: usize = 0,
> {
    cfg: Option<&'a Config<'a>>,
    version: Version,
    state: State,
    is_client: bool,
    tls: Tls,
    /// Inline even with `alloc`: always present, and smaller than a heap
    /// allocation plus its handle.
    local_tp: heapless::Vec<u8, LOCAL_TP_CAPACITY, u8>,

    scid: ConnectionId,
    dcid: ConnectionId,
    odcid: ConnectionId,
    handshake: HandshakeState,
    peer_cids: PeerCids,

    spaces: [Space; 3],
    keys: [Option<LevelKeys>; 2],
    app: Option<AppKeys>,
    /// Failed packet authentications across all keys (RFC 9001 §6.6).
    failed_auth: u64,

    crypto_send: CryptoSend,
    crypto_rx: CryptoRecv<CRYPTO_RECV>,
    // Consumed offsets for each independent CRYPTO stream. The receive
    // buffer is reset and reused when TLS advances to the next level.
    crypto_rx_off: [u64; 3],

    streams: [Stream<B>; S],
    /// Next stream slot to serve when sending, for round-robin fairness.
    rr: usize,
    closed: ClosedStreams<S>,
    stream_limits: StreamLimits,
    flow: FlowControl,

    recovery: RecoveryState<P>,
    timers: Timers,
    close: CloseState,
    path: PathState,
    mp: Multipath<P, M>,
    observe: Observer<M>,
    nat: Nat<H>,
    stats: Stats,
    datagrams: Datagrams<D>,
}

impl<
    'a,
    const S: usize,
    const B: usize,
    const P: usize,
    const D: usize,
    const M: usize,
    const H: usize,
> Default for Connection<'a, S, B, P, D, M, H>
{
    fn default() -> Self {
        Self::new()
    }
}

mod cid;
mod datagrams;
mod handshake;
mod keys;
mod lifecycle;
mod loss;
mod multipath;
mod nat;
mod observe;
mod path;
mod rx;
mod streams;
mod timers;
mod tx;

use cid::PeerCids;
use datagrams::Datagrams;
use handshake::HandshakeState;
use lifecycle::{CloseFrame, CloseState};
pub use multipath::PathStats;
use multipath::{Multipath, Stage};
use nat::Nat;
use observe::Observer;
use path::PathState;
use streams::{ClosedStreams, FlowControl, StreamLimits};
use timers::Timers;

impl<
    'a,
    const S: usize,
    const B: usize,
    const P: usize,
    const D: usize,
    const M: usize,
    const H: usize,
> Connection<'a, S, B, P, D, M, H>
{
    /// An idle connection. `const`, so it can be initialized in static storage.
    pub const fn new() -> Self {
        assert!(S <= 32 && S > 0, "1..=32 stream slots supported");
        assert!(B >= 64, "stream buffer too small");
        assert!(
            P >= PTO_RESERVE + 4,
            "need at least 4 normal sent-packet slots plus 16 PTO slots"
        );
        assert!(D == 0 || D >= 64, "datagram queue too small");
        Self {
            cfg: None,
            version: Version::V1,
            state: State::Idle,
            is_client: false,
            tls: Tls::EMPTY,
            local_tp: heapless::Vec::new(),
            scid: ConnectionId::EMPTY,
            dcid: ConnectionId::EMPTY,
            odcid: ConnectionId::EMPTY,
            handshake: HandshakeState::NEW,
            peer_cids: PeerCids::NEW,
            spaces: [Space::NEW, Space::NEW, Space::NEW],
            keys: [None, None],
            app: None,
            failed_auth: 0,
            crypto_send: CryptoSend::NEW,
            crypto_rx: CryptoRecv::new(),
            crypto_rx_off: [0; 3],
            streams: [const { Stream::NEW }; S],
            rr: 0,
            closed: ClosedStreams::NEW,
            stream_limits: StreamLimits::NEW,
            flow: FlowControl::NEW,
            recovery: RecoveryState::new(PACING_BURST),
            timers: Timers::NEW,
            close: CloseState::NEW,
            path: PathState::NEW,
            mp: Multipath::new(),
            observe: Observer::NEW,
            nat: Nat::new(),
            stats: Stats {
                smoothed_rtt_us: 0,
                min_rtt_us: 0,
                cwnd: 0,
                bytes_in_flight: 0,
                packets_sent: 0,
                packets_lost: 0,
                packets_received: 0,
                key_updates: 0,
                recovery_capacity_exhaustions: 0,
                datagrams_sent: 0,
                datagrams_received: 0,
                datagrams_dropped: 0,
                dropped: DropCounts::ZERO,
            },
            datagrams: Datagrams::NEW,
        }
    }

    /// Heap-allocate an idle connection.
    ///
    /// With `alloc`, the stream buffers (sized by `B`), the sent-packet table
    /// (sized by `P`) and the crypto buffers are not part of the connection
    /// value: they are allocated on the heap when the connection is first
    /// started by [`connect`](Self::connect) or [`accept`](Self::accept), and
    /// reused if it is started again. The crypto buffers are freed once the
    /// handshake is confirmed. The value itself is a few kilobytes
    /// (more with more algorithms enabled) plus about 320 bytes per stream
    /// slot, so under 20 KB at the 32-slot maximum.
    #[cfg(feature = "alloc")]
    pub fn new_boxed() -> alloc::boxed::Box<Self> {
        alloc::boxed::Box::write(alloc::boxed::Box::<Self>::new_uninit(), Self::new())
    }

    fn clear_secrets(&mut self) {
        self.keys = [None, None];
        // AppKeys::drop zeroizes all key material.
        self.app = None;
        self.tls.clear_secrets();
        self.path.secret.zeroize();
        self.path.candidate = None;
        self.mp.clear_candidates();
    }

    fn cfg(&self) -> &'a Config<'a> {
        self.cfg.expect("connection not started")
    }

    fn reinit(&mut self, cfg: &'a Config<'a>, is_client: bool, now: Instant) -> Result<(), Error> {
        if cfg.alpn.is_empty() {
            return Err(Error::InvalidConfig("at least one ALPN protocol required"));
        }
        if cfg.versions.is_empty() {
            return Err(Error::InvalidConfig("at least one QUIC version required"));
        }
        if is_client && !cfg.versions.contains(&cfg.version) {
            return Err(Error::InvalidConfig("version missing from versions"));
        }
        if is_client
            && cfg
                .server_name
                .is_some_and(|name| !crate::config::valid_server_name(name))
        {
            return Err(Error::InvalidConfig("invalid SNI hostname"));
        }
        if !is_client && cfg.identity.is_none() {
            return Err(Error::InvalidConfig("server requires an identity"));
        }
        if cfg.handshake_timeout_ms == 0 {
            return Err(Error::InvalidConfig("handshake timeout must be nonzero"));
        }
        if cfg
            .alpn
            .iter()
            .any(|p| p.is_empty() || p.len() > crate::tls::MAX_ALPN_LEN)
        {
            return Err(Error::InvalidConfig(
                "ALPN protocol names must be 1..=32 bytes",
            ));
        }
        // Durations are converted to microseconds and/or sent as varints.
        const MAX_MS: u64 = crate::codec::VARINT_MAX / 1000;
        if cfg.idle_timeout_ms > MAX_MS
            || cfg.handshake_timeout_ms > MAX_MS
            || cfg.keep_alive_ms > MAX_MS
            || cfg.initial_rtt_ms > MAX_MS
        {
            return Err(Error::InvalidConfig("timeout out of range"));
        }
        if cfg.initial_rtt_ms == 0 {
            return Err(Error::InvalidConfig("initial RTT must be nonzero"));
        }
        if cfg.max_udp_payload_size > MAX_UDP_PAYLOAD_SIZE {
            return Err(Error::InvalidConfig("max_udp_payload_size above 65527"));
        }
        if matches!(cfg.peer_auth, PeerAuth::Pinned(keys) if keys.is_empty()) {
            return Err(Error::InvalidConfig("invalid peer authentication policy"));
        }
        if (is_client && matches!(cfg.peer_auth, PeerAuth::None))
            || (!is_client && matches!(cfg.peer_auth, PeerAuth::InsecureAcceptAnyServer))
        {
            return Err(Error::InvalidConfig("invalid peer authentication policy"));
        }
        self.allocate_buffers()?;
        self.clear_secrets();
        // Reset in place, group by group (avoids a large temporary on the
        // stack). Every field is reset here or by `clear_secrets`, except
        // the version, connection IDs and local transport parameters, which
        // `connect` and `accept` set next.
        self.cfg = Some(cfg);
        self.state = State::Handshake;
        self.is_client = is_client;
        self.handshake = HandshakeState::NEW;
        self.handshake.deadline = Some(now.add_us(cfg.handshake_timeout_ms.saturating_mul(1000)));
        self.handshake.peer_validated_us = !is_client;
        self.handshake.address_validated = is_client;
        self.peer_cids = PeerCids::NEW;
        self.spaces = [Space::NEW, Space::NEW, Space::NEW];
        self.failed_auth = 0;
        self.crypto_send.reset();
        self.crypto_rx.reset(0);
        self.crypto_rx_off = [0; 3];
        for s in &mut self.streams {
            s.active = false;
        }
        self.rr = 0;
        self.closed = ClosedStreams::NEW;
        self.stream_limits = StreamLimits::NEW;
        let bidi = cfg.max_remote_bidi_streams.min(S as u64);
        let uni = cfg.max_remote_uni_streams.min(S as u64 - bidi);
        self.stream_limits.local_max = [bidi, uni];
        self.flow = FlowControl::NEW;
        self.flow.local_max = (S * B) as u64;
        self.recovery.reset(
            cfg.initial_rtt_ms * 1000,
            now,
            PACING_BURST,
            MAX_ACK_DELAY_US,
            DEFAULT_ACK_DELAY_EXPONENT,
            cfg.congestion_control,
        );
        self.timers = Timers::new(cfg.idle_timeout_ms * 1000, now);
        self.close = CloseState::NEW;
        self.path = PathState::NEW;
        self.mp.reset();
        self.observe = Observer::NEW;
        self.nat.reset();
        self.stats = Stats::default();
        self.datagrams.reset();
        Ok(())
    }

    /// Allocate the stream, crypto, sent-packet and datagram buffers (`alloc` only;
    /// inline otherwise). The stream table itself stays inline, so idle
    /// connections can be inspected without them. Done before the connection changes state, so a
    /// failure leaves it as it was. Fails with `WouldBlock` if the allocator
    /// is exhausted.
    fn allocate_buffers(&mut self) -> Result<(), Error> {
        let oom = |()| Error::WouldBlock;
        for s in &mut self.streams {
            s.allocate().map_err(oom)?;
        }
        self.crypto_send.allocate().map_err(oom)?;
        self.crypto_rx.allocate().map_err(oom)?;
        self.recovery.allocate().map_err(oom)?;
        self.datagrams.send.allocate().map_err(oom)?;
        self.datagrams.recv.allocate().map_err(oom)
    }

    fn encode_local_tp(&mut self) {
        let mut p = TransportParams::DEFAULT;
        if !self.is_client {
            p.original_dcid = Some(self.handshake.tp_odcid);
            p.retry_scid = self.handshake.retry_scid;
        }
        p.max_idle_timeout = self.cfg().idle_timeout_ms;
        p.max_udp_payload_size = self.cfg().max_udp_payload_size.max(MIN_INITIAL_SIZE as u64);
        p.initial_max_data = self.flow.local_max;
        p.initial_max_stream_data_bidi_local = B as u64;
        p.initial_max_stream_data_bidi_remote = B as u64;
        p.initial_max_stream_data_uni = B as u64;
        p.initial_max_streams_bidi = self.stream_limits.local_max[0];
        p.initial_max_streams_uni = self.stream_limits.local_max[1];
        p.ack_delay_exponent = ACK_DELAY_EXPONENT;
        p.max_ack_delay = MAX_ACK_DELAY_US / 1000;
        p.disable_active_migration = self.is_client || !self.cfg().allow_active_migration;
        p.active_connection_id_limit = MIN_ACTIVE_CID_LIMIT;
        p.initial_scid = Some(self.scid);
        p.version_information = Some(VersionInformation::local(self.version, self.cfg().versions));
        p.max_datagram_frame_size = Self::LOCAL_MAX_DATAGRAM_FRAME;
        p.initial_max_path_id = Self::INITIAL_MAX_PATH_ID;
        p.address_discovery = self.cfg().address_discovery;
        p.alternative_address = self.is_client && H > 0;
        p.nat_traversal = self.local_nat_traversal();
        self.local_tp
            .resize(LOCAL_TP_CAPACITY, 0)
            .expect("inline capacity");
        let mut w = Writer::new(self.local_tp.as_mut_slice());
        p.encode(&mut w).expect("transport params fit");
        let len = w.len();
        self.local_tp.truncate(len);
    }

    /// Derive the Initial keys for `version`. All versions use the Destination
    /// Connection ID of the client's first Initial, or after a Retry, the
    /// Retry's Source Connection ID (RFC 9001 §5.2).
    ///
    /// Not inlined: packet processing calls this on its way to the TLS
    /// handshake, and must not carry these temporaries on the stack.
    #[inline(never)]
    fn install_initial_keys(&mut self, version: Version) {
        let dcid = match self.handshake.retry_scid {
            Some(retry) if self.is_client => retry,
            _ => self.odcid,
        };
        let (mut c, mut s) = crypto::initial_secrets(version, dcid.as_slice());
        let (mut rx, mut tx) = if self.is_client { (s, c) } else { (c, s) };
        self.keys[Initial.index()] = Some(LevelKeys {
            rx: DirectionalKeys::from_secret(version, &rx),
            tx: DirectionalKeys::from_secret(version, &tx),
        });
        c.zeroize();
        s.zeroize();
        rx.zeroize();
        tx.zeroize();
    }

    /// Start a client connection using `cfg.version`. `rng` must fill buffers
    /// with cryptographically secure random bytes; it may return `()` or a
    /// `Result` (see [`FillResult`]). If it fails, the connection is closed
    /// without producing packets. With the `alloc` feature,
    /// `Error::WouldBlock` means a connection buffer could not be allocated.
    ///
    /// The server may move the connection to another version in
    /// `cfg.versions` during the handshake. If it does not support
    /// `cfg.version`, the client starts over once, within the same handshake
    /// deadline, with another version from `cfg.versions` that it does.
    pub fn connect<R: FillResult>(
        &mut self,
        cfg: &'a Config<'a>,
        now: Instant,
        mut rng: impl FnMut(&mut [u8]) -> R,
    ) -> Result<(), Error> {
        let mut rng = |b: &mut [u8]| rng(b).succeeded();
        self.reinit(cfg, true, now)?;
        self.start_client_flight(cfg, cfg.version, &mut rng)
    }

    /// Client: start over in `version`, one the server listed in a Version
    /// Negotiation packet (RFC 9368 §2.1). The new first flight shares nothing
    /// with the old one, whose connection IDs the server may still know.
    /// Not inlined, to keep the ClientHello buffer out of the receive path.
    #[cold]
    #[inline(never)]
    fn restart_with_version(&mut self, now: Instant, version: Version) -> Result<(), Error> {
        let cfg = self.cfg();
        let original = self.version;
        let (deadline, stats) = (self.handshake.deadline, self.stats);
        // There is no RNG here. The path secret came from it and nothing
        // derived from it has been used yet, so expand that instead.
        let seed = Zeroizing::new(self.path.secret);
        self.reinit(cfg, true, now)?;
        self.handshake.deadline = deadline;
        self.handshake.vn_original = Some(original);
        self.stats = stats;
        let mut draws = 0u8;
        self.start_client_flight(cfg, version, &mut |b: &mut [u8]| {
            crypto::hkdf_expand_label(&seed[..], b"quic vn restart", &[draws], b);
            draws += 1; // at most 18: two fixed draws and 16 for the scalar
            true
        })
    }

    /// Client: draw a new handshake's randomness and queue its ClientHello.
    fn start_client_flight(
        &mut self,
        cfg: &'a Config<'a>,
        version: Version,
        rng: &mut impl FnMut(&mut [u8]) -> bool,
    ) -> Result<(), Error> {
        self.version = version;
        self.handshake.first_flight_version = version;
        let mut dcid = [0u8; LOCAL_CID_LEN];
        let (random, x) = self.draw_handshake_entropy(rng, Some(&mut dcid))?;
        self.dcid = ConnectionId::new(&dcid).unwrap();
        self.odcid = self.dcid;
        self.install_initial_keys(version);
        self.encode_local_tp();
        let mut sink = Sink {
            bufs: &mut self.crypto_send,
        };
        let res = self
            .tls
            .start_client(cfg, random, *x, self.local_tp.as_slice(), &mut sink);
        if let Err(e) = res {
            self.abort();
            return Err(Error::InvalidConfig(e.reason));
        }
        Ok(())
    }

    /// Accept a server connection from the first datagram of a client
    /// (which must contain an Initial packet). The datagram is processed.
    /// A validly protected Initial that triggers a local protocol/TLS error
    /// returns `Ok(())` in the closing state so `poll_transmit` can send
    /// CONNECTION_CLOSE. `Ok(())` does not mean the handshake succeeded.
    /// An Initial of a version that `cfg.versions` does not list is refused.
    ///
    /// `retried_from` is `None` for a client's first Initial. For an Initial
    /// that carries a valid Retry token you issued (see
    /// [`crate::endpoint::RetryTokens`]), pass the Destination Connection ID
    /// of the client's Initial before the Retry; the datagram's DCID must
    /// then be the Source Connection ID of your Retry. By passing it, the
    /// caller vouches that the token binds both to the client's address, so
    /// the address counts as validated and the anti-amplification limit no
    /// longer applies (RFC 9000 §8.1.2).
    ///
    /// `rng` is used as for [`connect`](Self::connect), and allocation
    /// failure is reported the same way.
    pub fn accept<R: FillResult>(
        &mut self,
        cfg: &'a Config<'a>,
        now: Instant,
        datagram: &mut [u8],
        retried_from: Option<ConnectionId>,
        mut rng: impl FnMut(&mut [u8]) -> R,
    ) -> Result<(), Error> {
        let mut rng = |b: &mut [u8]| rng(b).succeeded();
        if retried_from.is_some_and(|odcid| odcid.len() < MIN_INITIAL_DCID_LEN) {
            return Err(Error::InvalidState);
        }
        let (dcid, scid, version) = {
            let h =
                packet::parse_header(datagram, LOCAL_CID_LEN).map_err(|_| Error::InvalidState)?;
            let HeaderForm::Long {
                ty: LongType::Initial,
                version,
            } = h.form
            else {
                return Err(Error::InvalidState);
            };
            let version = Version::from_wire(version)
                .filter(|v| cfg.versions.contains(v))
                .ok_or(Error::InvalidState)?;
            if datagram.len() < packet::MIN_INITIAL_SIZE || h.dcid.len() < MIN_INITIAL_DCID_LEN {
                return Err(Error::InvalidState);
            }
            (
                ConnectionId::new(h.dcid).unwrap(),
                ConnectionId::new(h.scid).unwrap(),
                version,
            )
        };
        self.reinit(cfg, false, now)?;
        self.version = version;
        self.handshake.first_flight_version = version;
        self.odcid = dcid;
        self.dcid = scid;
        self.handshake.peer_initial_scid = scid;
        let (random, x) = self.draw_handshake_entropy(&mut rng, None)?;
        match retried_from {
            Some(orig) => {
                self.handshake.tp_odcid = orig;
                self.handshake.retry_scid = Some(dcid);
                self.handshake.address_validated = true;
            }
            None => self.handshake.tp_odcid = dcid,
        }
        self.install_initial_keys(version);
        self.encode_local_tp();
        self.tls.start_server(random, *x);
        drop(x);
        self.handle_datagram(now, PathId::INITIAL, datagram);
        // Reject undecryptable Initials, but retain local fatal errors long
        // enough to send their protected CONNECTION_CLOSE. largest_rx is
        // only updated after successful frame processing, so cannot serve
        // as an integrity indicator. Initial integrity is not address validation.
        match (self.handshake.initial_integrity_verified, self.state) {
            (true, State::Handshake | State::Established | State::Closing) => Ok(()),
            _ => {
                self.abort();
                Err(Error::InvalidState)
            }
        }
    }

    /// Draw a handshake's randomness, in a fixed order: the TLS random, the
    /// ephemeral key seed, our connection ID (installed as `scid`), a
    /// client's initial DCID when requested, then the path-validation secret.
    /// Any failure closes the connection and clears secrets.
    fn draw_handshake_entropy(
        &mut self,
        rng: &mut impl FnMut(&mut [u8]) -> bool,
        initial_dcid: Option<&mut [u8; LOCAL_CID_LEN]>,
    ) -> Result<([u8; 32], Zeroizing<[u8; 32]>), Error> {
        let mut r = Zeroizing::new([0u8; 64 + 2 * LOCAL_CID_LEN]);
        let len = 64 + LOCAL_CID_LEN * (1 + usize::from(initial_dcid.is_some()));
        self.fill_entropy(&mut r[..len], rng)?;
        self.scid = ConnectionId::new(&r[64..64 + LOCAL_CID_LEN]).unwrap();
        if let Some(dcid) = initial_dcid {
            dcid.copy_from_slice(&r[64 + LOCAL_CID_LEN..len]);
        }
        let mut path_secret = Zeroizing::new([0u8; 32]);
        self.fill_entropy(&mut path_secret[..], rng)?;
        self.init_path_secret(&path_secret);
        let mut random = [0u8; 32];
        random.copy_from_slice(&r[..32]);
        let mut x = Zeroizing::new([0u8; 32]);
        x.copy_from_slice(&r[32..64]);
        match try_valid_scalar(&mut x, rng) {
            Some(true) => Ok((random, x)),
            Some(false) => {
                self.abort();
                Err(Error::InvalidConfig("RNG failed to provide a valid scalar"))
            }
            None => {
                self.abort();
                Err(entropy_error())
            }
        }
    }

    fn fill_entropy(
        &mut self,
        bytes: &mut [u8],
        rng: &mut impl FnMut(&mut [u8]) -> bool,
    ) -> Result<(), Error> {
        if !rng(bytes) {
            bytes.zeroize();
            self.abort();
            return Err(entropy_error());
        }
        Ok(())
    }

    /// Give up on a connection that never got going: no CONNECTION_CLOSE.
    fn abort(&mut self) {
        self.clear_secrets();
        self.state = State::Closed;
    }

    // ---------------------------------------------------------------------
    // Public queries

    /// The QUIC version in use (v1 for a newly constructed idle connection).
    /// It can change until [`Event::Connected`]: see [`Config::versions`].
    pub fn version(&self) -> Version {
        self.version
    }

    pub fn is_established(&self) -> bool {
        self.state == State::Established
    }
    pub fn is_handshake_confirmed(&self) -> bool {
        self.handshake.confirmed
    }
    /// True once the connection is fully closed (no more datagrams to send).
    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed | State::Idle)
    }
    pub fn is_client(&self) -> bool {
        self.is_client
    }
    pub fn close_reason(&self) -> Option<CloseReason> {
        self.close.reason
    }
    /// SHA-256 of the peer's authenticated DER SubjectPublicKeyInfo (the
    /// value `PeerAuth::Pinned` lists), only after successful TLS and
    /// transport-parameter validation. InsecureAcceptAnyServer proves
    /// possession of a key but does not establish a trusted identity.
    pub fn peer_spki_sha256(&self) -> Option<&[u8; 32]> {
        if self.handshake.complete {
            self.tls.peer_spki_sha256()
        } else {
            None
        }
    }
    /// Negotiated ALPN protocol.
    pub fn alpn(&self) -> &[u8] {
        self.tls.alpn()
    }
    pub fn stats(&self) -> Stats {
        let mut s = self.stats;
        (s.smoothed_rtt_us, s.min_rtt_us, s.cwnd, s.bytes_in_flight) = self.primary_path_stats();
        s
    }
}

#[cfg(test)]
mod tests;
