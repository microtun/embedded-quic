//! The sans-io QUIC connection state machine.

use crate::codec::{BufferFull, Reader, Writer};
use crate::config::{Config, PeerAuth};
use crate::crypto::{self, DirectionalKeys, HeaderKey, PacketKey, TAG_LEN, TrafficSecret};
use crate::frame::{self, AckFrame, Frame};
use crate::packet::{self, HeaderForm, LongType, MIN_INITIAL_SIZE, Version};
use crate::recovery::{self, DataRange, MAX_DATAGRAM, NewReno, Rtt, SentPacket, ctrl};
use crate::stream::{Chunk, CryptoRecv, RecvBuf, RecvError, SendBuf, StreamId};
use crate::tls::{HandshakeSink, Level, Tls};
use crate::transport_params::{
    DEFAULT_ACK_DELAY_EXPONENT, DEFAULT_MAX_ACK_DELAY_MS, MAX_UDP_PAYLOAD_SIZE,
    MIN_ACTIVE_CID_LIMIT, TransportParams, VersionInformation,
};
use crate::types::*;
#[cfg(feature = "alloc")]
use alloc::{collections::VecDeque, vec::Vec};
#[cfg(not(feature = "alloc"))]
use heapless::{Deque, Vec};
use zeroize::Zeroize;

// CRYPTO send/receive capacity fits the largest enabled authentication flight
// plus Initial messages. Preserve the existing small classical/ML-DSA-44 builds.
const AUTH_CRYPTO_SEND: usize = if cfg!(feature = "ml-dsa-87") {
    8 * 1024
} else if cfg!(feature = "ml-dsa-65") {
    6 * 1024
} else if cfg!(feature = "ml-dsa-44") {
    5 * 1024
} else {
    1024
};
const INITIAL_CRYPTO_SEND: usize = {
    let client = crate::tls::CLIENT_HELLO_BUF;
    let server = crate::tls::HELLO_RETRY_BUF + crate::tls::SERVER_HELLO_BUF;
    let largest = if client > server { client } else { server };
    largest.div_ceil(1024) * 1024
};
const CRYPTO_SEND: usize = if AUTH_CRYPTO_SEND > INITIAL_CRYPTO_SEND {
    AUTH_CRYPTO_SEND
} else {
    INITIAL_CRYPTO_SEND
};
const _: () = assert!(CRYPTO_SEND >= crate::tls::AUTH_FLIGHT_BUF);
const _: () = assert!(
    CRYPTO_SEND >= crate::tls::CLIENT_HELLO_BUF
        && CRYPTO_SEND >= crate::tls::HELLO_RETRY_BUF + crate::tls::SERVER_HELLO_BUF
);
// Even a single-group endpoint must be able to receive a peer's ClientHello
// containing every supported group plus additional unsupported groups.
const CRYPTO_RECV: usize = if CRYPTO_SEND > 8 * 1024 {
    CRYPTO_SEND
} else {
    8 * 1024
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
const LOCAL_TP_CAPACITY: usize = 128;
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

// Indices of the three packet number spaces (RFC 9000 §12.3).
const INITIAL: usize = 0;
const HANDSHAKE: usize = 1;
const APP: usize = 2;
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
fn valid_scalar(secret: &mut [u8; 32], rng: &mut impl FnMut(&mut [u8])) -> bool {
    // Local bound on scalar generation attempts with a possibly faulty RNG.
    for _ in 0..16 {
        if p256::SecretKey::from_slice(secret).is_ok() {
            return true;
        }
        rng(secret);
    }
    secret.zeroize();
    false
}

#[cfg(not(feature = "secp256r1"))]
fn valid_scalar(_: &mut [u8; 32], _: &mut impl FnMut(&mut [u8])) -> bool {
    true
}

fn level_of(i: usize) -> Level {
    match i {
        INITIAL => Level::Initial,
        HANDSHAKE => Level::Handshake,
        _ => Level::OneRtt,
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
    /// The connection ended. No further events follow.
    Closed(CloseReason),
}

enum PacketError {
    Drop,
    Fatal(TransportError),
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

struct Stream<const B: usize, const M: usize> {
    active: bool,
    id: u64,
    has_send: bool,
    has_recv: bool,
    send: SendBuf<B, M>,
    recv: RecvBuf<B, M>,
    /// Peer's MAX_STREAM_DATA for our sending.
    peer_max: u64,
    /// Our advertised MAX_STREAM_DATA.
    local_max: u64,
    msd_pending: bool,
    reset: Pending,
    reset_code: u64,
    reset_final: u64,
    stop: Pending,
    stop_code: u64,
    peer_reset: Option<u64>,
    peer_reset_read: bool,
    fin_read: bool,
    peer_stop: Option<u64>,
    want_writable: bool,
    finished_reported: bool,
    ev_opened: bool,
    ev_readable: bool,
    ev_writable: bool,
    ev_finished: bool,
    ev_reset: bool,
    ev_stop: bool,
}

impl<const B: usize, const M: usize> Stream<B, M> {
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
        reset: Pending::None,
        reset_code: 0,
        reset_final: 0,
        stop: Pending::None,
        stop_code: 0,
        peer_reset: None,
        peer_reset_read: false,
        fin_read: false,
        peer_stop: None,
        want_writable: false,
        finished_reported: false,
        ev_opened: false,
        ev_readable: false,
        ev_writable: false,
        ev_finished: false,
        ev_reset: false,
        ev_stop: false,
    };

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
        self.reset = Pending::None;
        self.stop = Pending::None;
        self.peer_reset = None;
        self.peer_reset_read = false;
        self.fin_read = false;
        self.peer_stop = None;
        self.want_writable = false;
        self.finished_reported = false;
        self.ev_opened = false;
        self.ev_readable = false;
        self.ev_writable = false;
        self.ev_finished = false;
        self.ev_reset = false;
        self.ev_stop = false;
    }

    fn send_done(&self) -> bool {
        !self.has_send
            || self.reset == Pending::Acked
            || (self.reset == Pending::None && self.send.fin && self.send.all_acked())
    }
    fn recv_done(&self) -> bool {
        !self.has_recv
            || self.peer_reset_read
            || (self.peer_reset.is_none() && self.fin_read)
            || (self.stop != Pending::None
                && (self.peer_reset.is_some() || self.recv.fin_size.is_some()))
    }
    fn can_send_data(&self) -> bool {
        self.has_send && self.reset == Pending::None && self.peer_stop.is_none()
    }
    fn has_pending_events(&self) -> bool {
        self.ev_opened
            || self.ev_readable
            || self.ev_writable
            || self.ev_finished
            || self.ev_reset
            || self.ev_stop
    }
}

struct Sink<'b> {
    bufs: &'b mut [SendBuf<CRYPTO_SEND, { CRYPTO_SEND.div_ceil(8) }>; 2],
}

impl HandshakeSink for Sink<'_> {
    fn write(&mut self, level: Level, data: &[u8]) -> Result<(), TransportError> {
        let b = match level {
            Level::Initial => &mut self.bufs[0],
            Level::Handshake => &mut self.bufs[1],
            Level::OneRtt => return Err(TransportError::internal("no 1-RTT handshake data")),
        };
        if b.write(data) != data.len() {
            return Err(TransportError::new(
                code::CRYPTO_BUFFER_EXCEEDED,
                "crypto send buffer full",
            ));
        }
        Ok(())
    }
}

/// Statistics snapshot.
#[derive(Clone, Copy, Debug, Default)]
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
}

/// A QUIC connection.
///
/// * `S`: number of concurrently open streams (stream slots), max 32.
/// * `B`: per-stream send buffer and receive window, in bytes (minimum 64).
/// * `P`: total sent-packet tracking slots, including 16 reserved for PTO;
///   at least 20 total (4 normal) are required. Default 48 (32 normal).
/// * `M`: bytes per bitmap; use `{ bitmap_bytes(B) }` with a concrete B.
///   Defaults to 256, enough for buffers up to 2048 bytes. See the README
///   for choosing capacities based on bandwidth-delay product.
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
    const M: usize = 256,
> {
    cfg: Option<&'a Config<'a>>,
    version: Version,
    state: State,
    is_client: bool,
    tls: Tls,
    #[cfg(not(feature = "alloc"))]
    local_tp: Vec<u8, LOCAL_TP_CAPACITY, u8>,
    #[cfg(feature = "alloc")]
    local_tp: Vec<u8>,

    scid: ConnectionId,
    dcid: ConnectionId,
    odcid: ConnectionId,
    peer_initial_scid: ConnectionId,
    retry_scid: Option<ConnectionId>,
    /// Server: the client's DCID before any Retry, echoed in the
    /// original_destination_connection_id transport parameter.
    tp_odcid: ConnectionId,
    got_server_packet: bool,
    // Initial AEAD succeeded; independent of frame/TLS processing.
    initial_integrity_verified: bool,
    #[cfg(not(feature = "alloc"))]
    token: Vec<u8, MAX_TOKEN, u16>,
    #[cfg(feature = "alloc")]
    token: Vec<u8>,
    peer_reset_token: Option<[u8; RESET_TOKEN_LEN]>,
    /// Spare peer connection ID (sequence, cid, reset token).
    spare_cid: Option<(u64, ConnectionId, [u8; RESET_TOKEN_LEN])>,
    dcid_seq: u64,
    #[cfg(not(feature = "alloc"))]
    retire_queue: Deque<u64, RETIRE_LIMIT>,
    #[cfg(feature = "alloc")]
    retire_queue: VecDeque<u64>,
    /// Retirements queued or in flight and not yet acknowledged. Bounded by
    /// `RETIRE_LIMIT`, so a requeue after loss always finds a free slot.
    retire_outstanding: u8,
    /// Largest Retire Prior To received (RFC 9000 §19.15).
    max_retire_prior_to: u64,
    retired_peer_cids: crate::ranges::RangeSet<8>,

    spaces: [Space; 3],
    keys: [Option<LevelKeys>; 2],
    app: Option<AppKeys>,
    handshake_confirmed: bool,
    handshake_done_state: Pending,
    peer_validated_us: bool,
    address_validated: bool,
    sent_handshake_packet: bool,

    crypto_send: [SendBuf<CRYPTO_SEND, { CRYPTO_SEND.div_ceil(8) }>; 2],
    crypto_rx: CryptoRecv<CRYPTO_RECV, { CRYPTO_RECV.div_ceil(8) }>,
    // Consumed offsets for each independent CRYPTO stream. The receive
    // buffer is reset and reused when TLS advances to the next level.
    crypto_rx_off: [u64; 3],

    streams: [Stream<B, M>; S],
    // Bounded FIFO history for delayed frames on recently closed streams.
    closed_final_sizes: [Option<(u64, u64)>; S],
    closed_final_next: usize,
    rr: usize,
    next_local: [u64; 2],
    peer_max_streams: [u64; 2],
    remote_opened: [u64; 2],
    local_max_remote: [u64; 2],
    max_streams_pending: [bool; 2],

    peer_max_data: u64,
    data_sent: u64,
    local_max_data: u64,
    data_recvd: u64,
    data_consumed: u64,
    max_data_pending: bool,

    rtt: Rtt,
    cc: NewReno,
    pto_count: u32,
    pacing_at: Option<Instant>,
    pacing_credit: u8,
    keepalive_pending: bool,
    pto_anchor: Instant,
    sent: [SentPacket; P],
    peer_max_ack_delay_us: u64,
    peer_ack_delay_exponent: u64,

    idle_timeout_us: u64,
    idle_deadline: Option<Instant>,
    handshake_deadline: Option<Instant>,
    // ACKed send times (and untracked send times treated conservatively as
    // potentially ACKed). A floor marks history that can no longer be proved.
    #[cfg(not(feature = "alloc"))]
    ack_history: Vec<Instant, P, usize>,
    #[cfg(feature = "alloc")]
    ack_history: Vec<Instant>,
    ack_history_floor: Option<Instant>,
    first_rtt_sample_at: Option<Instant>,
    failed_auth: u64,
    ack_eliciting_since_rx: bool,
    last_ack_eliciting_tx: Instant,
    close_deadline: Instant,
    close_err: Option<(bool, u64, u64, Option<&'static str>)>,
    close_send: bool,
    close_reason: Option<CloseReason>,
    closed_reported: bool,
    connected_event: bool,
    confirmed_event: bool,

    bytes_rx: u64,
    bytes_tx: u64,
    path_response: Option<[u8; frame::PATH_DATA_LEN]>,
    path_secret: [u8; 32],
    path_nonce: u64,
    active_path: PathId,
    rx_path: PathId,
    rx_dcid: ConnectionId,
    rx_datagram_len: usize,
    active_rx_cid: ConnectionId,
    largest_non_probing: Option<u64>,
    candidate: Option<CandidatePath>,
    peer_disable_migration: bool,
    migration_ping: bool,
    local_ids: [Option<LocalCid>; 2],
    next_local_cid: u64,
    stats: Stats,
}

impl<'a, const S: usize, const B: usize, const P: usize, const M: usize> Drop
    for Connection<'a, S, B, P, M>
{
    fn drop(&mut self) {
        self.path_secret.zeroize();
    }
}

impl<'a, const S: usize, const B: usize, const P: usize, const M: usize> Default
    for Connection<'a, S, B, P, M>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<'a, const S: usize, const B: usize, const P: usize, const M: usize>
    Connection<'a, S, B, P, M>
{
    /// An idle connection. `const`, so it can be initialized in static storage.
    pub const fn new() -> Self {
        assert!(S <= 32 && S > 0, "1..=32 stream slots supported");
        assert!(B >= 64, "stream buffer too small");
        assert!(M >= B.div_ceil(8), "M must be at least bitmap_bytes(B)");
        assert!(
            P >= PTO_RESERVE + 4,
            "need at least 4 normal sent-packet slots plus 16 PTO slots"
        );
        Self {
            cfg: None,
            version: Version::V1,
            state: State::Idle,
            is_client: false,
            tls: Tls::EMPTY,
            local_tp: Vec::new(),
            scid: ConnectionId::EMPTY,
            dcid: ConnectionId::EMPTY,
            odcid: ConnectionId::EMPTY,
            peer_initial_scid: ConnectionId::EMPTY,
            retry_scid: None,
            tp_odcid: ConnectionId::EMPTY,
            got_server_packet: false,
            initial_integrity_verified: false,
            token: Vec::new(),
            peer_reset_token: None,
            spare_cid: None,
            dcid_seq: 0,
            #[cfg(not(feature = "alloc"))]
            retire_queue: Deque::new(),
            #[cfg(feature = "alloc")]
            retire_queue: VecDeque::new(),
            retire_outstanding: 0,
            max_retire_prior_to: 0,
            retired_peer_cids: crate::ranges::RangeSet::new(),
            spaces: [Space::NEW, Space::NEW, Space::NEW],
            keys: [None, None],
            app: None,
            handshake_confirmed: false,
            handshake_done_state: Pending::None,
            peer_validated_us: false,
            address_validated: false,
            sent_handshake_packet: false,
            crypto_send: [SendBuf::new(), SendBuf::new()],
            crypto_rx: CryptoRecv::new(),
            crypto_rx_off: [0; 3],
            streams: [const { Stream::NEW }; S],
            closed_final_sizes: [None; S],
            closed_final_next: 0,
            rr: 0,
            next_local: [0; 2],
            peer_max_streams: [0; 2],
            remote_opened: [0; 2],
            local_max_remote: [0; 2],
            max_streams_pending: [false; 2],
            peer_max_data: 0,
            data_sent: 0,
            local_max_data: 0,
            data_recvd: 0,
            data_consumed: 0,
            max_data_pending: false,
            rtt: Rtt::new(0),
            cc: NewReno::IDLE,
            pto_count: 0,
            pacing_at: None,
            pacing_credit: PACING_BURST,
            keepalive_pending: false,
            pto_anchor: Instant(0),
            sent: [const { SentPacket::EMPTY }; P],
            peer_max_ack_delay_us: 0,
            peer_ack_delay_exponent: 0,
            idle_timeout_us: 0,
            idle_deadline: None,
            handshake_deadline: None,
            ack_history: Vec::new(),
            ack_history_floor: None,
            first_rtt_sample_at: None,
            failed_auth: 0,
            ack_eliciting_since_rx: false,
            last_ack_eliciting_tx: Instant(0),
            close_deadline: Instant(0),
            close_err: None,
            close_send: false,
            close_reason: None,
            closed_reported: false,
            connected_event: false,
            confirmed_event: false,
            bytes_rx: 0,
            bytes_tx: 0,
            path_response: None,
            path_secret: [0; 32],
            path_nonce: 0,
            active_path: PathId::INITIAL,
            rx_path: PathId::INITIAL,
            rx_dcid: ConnectionId::EMPTY,
            rx_datagram_len: 0,
            active_rx_cid: ConnectionId::EMPTY,
            largest_non_probing: None,
            candidate: None,
            peer_disable_migration: false,
            migration_ping: false,
            local_ids: [None; 2],
            next_local_cid: 1,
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
            },
        }
    }

    /// Heap-allocate an idle connection. Intermediate stack usage depends on
    /// the compiler and optimization level; measure it on the target.
    #[cfg(feature = "alloc")]
    pub fn new_boxed() -> alloc::boxed::Box<Self> {
        let mut b = alloc::boxed::Box::<Self>::new_uninit();
        b.write(Self::new());
        // SAFETY: initialised by the write above.
        unsafe { b.assume_init() }
    }

    fn clear_secrets(&mut self) {
        self.keys = [None, None];
        // AppKeys::drop zeroizes all key material.
        self.app = None;
        self.tls.clear_secrets();
        self.path_secret.zeroize();
        self.candidate = None;
    }

    fn cfg(&self) -> &'a Config<'a> {
        self.cfg.expect("connection not started")
    }

    fn reinit(&mut self, cfg: &'a Config<'a>, is_client: bool, now: Instant) -> Result<(), Error> {
        if cfg.alpn.is_empty() {
            return Err(Error::InvalidConfig("at least one ALPN protocol required"));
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
        if matches!(cfg.peer_auth, PeerAuth::Pinned(keys) if keys.is_empty())
            || (is_client && matches!(cfg.peer_auth, PeerAuth::None))
            || (!is_client && matches!(cfg.peer_auth, PeerAuth::InsecureAcceptAnyServer))
        {
            return Err(Error::InvalidConfig("invalid peer authentication policy"));
        }
        self.clear_secrets();
        self.handshake_deadline = Some(now.add_us(cfg.handshake_timeout_ms.saturating_mul(1000)));
        self.ack_history.clear();
        self.ack_history_floor = None;
        self.first_rtt_sample_at = None;
        self.failed_auth = 0;
        // Reset in place (avoids a large temporary on the stack).
        self.cfg = Some(cfg);
        self.state = State::Handshake;
        self.is_client = is_client;
        self.retry_scid = None;
        self.tp_odcid = ConnectionId::EMPTY;
        self.got_server_packet = false;
        self.initial_integrity_verified = false;
        self.token.clear();
        self.peer_reset_token = None;
        self.spare_cid = None;
        self.dcid_seq = 0;
        self.retire_queue.clear();
        self.retire_outstanding = 0;
        self.max_retire_prior_to = 0;
        self.retired_peer_cids.clear();
        self.spaces = [Space::NEW, Space::NEW, Space::NEW];
        self.handshake_confirmed = false;
        self.handshake_done_state = Pending::None;
        self.peer_validated_us = !is_client;
        self.address_validated = is_client;
        self.sent_handshake_packet = false;
        for b in &mut self.crypto_send {
            b.reset();
        }
        self.crypto_rx.reset(0);
        self.crypto_rx_off = [0; 3];
        for s in &mut self.streams {
            s.active = false;
        }
        self.closed_final_sizes = [None; S];
        self.closed_final_next = 0;
        self.rr = 0;
        self.next_local = [0; 2];
        self.peer_max_streams = [0; 2];
        self.remote_opened = [0; 2];
        let bidi = cfg.max_remote_bidi_streams.min(S as u64);
        let uni = cfg.max_remote_uni_streams.min(S as u64 - bidi);
        self.local_max_remote = [bidi, uni];
        self.max_streams_pending = [false; 2];
        self.peer_max_data = 0;
        self.data_sent = 0;
        self.local_max_data = (S * B) as u64;
        self.data_recvd = 0;
        self.data_consumed = 0;
        self.max_data_pending = false;
        self.rtt = Rtt::new(cfg.initial_rtt_ms * 1000);
        self.cc = NewReno::new();
        self.pto_count = 0;
        self.pacing_at = None;
        self.pacing_credit = PACING_BURST;
        self.keepalive_pending = false;
        self.pto_anchor = now;
        self.sent.fill(SentPacket::EMPTY);
        self.peer_max_ack_delay_us = MAX_ACK_DELAY_US;
        self.peer_ack_delay_exponent = DEFAULT_ACK_DELAY_EXPONENT;
        self.idle_timeout_us = cfg.idle_timeout_ms * 1000;
        self.idle_deadline = if self.idle_timeout_us > 0 {
            Some(now.add_us(self.idle_timeout_us))
        } else {
            None
        };
        self.ack_eliciting_since_rx = false;
        self.last_ack_eliciting_tx = now;
        self.close_err = None;
        self.close_send = false;
        self.close_reason = None;
        self.closed_reported = false;
        self.connected_event = false;
        self.confirmed_event = false;
        self.bytes_rx = 0;
        self.bytes_tx = 0;
        self.path_response = None;
        self.path_nonce = 0;
        self.active_path = PathId::INITIAL;
        self.rx_path = PathId::INITIAL;
        self.rx_dcid = ConnectionId::EMPTY;
        self.rx_datagram_len = 0;
        self.active_rx_cid = ConnectionId::EMPTY;
        self.largest_non_probing = None;
        self.candidate = None;
        self.peer_disable_migration = false;
        self.migration_ping = false;
        self.local_ids = [None; 2];
        self.next_local_cid = 1;
        self.stats = Stats::default();
        Ok(())
    }

    fn encode_local_tp(&mut self) {
        let mut p = TransportParams::DEFAULT;
        if !self.is_client {
            p.original_dcid = Some(self.tp_odcid);
            p.retry_scid = self.retry_scid;
        }
        p.max_idle_timeout = self.cfg().idle_timeout_ms;
        p.max_udp_payload_size = self.cfg().max_udp_payload_size.max(MIN_INITIAL_SIZE as u64);
        p.initial_max_data = self.local_max_data;
        p.initial_max_stream_data_bidi_local = B as u64;
        p.initial_max_stream_data_bidi_remote = B as u64;
        p.initial_max_stream_data_uni = B as u64;
        p.initial_max_streams_bidi = self.local_max_remote[0];
        p.initial_max_streams_uni = self.local_max_remote[1];
        p.ack_delay_exponent = ACK_DELAY_EXPONENT;
        p.max_ack_delay = MAX_ACK_DELAY_US / 1000;
        p.disable_active_migration = self.is_client || !self.cfg().allow_active_migration;
        p.active_connection_id_limit = MIN_ACTIVE_CID_LIMIT;
        p.initial_scid = Some(self.scid);
        p.version_information = Some(VersionInformation::local(self.version, self.is_client));
        #[cfg(not(feature = "alloc"))]
        self.local_tp
            .resize(LOCAL_TP_CAPACITY, 0)
            .expect("transport params capacity");
        #[cfg(feature = "alloc")]
        self.local_tp.resize(LOCAL_TP_CAPACITY, 0);
        let mut w = Writer::new(self.local_tp.as_mut_slice());
        p.encode(&mut w).expect("transport params fit");
        let len = w.len();
        self.local_tp.truncate(len);
    }

    fn install_initial_keys(&mut self, dcid: &[u8]) {
        let (mut c, mut s) = crypto::initial_secrets_for_version(self.version, dcid);
        let (mut rx, mut tx) = if self.is_client { (s, c) } else { (c, s) };
        self.keys[INITIAL] = Some(LevelKeys {
            rx: DirectionalKeys::from_secret_for_version(self.version, &rx),
            tx: DirectionalKeys::from_secret_for_version(self.version, &tx),
        });
        c.zeroize();
        s.zeroize();
        rx.zeroize();
        tx.zeroize();
    }

    /// Start a client connection using `cfg.version`. `rng` must fill buffers
    /// with cryptographically secure random bytes. No automatic version
    /// fallback or mid-handshake switching is performed.
    pub fn connect(
        &mut self,
        cfg: &'a Config<'a>,
        now: Instant,
        mut rng: impl FnMut(&mut [u8]),
    ) -> Result<(), Error> {
        self.reinit(cfg, true, now)?;
        self.version = cfg.version;
        let mut r = [0u8; 32 + 32 + 2 * LOCAL_CID_LEN];
        rng(&mut r);
        self.scid = ConnectionId::new(&r[64..64 + LOCAL_CID_LEN]).unwrap();
        self.dcid = ConnectionId::new(&r[64 + LOCAL_CID_LEN..]).unwrap();
        self.odcid = self.dcid;
        self.init_path_secret(&mut rng);
        let odcid = self.odcid;
        self.install_initial_keys(odcid.as_slice());
        self.encode_local_tp();
        let mut random = [0u8; 32];
        random.copy_from_slice(&r[..32]);
        let mut x = [0u8; 32];
        x.copy_from_slice(&r[32..64]);
        r.zeroize();
        if !valid_scalar(&mut x, &mut rng) {
            self.clear_secrets();
            self.state = State::Closed;
            return Err(Error::InvalidConfig("RNG failed to provide a valid scalar"));
        }

        let mut sink = Sink {
            bufs: &mut self.crypto_send,
        };
        let res = self
            .tls
            .start_client(cfg, random, x, self.local_tp.as_slice(), &mut sink);
        x.zeroize();
        if let Err(e) = res {
            self.clear_secrets();
            self.state = State::Closed;
            return Err(Error::InvalidConfig(e.reason));
        }
        Ok(())
    }

    /// Accept a server connection from the first datagram of a client
    /// (which must contain an Initial packet). The datagram is processed.
    /// A validly protected Initial that triggers a local protocol/TLS error
    /// returns `Ok(())` in the closing state so `poll_transmit` can send
    /// CONNECTION_CLOSE. `Ok(())` does not mean the handshake succeeded.
    pub fn accept(
        &mut self,
        cfg: &'a Config<'a>,
        now: Instant,
        datagram: &mut [u8],
        rng: impl FnMut(&mut [u8]),
    ) -> Result<(), Error> {
        self.accept_inner(cfg, now, datagram, None, rng)
    }

    /// Like [`accept`](Self::accept), for a client Initial that carries a valid
    /// Retry token you issued (see [`crate::endpoint::RetryTokens`]).
    ///
    /// `original_dcid` is the Destination Connection ID of the client's first
    /// Initial (before the Retry); the datagram's DCID must be the Source
    /// Connection ID of your Retry. The caller vouches that the token binds
    /// both to the client's address, so the address counts as validated and
    /// the anti-amplification limit no longer applies (RFC 9000 §8.1.2).
    pub fn accept_retried(
        &mut self,
        cfg: &'a Config<'a>,
        now: Instant,
        datagram: &mut [u8],
        original_dcid: ConnectionId,
        rng: impl FnMut(&mut [u8]),
    ) -> Result<(), Error> {
        if original_dcid.len() < MIN_INITIAL_DCID_LEN {
            return Err(Error::InvalidState);
        }
        self.accept_inner(cfg, now, datagram, Some(original_dcid), rng)
    }

    fn accept_inner(
        &mut self,
        cfg: &'a Config<'a>,
        now: Instant,
        datagram: &mut [u8],
        retried_from: Option<ConnectionId>,
        mut rng: impl FnMut(&mut [u8]),
    ) -> Result<(), Error> {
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
            let version = Version::from_wire(version).ok_or(Error::InvalidState)?;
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
        let mut r = [0u8; 64 + LOCAL_CID_LEN];
        rng(&mut r);
        self.scid = ConnectionId::new(&r[64..]).unwrap();
        self.odcid = dcid;
        self.dcid = scid;
        self.peer_initial_scid = scid;
        self.init_path_secret(&mut rng);
        match retried_from {
            Some(orig) => {
                self.tp_odcid = orig;
                self.retry_scid = Some(dcid);
                self.address_validated = true;
            }
            None => self.tp_odcid = dcid,
        }
        self.install_initial_keys(dcid.as_slice());
        self.encode_local_tp();
        let mut random = [0u8; 32];
        random.copy_from_slice(&r[..32]);
        let mut x = [0u8; 32];
        x.copy_from_slice(&r[32..64]);
        r.zeroize();
        if !valid_scalar(&mut x, &mut rng) {
            self.clear_secrets();
            self.state = State::Closed;
            return Err(Error::InvalidConfig("RNG failed to provide a valid scalar"));
        }
        self.tls.start_server(random, x);
        x.zeroize();
        self.handle_datagram(now, datagram);
        // Reject undecryptable Initials, but retain local fatal errors long
        // enough to send their protected CONNECTION_CLOSE. largest_rx is
        // only updated after successful frame processing, so cannot serve
        // as an integrity indicator. Initial integrity is not address validation.
        match (self.initial_integrity_verified, self.state) {
            (true, State::Handshake | State::Established | State::Closing) => Ok(()),
            _ => {
                self.clear_secrets();
                self.state = State::Closed;
                Err(Error::InvalidState)
            }
        }
    }

    // ---------------------------------------------------------------------
    // Public queries

    /// The selected wire version (v1 for a newly constructed idle connection).
    pub fn version(&self) -> Version {
        self.version
    }

    pub fn is_established(&self) -> bool {
        self.state == State::Established
    }
    pub fn is_handshake_confirmed(&self) -> bool {
        self.handshake_confirmed
    }
    /// True once the connection is fully closed (no more datagrams to send).
    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed | State::Idle)
    }
    pub fn is_client(&self) -> bool {
        self.is_client
    }
    pub fn close_reason(&self) -> Option<CloseReason> {
        self.close_reason
    }
    /// SHA-256 of the peer's authenticated DER SubjectPublicKeyInfo (the
    /// value [`PeerAuth::Pinned`] lists), only after successful TLS and
    /// transport-parameter validation. InsecureAcceptAnyServer proves
    /// possession of a key but does not establish a trusted identity.
    pub fn peer_spki_sha256(&self) -> Option<&[u8; 32]> {
        if self.handshake_deadline.is_none() {
            self.tls.peer_spki_sha256()
        } else {
            None
        }
    }
    /// Negotiated ALPN protocol.
    pub fn alpn(&self) -> &[u8] {
        self.tls.alpn()
    }
    /// Connection IDs under which datagrams for this connection may arrive.
    /// Includes the two issued IDs and the server's original DCID (for
    /// routing late Initials to the existing connection rather than accepting again).
    /// Empty entries are unused; prefer `accepts_local_cid` for routing.
    pub fn local_cids(&self) -> [ConnectionId; 3] {
        [
            self.local_ids[0].map_or(ConnectionId::EMPTY, |c| c.cid),
            self.local_ids[1].map_or(ConnectionId::EMPTY, |c| c.cid),
            if !self.is_client {
                self.odcid
            } else {
                ConnectionId::EMPTY
            },
        ]
    }

    pub fn accepts_local_cid(&self, cid: &ConnectionId) -> bool {
        !cid.is_empty() && self.local_cids().contains(cid)
    }

    /// The path currently used for ordinary traffic.
    pub fn active_path(&self) -> PathId {
        self.active_path
    }

    /// A path undergoing validation, if any.
    pub fn candidate_path(&self) -> Option<PathId> {
        self.candidate.map(|p| p.id)
    }

    /// Whether a client can initiate migration using a fresh peer-issued CID.
    pub fn can_migrate(&self) -> bool {
        self.is_client
            && self.state == State::Established
            && self.handshake_confirmed
            && !self.peer_disable_migration
            && self.spare_cid.is_some()
            && self.candidate.is_none()
            && (self.retire_outstanding as usize) < RETIRE_LIMIT
    }

    /// Switch a confirmed client to a new local network path (same server).
    /// The caller must route `poll_transmit_on_path` by its returned path ID
    /// and supply the actual ingress path to `handle_datagram_on_path`.
    /// The new path ID must be distinct from the current one. The peer must
    /// permit active migration and have provided an unused connection ID.
    /// This is a break-before-make switch; no socket is opened by this crate.
    pub fn migrate(&mut self, now: Instant, path: PathId) -> Result<(), Error> {
        if path == self.active_path || !self.can_migrate() {
            return Err(Error::InvalidState);
        }
        self.switch_to_spare().map_err(|_| Error::InvalidState)?;
        self.active_path = path;
        self.rx_path = path;
        self.path_response = None;
        self.reset_path_recovery(now);
        self.migration_ping = true;
        self.candidate = Some(CandidatePath::new(
            path,
            true,
            self.active_rx_cid,
            false,
            now,
            self.path_interval(),
        ));
        Ok(())
    }

    fn init_path_secret(&mut self, rng: &mut impl FnMut(&mut [u8])) {
        rng(&mut self.path_secret);
        self.active_rx_cid = self.scid;
        self.local_ids[0] = Some(LocalCid {
            seq: 0,
            cid: self.scid,
            token: [0; RESET_TOKEN_LEN],
            pending: Pending::Acked,
        });
    }

    fn issue_local_cid(&mut self) {
        let Some(slot) = self.local_ids.iter().position(Option::is_none) else {
            return;
        };
        if self.next_local_cid > crate::codec::VARINT_MAX {
            return;
        }
        let seq = self.next_local_cid;
        let mut bytes = [0u8; LOCAL_CID_LEN + RESET_TOKEN_LEN];
        crypto::hkdf_expand_label(
            &self.path_secret,
            b"quic local cid",
            &seq.to_be_bytes(),
            &mut bytes,
        );
        let cid = ConnectionId::new(&bytes[..LOCAL_CID_LEN]).unwrap();
        let mut token = [0; RESET_TOKEN_LEN];
        token.copy_from_slice(&bytes[LOCAL_CID_LEN..]);
        // Never introduce ambiguous routing within this connection.
        if cid == self.scid
            || cid == self.odcid
            || self.local_ids.iter().flatten().any(|c| c.cid == cid)
        {
            bytes.zeroize();
            return;
        }
        self.next_local_cid += 1;
        self.local_ids[slot] = Some(LocalCid {
            seq,
            cid,
            token,
            pending: Pending::Pending,
        });
        bytes.zeroize();
    }

    fn on_retire_local_cid(&mut self, seq: u64) -> Result<(), TransportError> {
        if seq >= self.next_local_cid {
            return Err(TransportError::proto("retiring unknown connection id"));
        }
        if let Some(i) = self
            .local_ids
            .iter()
            .position(|c| c.is_some_and(|c| c.seq == seq))
        {
            if self.local_ids[i].is_some_and(|c| c.cid == self.rx_dcid) {
                return Err(TransportError::proto(
                    "retiring packet destination connection id",
                ));
            }
            self.local_ids[i] = None;
            if self.handshake_confirmed {
                self.issue_local_cid();
            }
        }
        Ok(())
    }

    fn path_interval(&self) -> u64 {
        self.pto_duration()
            .max(
                self.cfg()
                    .initial_rtt_ms
                    // Initial PTO estimate: initial RTT + 4 * (initial RTT / 2), in µs.
                    .saturating_mul(3000)
                    .saturating_add(self.peer_max_ack_delay_us),
            )
            .max(recovery::GRANULARITY_US)
    }

    fn reset_path_recovery(&mut self, now: Instant) {
        // Preserve streams and packet number spaces, but requeue old-path data
        // and discard old-path RTT/congestion history.
        for i in 0..P {
            if self.sent[i].used {
                self.on_packet_lost(i);
            }
        }
        self.cc = NewReno::new();
        self.pacing_at = None;
        self.pacing_credit = PACING_BURST;
        self.keepalive_pending = false;
        self.rtt = Rtt::new(self.cfg().initial_rtt_ms * 1000);
        self.pto_count = 0;
        self.pto_anchor = now;
        self.ack_history.clear();
        self.ack_history_floor = None;
        self.first_rtt_sample_at = None;
        for s in &mut self.spaces {
            s.loss_time = None;
            s.probes = 0;
            s.last_ack_eliciting_tx = now;
        }
        self.last_ack_eliciting_tx = now;
        self.reset_idle(now);
    }
    pub fn stats(&self) -> Stats {
        let mut s = self.stats;
        s.smoothed_rtt_us = self.rtt.smoothed;
        s.min_rtt_us = self.rtt.min;
        s.cwnd = self.cc.window;
        s.bytes_in_flight = self.cc.in_flight;
        s
    }

    // ---------------------------------------------------------------------
    // Receive path

    /// Process a received UDP datagram. The buffer is decrypted in place.
    pub fn handle_datagram(&mut self, now: Instant, buf: &mut [u8]) {
        self.handle_datagram_on_path(now, self.active_path, buf);
    }

    /// Process a datagram from an application-defined network path. Path IDs
    /// must uniquely identify the local/remote socket-address pair for the
    /// lifetime of a validation attempt. The initial path is `PathId::INITIAL`.
    /// A server can learn a new client path only from authenticated 1-RTT.
    pub fn handle_datagram_on_path(&mut self, now: Instant, path: PathId, buf: &mut [u8]) {
        self.handle_datagram_on_path_checked(now, path, buf);
    }

    // Return true for a processed packet (including an authenticated fatal
    // error or a recognized reset). Routing may try other reset tokens only
    // when ordinary packet processing did not succeed.
    pub(crate) fn handle_datagram_on_path_checked(
        &mut self,
        now: Instant,
        path: PathId,
        buf: &mut [u8],
    ) -> bool {
        if self.candidate.is_some_and(|p| now >= p.expires) {
            self.abandon_candidate(now);
        }
        if path != self.active_path
            && (self.is_client
                || !self.handshake_confirmed
                || self.state != State::Established
                || buf.first().is_none_or(|b| b & packet::LONG_HEADER_BIT != 0)
                || self.candidate.is_some_and(|p| p.id != path))
        {
            return false;
        }
        self.rx_path = path;
        self.rx_datagram_len = buf.len();
        let processed = self.receive_datagram(now, buf);
        self.rx_path = self.active_path;
        processed
    }

    fn receive_datagram(&mut self, now: Instant, buf: &mut [u8]) -> bool {
        if matches!(self.state, State::Idle | State::Closed | State::Draining) {
            return false;
        }
        if buf.len() as u64
            > self
                .cfg()
                .max_udp_payload_size
                .clamp(MIN_INITIAL_SIZE as u64, MAX_UDP_PAYLOAD_SIZE)
        {
            return false;
        }
        if self.rx_path == self.active_path {
            self.bytes_rx = self.bytes_rx.saturating_add(buf.len() as u64);
        }
        let total = buf.len();
        let mut off = 0;
        let mut any_ok = false;
        while off < total {
            let (form, dcid, scid, token_empty, pn_offset, plen, raw_off) = {
                let h = match packet::parse_header(&buf[off..], LOCAL_CID_LEN) {
                    Ok(h) => h,
                    Err(_) => break,
                };
                // offset (from packet start) of the payload for VN/Retry
                let raw_off = 1 + 4 + 1 + h.dcid.len() + 1 + h.scid.len();
                (
                    h.form,
                    ConnectionId::new(h.dcid).unwrap_or_default(),
                    ConnectionId::new(h.scid).unwrap_or_default(),
                    h.token.is_empty(),
                    h.pn_offset,
                    h.len,
                    raw_off,
                )
            };
            let pkt = &mut buf[off..off + plen];
            off += plen;
            let res = match form {
                HeaderForm::VersionNegotiation => {
                    self.on_version_negotiation(dcid, scid, &pkt[raw_off..])
                }
                HeaderForm::UnsupportedVersion { .. } => Err(PacketError::Drop),
                HeaderForm::Long { version, .. } if version != self.version.wire() => {
                    Err(PacketError::Drop)
                }
                HeaderForm::Long {
                    ty: LongType::Retry,
                    ..
                } => self.on_retry(dcid, scid, pkt, raw_off),
                HeaderForm::Long {
                    ty: LongType::ZeroRtt,
                    ..
                } => Err(PacketError::Drop),
                // RFC 9000 §14.1: a server MUST discard Initial packets in
                // datagrams smaller than 1200 bytes.
                HeaderForm::Long {
                    ty: LongType::Initial,
                    ..
                } if !self.is_client && total < MIN_INITIAL_SIZE => Err(PacketError::Drop),
                _ => self.on_protected(now, form, dcid, scid, token_empty, pn_offset, pkt),
            };
            match res {
                Ok(()) => any_ok = true,
                Err(PacketError::Drop) => {}
                Err(PacketError::Fatal(e)) => {
                    self.fail(now, e);
                    return true;
                }
            }
            if matches!(self.state, State::Closed | State::Draining) {
                return any_ok;
            }
        }
        any_ok || self.try_stateless_reset(now, self.rx_path, buf)
    }

    /// Only call after ordinary packet processing failed or no CID routed it.
    pub(crate) fn try_stateless_reset(&mut self, now: Instant, path: PathId, buf: &[u8]) -> bool {
        if matches!(self.state, State::Idle | State::Closed | State::Draining)
            || buf.len() < MIN_STATELESS_RESET_LEN
            || buf[0] & 0xc0 != 0x40
            || buf.len() as u64
                > self
                    .cfg()
                    .max_udp_payload_size
                    .clamp(MIN_INITIAL_SIZE as u64, MAX_UDP_PAYLOAD_SIZE)
        {
            return false;
        }
        let token = if path == self.active_path {
            self.peer_reset_token
        } else if let Some(p) = self
            .candidate
            .filter(|p| p.id == path && p.tx > 0 && now < p.expires)
        {
            if let Some(seq) = p.fresh_seq {
                self.spare_cid
                    .filter(|(s, _, _)| *s == seq)
                    .map(|(_, _, t)| t)
            } else if !p.needs_fresh_cid {
                self.peer_reset_token
            } else {
                None
            }
        } else {
            None
        };
        if token.is_some_and(|t| crypto::ct_eq(&buf[buf.len() - RESET_TOKEN_LEN..], &t)) {
            self.enter_draining(now, CloseReason::StatelessReset);
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    pub(crate) fn initial_pacing_for_test(&self) -> Option<Instant> {
        if self.ack_eliciting_pending(INITIAL) {
            self.pacing_at
        } else {
            None
        }
    }

    #[cfg(test)]
    pub(crate) fn retry_scid_for_test(&self) -> Option<ConnectionId> {
        self.retry_scid
    }

    #[cfg(test)]
    pub(crate) fn set_reset_token_for_test(&mut self, token: [u8; RESET_TOKEN_LEN]) {
        self.peer_reset_token = Some(token);
    }

    pub(crate) fn admission_pending(&self) -> bool {
        self.handshake_deadline.is_some() && !self.is_closed()
    }

    pub(crate) fn release_slot_secrets(&mut self) {
        self.clear_secrets();
    }

    fn on_version_negotiation(
        &mut self,
        dcid: ConnectionId,
        scid: ConnectionId,
        list: &[u8],
    ) -> Result<(), PacketError> {
        if !self.is_client || self.got_server_packet || self.retry_scid.is_some() {
            return Err(PacketError::Drop);
        }
        if dcid != self.scid
            || scid != self.odcid
            || list.is_empty()
            || !list.len().is_multiple_of(4)
        {
            return Err(PacketError::Drop);
        }
        if list
            .chunks(4)
            .any(|v| v == self.version.wire().to_be_bytes())
        {
            return Err(PacketError::Drop);
        }
        self.state = State::Closed;
        self.clear_secrets();
        self.close_reason = Some(CloseReason::VersionMismatch);
        Ok(())
    }

    fn on_retry(
        &mut self,
        dcid: ConnectionId,
        scid: ConnectionId,
        pkt: &[u8],
        tok_off: usize,
    ) -> Result<(), PacketError> {
        if !self.is_client
            || self.got_server_packet
            || self.retry_scid.is_some()
            || dcid != self.scid
        {
            return Err(PacketError::Drop);
        }
        if scid == self.odcid || pkt.len() < tok_off + TAG_LEN {
            return Err(PacketError::Drop);
        }
        let body = &pkt[..pkt.len() - TAG_LEN];
        let token = &body[tok_off..];
        // Bound the token before the tag check, so the tag check never sees
        // an input it cannot authenticate.
        if token.is_empty() || token.len() > MAX_TOKEN {
            return Err(PacketError::Drop);
        }
        match crypto::retry_tag_for_version(self.version, self.odcid.as_slice(), body) {
            Some(t) if crypto::ct_eq(&t, &pkt[pkt.len() - TAG_LEN..]) => {}
            _ => return Err(PacketError::Drop),
        }
        self.token.clear();
        #[cfg(not(feature = "alloc"))]
        self.token
            .extend_from_slice(token)
            .map_err(|_| PacketError::Drop)?;
        #[cfg(feature = "alloc")]
        self.token.extend_from_slice(token);
        self.retry_scid = Some(scid);
        self.dcid = scid;
        self.install_initial_keys(scid.as_slice());
        // Reset recovery for the Initial space and resend the ClientHello.
        for p in self.sent.iter_mut().filter(|p| p.used) {
            self.cc.remove(p.size as u64);
            *p = SentPacket::EMPTY;
        }
        self.spaces[INITIAL].loss_time = None;
        self.pacing_at = None;
        self.pacing_credit = PACING_BURST;
        self.pto_count = 0;
        let written = self.crypto_send[0].written();
        self.crypto_send[0].on_lost(0, written, false);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn on_protected(
        &mut self,
        now: Instant,
        form: HeaderForm,
        dcid: ConnectionId,
        scid: ConnectionId,
        token_empty: bool,
        pn_offset: usize,
        pkt: &mut [u8],
    ) -> Result<(), PacketError> {
        let sp = match form {
            HeaderForm::Long {
                ty: LongType::Initial,
                ..
            } => INITIAL,
            HeaderForm::Long {
                ty: LongType::Handshake,
                ..
            } => HANDSHAKE,
            HeaderForm::Short => APP,
            _ => return Err(PacketError::Drop),
        };
        let dcid_ok = if sp == APP {
            self.local_ids.iter().flatten().any(|c| c.cid == dcid)
        } else {
            dcid == self.scid || (!self.is_client && dcid == self.odcid)
        };
        if !dcid_ok {
            return Err(PacketError::Drop);
        }
        if sp != APP {
            if self.is_client {
                if self.got_server_packet && scid != self.peer_initial_scid {
                    return Err(PacketError::Drop);
                }
                if sp == INITIAL && !token_empty {
                    return Err(PacketError::Drop);
                }
            } else if scid != self.peer_initial_scid {
                return Err(PacketError::Drop);
            }
        }
        if self.failed_auth >= AEAD_INTEGRITY_LIMIT {
            return Err(PacketError::Drop);
        }
        // Header protection.
        let (first, trunc, pn_len) = {
            let hk = match sp {
                APP => {
                    if !self.is_client && !self.tls.is_complete() {
                        return Err(PacketError::Drop); // RFC 9001 §5.7
                    }
                    match self.app.as_ref() {
                        Some(a) => &a.rx_hp,
                        None => return Err(PacketError::Drop),
                    }
                }
                _ => match &self.keys[sp] {
                    Some(k) => &k.rx.header,
                    None => return Err(PacketError::Drop),
                },
            };
            packet::unprotect_header(pkt, pn_offset, hk).map_err(|_| PacketError::Drop)?
        };
        let pn = packet::decode_pn(self.spaces[sp].largest_rx, trunc, pn_len);
        if pn > crate::codec::VARINT_MAX {
            return Err(PacketError::Drop);
        }
        let hdr_len = pn_offset + pn_len;
        if pkt.len() < hdr_len + TAG_LEN {
            return Err(PacketError::Drop);
        }
        let plen = pkt.len();
        let (header, rest) = pkt.split_at_mut(hdr_len);
        let (payload, tag) = rest.split_at_mut(plen - hdr_len - TAG_LEN);
        let opened = if sp == APP {
            self.open_1rtt(now, first, pn, header, payload, tag)
        } else {
            let k = self.keys[sp].as_ref().unwrap();
            k.rx.packet
                .open(pn, header, payload, tag)
                .map_err(|_| PacketError::Drop)
        };
        match opened {
            Ok(()) => {}
            Err(PacketError::Drop) => {
                self.failed_auth = self.failed_auth.saturating_add(1);
                if self.failed_auth >= AEAD_INTEGRITY_LIMIT {
                    return Err(TransportError::new(
                        code::AEAD_LIMIT_REACHED,
                        "AEAD receive limit",
                    )
                    .into());
                }
                return Err(PacketError::Drop);
            }
            Err(e) => return Err(e),
        }
        if !self.is_client && sp == INITIAL {
            self.initial_integrity_verified = true;
        }
        // Reserved bits must be zero after successful decryption.
        let reserved = if sp == APP {
            first & packet::SHORT_RESERVED_BITS
        } else {
            first & packet::LONG_RESERVED_BITS
        };
        if reserved != 0 {
            return Err(TransportError::proto("reserved header bits set").into());
        }
        if self.spaces[sp].rx.contains(pn) || pn < self.spaces[sp].rx_floor {
            return Ok(()); // authenticated duplicate (or too old to tell)
        }
        self.stats.packets_received += 1;
        if self.is_client && sp != APP && !self.got_server_packet {
            self.got_server_packet = true;
            self.peer_initial_scid = scid;
            self.dcid = scid;
        }
        if self.state == State::Closing {
            self.close_send = true;
            // Still notice a peer CONNECTION_CLOSE.
            let mut r = Reader::new(payload);
            while let Ok((f, _)) = frame::parse(&mut r) {
                if let Frame::ConnectionClose { .. } = f {
                    self.state = State::Draining;
                }
            }
            if self.state == State::Draining {
                self.clear_secrets();
            }
            return Ok(());
        }

        self.rx_dcid = dcid;
        let ack_eliciting = self.process_frames(now, sp, payload)?;
        if sp == APP && self.handshake_confirmed && self.state == State::Established {
            self.on_path_packet(now, dcid, pn, payload)?;
        }
        if self.state == State::Draining {
            return Ok(());
        }

        let space = &mut self.spaces[sp];
        let in_order = space.largest_rx.is_none_or(|l| pn == l + 1);
        if let Some(f) = space.rx.insert_evict_low(pn, pn + 1) {
            space.rx_floor = space.rx_floor.max(f);
        }
        if space.largest_rx.is_none_or(|l| pn > l) {
            space.largest_rx = Some(pn);
            space.largest_rx_time = now;
        }
        space.ack_unsent = true;
        if ack_eliciting {
            space.ack_eliciting_rx = space.ack_eliciting_rx.saturating_add(1);
            if sp != APP || space.ack_eliciting_rx >= ACK_PACKET_THRESHOLD || !in_order {
                space.ack_now = true;
            } else if space.ack_deadline.is_none() {
                space.ack_deadline = Some(now.add_us(MAX_ACK_DELAY_US));
            }
        }
        // Idle timer restarts on any successfully processed packet.
        self.ack_eliciting_since_rx = false;
        self.reset_idle(now);
        if !self.is_client && sp == HANDSHAKE {
            self.address_validated = true;
            self.discard_space(INITIAL);
        }
        Ok(())
    }

    /// Learn path information only after AEAD authentication, duplicate checks,
    /// and successful frame processing. Probing frames alone never migrate a
    /// remote peer. Track the highest non-probing PN across all paths.
    fn on_path_packet(
        &mut self,
        now: Instant,
        dcid: ConnectionId,
        pn: u64,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        let remote = self.rx_path != self.active_path;
        let mut non_probing = false;
        let mut challenge = None;
        let mut r = Reader::new(payload);
        while !r.is_empty() {
            match frame::parse(&mut r)?.0 {
                Frame::PathChallenge(d) => challenge = Some(d),
                Frame::Padding | Frame::PathResponse(_) | Frame::NewConnectionId { .. } => {}
                _ => non_probing = true,
            }
        }
        let newest = non_probing && self.largest_non_probing.is_none_or(|old| pn > old);
        if remote {
            if self.candidate.is_none() {
                self.candidate = Some(CandidatePath::new(
                    self.rx_path,
                    false,
                    dcid,
                    dcid != self.active_rx_cid,
                    now,
                    self.path_interval(),
                ));
            }
            if let Some(p) = self.candidate.as_mut() {
                p.rx = p.rx.saturating_add(self.rx_datagram_len as u64);
                if challenge.is_some() {
                    p.response = challenge;
                }
                if newest {
                    p.migrate = true;
                    p.incoming_cid = dcid;
                }
            }
        } else if newest {
            self.active_rx_cid = dcid;
            if let Some(p) = self.candidate.as_mut()
                && !p.local
            {
                p.migrate = false;
            }
        }
        if newest {
            self.largest_non_probing = Some(pn);
        }
        // RFC 9000 section 8.2.3: the unpredictable response validates the
        // path on which its challenge was sent, even if it arrives elsewhere.
        if let Some(p) = self.candidate.as_mut() {
            let mut r = Reader::new(payload);
            while !r.is_empty() {
                if let Frame::PathResponse(d) = frame::parse(&mut r)?.0 {
                    for (token, padded) in p.tokens.iter().flatten() {
                        if crypto::ct_eq(&d, token) {
                            p.reachable = true;
                            p.mtu_validated |= *padded;
                        }
                    }
                }
            }
        }
        if let Some(p) = self.candidate
            && p.mtu_validated
            && p.migrate
        {
            if !p.local {
                // A distinct incoming CID signifies deliberate migration;
                // use the fresh peer CID reserved for this path, if any.
                if let Some(seq) = p.fresh_seq {
                    if !self.spare_cid.is_some_and(|(s, _, _)| s == seq) {
                        self.abandon_candidate(now);
                        return Ok(());
                    }
                    self.switch_to_spare()?;
                }
                self.active_path = p.id;
                self.active_rx_cid = p.incoming_cid;
                self.path_response = p.response;
                self.address_validated = true;
                self.reset_path_recovery(now);
            }
            self.candidate = None;
        }
        Ok(())
    }

    fn abandon_candidate(&mut self, now: Instant) {
        if let Some(p) = self.candidate.take() {
            // A CID used to probe a different remote address cannot be
            // reused for a subsequent candidate, even if validation failed.
            if let Some(seq) = p.fresh_seq
                && self.spare_cid.is_some_and(|(s, _, _)| s == seq)
            {
                self.spare_cid = None;
                if let Err(e) = self.queue_retire(seq) {
                    self.fail(now, e);
                }
            }
        }
    }

    /// Dedicated 1-RTT probe packet, without ACKs or application data. This
    /// keeps candidate probes out of the active path's RTT/loss machinery.
    /// The candidate is limited to an initial congestion window in total.
    fn poll_path_probe(&mut self, now: Instant, out: &mut [u8]) -> Option<usize> {
        let mut p = self.candidate?;
        if self.state != State::Established
            || !self.handshake_confirmed
            || now >= p.expires
            || out.len() < MAX_DATAGRAM
        {
            return None;
        }
        let app = self.app.as_ref()?;
        if app.tx_phase_count >= AEAD_CONFIDENTIALITY_LIMIT - 1 {
            return None;
        }
        let dcid = if p.needs_fresh_cid {
            let (seq, cid, _) = self.spare_cid?;
            if p.fresh_seq.is_some_and(|old| old != seq) {
                self.abandon_candidate(now);
                return None;
            }
            cid
        } else {
            self.dcid
        };
        let pn = self.spaces[APP].next_pn;
        if pn > crate::codec::VARINT_MAX {
            return None;
        }
        let pnl = packet::pn_len(pn, self.spaces[APP].largest_acked);
        let hdr_len = 1 + dcid.len() + pnl;
        let limit = p
            .allowance()
            .min(recovery::INITIAL_WINDOW.saturating_sub(p.tx))
            .min(MAX_DATAGRAM as u64) as usize;
        if limit < hdr_len + TAG_LEN + frame::PATH_FRAME_LEN {
            return None;
        }
        let send_response = p.response.is_some();
        let send_challenge = !p.mtu_validated
            && p.attempts < PATH_ATTEMPTS
            && now >= p.next_probe
            && (p.attempts + 1 < PATH_ATTEMPTS || limit >= MAX_DATAGRAM)
            && limit
                >= hdr_len
                    + TAG_LEN
                    + if send_response {
                        2 * frame::PATH_FRAME_LEN
                    } else {
                        frame::PATH_FRAME_LEN
                    };
        if !send_response && !send_challenge {
            return None;
        }
        let token = if send_challenge {
            let nonce = self.path_nonce.checked_add(1)?;
            let mut token = [0; frame::PATH_DATA_LEN];
            crypto::hkdf_expand_label(
                &self.path_secret,
                b"quic path challenge",
                &nonce.to_be_bytes(),
                &mut token,
            );
            self.path_nonce = nonce;
            Some(token)
        } else {
            None
        };
        let total = if limit >= MAX_DATAGRAM {
            MAX_DATAGRAM
        } else {
            hdr_len
                + TAG_LEN
                + frame::PATH_FRAME_LEN * (send_response as usize + send_challenge as usize)
        };
        {
            let mut w = Writer::new(&mut out[..hdr_len]);
            w.u8(packet::FIXED_BIT
                | (app.tx_phase as u8) << packet::KEY_PHASE_SHIFT
                | (pnl as u8 - 1))
                .ok()?;
            w.bytes(dcid.as_slice()).ok()?;
            w.bytes(&pn.to_be_bytes()[8 - pnl..]).ok()?;
        }
        let (header, rest) = out[..total].split_at_mut(hdr_len);
        let (payload, tag) = rest.split_at_mut(total - hdr_len - TAG_LEN);
        {
            let mut w = Writer::new(payload);
            if let Some(d) = p.response.take() {
                w.varint(frame::ty::PATH_RESPONSE).ok()?;
                w.bytes(&d).ok()?;
            }
            if let Some(d) = token {
                w.varint(frame::ty::PATH_CHALLENGE).ok()?;
                w.bytes(&d).ok()?;
            }
            let remaining = w.remaining();
            w.skip(remaining).ok()?;
        }
        tag.copy_from_slice(&app.tx.seal(pn, header, payload));
        packet::protect_header(&mut out[..total], hdr_len - pnl, pnl, &app.tx_hp);
        self.spaces[APP].next_pn += 1;
        let app = self.app.as_mut().unwrap();
        if app.tx_phase_first_pn.is_none() {
            app.tx_phase_first_pn = Some(pn);
        }
        app.tx_phase_count += 1;
        self.stats.packets_sent += 1;
        if let Some(token) = token {
            p.tokens[p.attempts] = Some((token, total >= MAX_DATAGRAM));
            p.attempts += 1;
            p.next_probe = now.add_us(p.interval);
            p.retry_armed = true;
        }
        if p.needs_fresh_cid {
            p.fresh_seq = self.spare_cid.map(|(seq, _, _)| seq);
        }
        p.tx = p.tx.saturating_add(total as u64);
        self.candidate = Some(p);
        Some(total)
    }

    fn open_1rtt(
        &mut self,
        now: Instant,
        first: u8,
        pn: u64,
        header: &[u8],
        payload: &mut [u8],
        tag: &[u8],
    ) -> Result<(), PacketError> {
        // Retain old receive keys for three PTOs (RFC 9001 §6.5).
        let keep = self.pto_duration().saturating_mul(3);
        let a = self.app.as_mut().unwrap();
        if a.prev_rx.is_some() && now >= a.prev_until {
            a.prev_rx = None;
        }
        let phase = first & packet::KEY_PHASE_BIT != 0;
        if phase == a.rx_phase {
            a.rx.open(pn, header, payload, tag)
                .map_err(|_| PacketError::Drop)?;
            if a.prev_rx_max_pn.is_some_and(|max| pn <= max) {
                return Err(TransportError::new(
                    code::KEY_UPDATE_ERROR,
                    "packet number crosses key generation",
                )
                .into());
            }
            a.rx_phase_first_pn = if a.rx_phase_max_pn.is_some() {
                a.rx_phase_first_pn.min(pn)
            } else {
                pn
            };
            a.rx_phase_max_pn = Some(a.rx_phase_max_pn.map_or(pn, |max| max.max(pn)));
            return Ok(());
        }
        if let Some(prev) = &a.prev_rx
            && pn < a.rx_phase_first_pn
        {
            prev.open(pn, header, payload, tag)
                .map_err(|_| PacketError::Drop)?;
            a.prev_rx_max_pn = Some(a.prev_rx_max_pn.map_or(pn, |max| max.max(pn)));
            return Ok(());
        }
        // New key phase: the peer initiated (or answered) a key update.
        a.next_rx
            .open(pn, header, payload, tag)
            .map_err(|_| PacketError::Drop)?;
        if a.rx_phase_max_pn.is_some_and(|max| pn <= max) {
            return Err(TransportError::new(
                code::KEY_UPDATE_ERROR,
                "packet number crosses key generation",
            )
            .into());
        }
        if a.tx_phase == a.rx_phase {
            // Peer-initiated: apply the optional consecutive-update check
            // (RFC 9001 §6.2) only after successful packet authentication.
            // We must also update our send keys.
            if !self.handshake_confirmed {
                return Err(TransportError::new(
                    code::KEY_UPDATE_ERROR,
                    "key update before confirmation",
                )
                .into());
            }
            if a.rx_update_unacked {
                return Err(TransportError::new(
                    code::KEY_UPDATE_ERROR,
                    "consecutive peer key updates without ACK",
                )
                .into());
            }
            a.rotate_tx();
            a.rx_update_unacked = true;
        }
        a.rotate_rx(now, pn, keep);
        self.stats.key_updates += 1;
        Ok(())
    }

    fn process_frames(
        &mut self,
        now: Instant,
        sp: usize,
        payload: &[u8],
    ) -> Result<bool, PacketError> {
        let mut r = Reader::new(payload);
        let mut ack_eliciting = false;
        if r.is_empty() {
            return Err(TransportError::proto("packet without frames").into());
        }
        while !r.is_empty() {
            let (f, ty) = frame::parse(&mut r)?;
            if sp != APP && !f.allowed_in_handshake() {
                let mut e = TransportError::proto("frame not allowed at this level");
                e.frame_type = ty;
                return Err(e.into());
            }
            ack_eliciting |= f.ack_eliciting();
            if let Err(mut e) = self.on_frame(now, sp, f) {
                if e.frame_type == 0 {
                    e.frame_type = ty;
                }
                return Err(e.into());
            }
            if self.state == State::Draining {
                break;
            }
        }
        Ok(ack_eliciting)
    }

    fn on_frame(&mut self, now: Instant, sp: usize, f: Frame) -> Result<(), TransportError> {
        match f {
            Frame::Padding | Frame::Ping => {}
            Frame::Ack(a) => self.on_ack(now, sp, &a)?,
            Frame::Crypto { offset, data } => self.on_crypto(now, sp, offset, data)?,
            Frame::Stream {
                id,
                offset,
                data,
                fin,
            } => self.on_stream(id, offset, data, fin)?,
            Frame::ResetStream {
                id,
                code,
                final_size,
            } => self.on_reset_stream(id, code, final_size)?,
            Frame::StopSending { id, code } => {
                let Some(i) = self.stream_for_frame(id, true, false)? else {
                    return Ok(());
                };
                let s = &mut self.streams[i];
                if s.peer_stop.is_none() {
                    s.peer_stop = Some(code);
                    s.ev_stop = true;
                    if s.reset == Pending::None && !s.send_done() {
                        s.reset = Pending::Pending;
                        s.reset_code = code;
                        s.reset_final = s.send.sent_offset();
                    }
                }
            }
            Frame::MaxData(m) => self.peer_max_data = self.peer_max_data.max(m),
            Frame::MaxStreamData { id, max } => {
                if let Some(i) = self.stream_for_frame(id, true, false)? {
                    let s = &mut self.streams[i];
                    s.peer_max = s.peer_max.max(max);
                }
            }
            Frame::MaxStreams { bidi, max } => {
                let t = (!bidi) as usize;
                self.peer_max_streams[t] = self.peer_max_streams[t].max(max);
            }
            Frame::DataBlocked | Frame::StreamsBlocked { .. } => {}
            Frame::StreamDataBlocked { id } => {
                self.stream_for_frame(id, false, true)?;
            }
            Frame::NewToken => {
                if !self.is_client {
                    return Err(TransportError::proto("NEW_TOKEN from client"));
                }
            }
            Frame::NewConnectionId {
                seq,
                retire_prior_to,
                cid,
                reset_token,
            } => self.on_new_cid(seq, retire_prior_to, cid, reset_token)?,
            Frame::RetireConnectionId { seq } => self.on_retire_local_cid(seq)?,
            Frame::PathChallenge(d) => {
                if self.rx_path == self.active_path {
                    self.path_response = Some(d);
                }
            }
            Frame::PathResponse(_) => {}
            Frame::ConnectionClose { app, code, .. } => {
                self.enter_draining(now, CloseReason::Peer { app, code });
            }
            Frame::HandshakeDone => {
                if !self.is_client {
                    return Err(TransportError::proto("HANDSHAKE_DONE from client"));
                }
                self.confirm_handshake();
            }
        }
        Ok(())
    }

    /// NEW_CONNECTION_ID (RFC 9000 §5.1.1, §19.15). We advertise
    /// active_connection_id_limit = 2, so we hold the active CID plus at most
    /// one spare. Every CID the peer issued is either held or retired.
    fn on_new_cid(
        &mut self,
        seq: u64,
        retire_prior_to: u64,
        cid: &[u8],
        token: [u8; RESET_TOKEN_LEN],
    ) -> Result<(), TransportError> {
        if self.dcid.is_empty() {
            return Err(TransportError::proto(
                "NEW_CONNECTION_ID with zero-length cid",
            ));
        }
        let cid = ConnectionId::new(cid).unwrap();
        // A retransmitted NEW_CONNECTION_ID must never resurrect a CID we
        // already used and retired (especially after moving to another path).
        if self.retired_peer_cids.contains(seq) {
            return Ok(());
        }
        // Retransmission of a CID we hold: must be identical.
        let held = core::iter::once((self.dcid_seq, self.dcid, self.peer_reset_token))
            .chain(self.spare_cid.map(|(s, c, t)| (s, c, Some(t))));
        for (s, c, t) in held {
            if s == seq {
                if c != cid || t.is_some_and(|old| old != token) {
                    return Err(TransportError::proto("cid sequence reuse"));
                }
                if t.is_none() && s == self.dcid_seq {
                    self.peer_reset_token = Some(token);
                }
                return Ok(());
            }
            if c == cid || t == Some(token) {
                return Err(TransportError::proto("cid or reset token reuse"));
            }
        }
        // Retire Prior To values that don't increase are ignored.
        self.max_retire_prior_to = self.max_retire_prior_to.max(retire_prior_to);
        let rpt = self.max_retire_prior_to;
        if self.candidate.is_some_and(|p| p.fresh_seq.is_some()) && self.dcid_seq < rpt {
            // A CID already used on the candidate must not become the active
            // CID on the old address. Retire that candidate CID first.
            if let Some(p) = self.candidate.take()
                && let Some(s) = p.fresh_seq
                && self.spare_cid.is_some_and(|(seq, _, _)| seq == s)
            {
                self.queue_retire(s)?;
                self.spare_cid = None;
            }
        }
        if let Some((s, _, _)) = self.spare_cid
            && s < rpt
        {
            self.queue_retire(s)?;
            self.spare_cid = None;
        }
        if seq < rpt {
            // Obsolete on arrival: retire it (a duplicate RETIRE for a CID
            // retired earlier is harmless).
            self.queue_retire(seq)?;
        } else if self.spare_cid.is_some() {
            if self.dcid_seq >= rpt {
                return Err(TransportError::new(
                    code::CONNECTION_ID_LIMIT_ERROR,
                    "too many connection ids",
                ));
            }
            // The active CID is being retired: promote the spare and keep
            // the new CID as the next spare.
            self.switch_to_spare()?;
            self.spare_cid = Some((seq, cid, token));
            return Ok(());
        } else {
            self.spare_cid = Some((seq, cid, token));
        }
        if self.dcid_seq < rpt {
            self.switch_to_spare()?;
        }
        Ok(())
    }

    /// Retire the active CID and start using the spare.
    fn switch_to_spare(&mut self) -> Result<(), TransportError> {
        let Some((s, c, t)) = self.spare_cid.take() else {
            return Err(TransportError::proto("no connection id left"));
        };
        let old = self.dcid_seq;
        if let Err(e) = self.queue_retire(old) {
            self.spare_cid = Some((s, c, t));
            return Err(e);
        }
        self.dcid = c;
        self.dcid_seq = s;
        self.peer_reset_token = Some(t);
        Ok(())
    }

    /// Queue a new RETIRE_CONNECTION_ID. RFC 9000 §5.1.2: a CID must never be
    /// forgotten without retiring it; too many unacknowledged retirements is a
    /// CONNECTION_ID_LIMIT_ERROR.
    fn queue_retire(&mut self, seq: u64) -> Result<(), TransportError> {
        if self.retired_peer_cids.contains(seq) {
            return Ok(());
        }
        if self.retire_outstanding as usize >= RETIRE_LIMIT {
            return Err(TransportError::new(
                code::CONNECTION_ID_LIMIT_ERROR,
                "too many unacknowledged retirements",
            ));
        }
        if !self.retired_peer_cids.insert(seq, seq + 1) {
            return Err(TransportError::new(
                code::CONNECTION_ID_LIMIT_ERROR,
                "retired connection id history exhausted",
            ));
        }
        self.retire_outstanding += 1;
        self.requeue_retire(seq);
        Ok(())
    }

    /// Put a retirement (new or lost in transit) back in the send queue.
    /// Never fails: queued entries never exceed `retire_outstanding`.
    fn requeue_retire(&mut self, seq: u64) {
        #[cfg(not(feature = "alloc"))]
        {
            let result = self.retire_queue.push_back(seq);
            debug_assert!(result.is_ok(), "retire queue overflow");
        }
        #[cfg(feature = "alloc")]
        {
            let has_room = self.retire_queue.len() < RETIRE_LIMIT;
            debug_assert!(has_room, "retire queue overflow");
            if has_room {
                self.retire_queue.push_back(seq);
            }
        }
    }

    fn on_crypto(
        &mut self,
        now: Instant,
        sp: usize,
        offset: u64,
        data: &[u8],
    ) -> Result<(), TransportError> {
        if data.is_empty() {
            return Ok(());
        }
        let end = offset + data.len() as u64;
        if end <= self.crypto_rx_off[sp] {
            return Ok(()); // duplicate
        }
        let expected = self.tls.expected_level() as usize;
        if sp < expected {
            return Err(TransportError::proto("crypto data at stale level"));
        }
        if sp > expected {
            if sp == APP && !self.is_client {
                return Err(TransportError::proto("CRYPTO before client Finished"));
            }
            return Ok(()); // higher receive keys are not normally available
        }
        if !self.crypto_rx.insert(offset, data) {
            return Err(TransportError::new(
                code::CRYPTO_BUFFER_EXCEEDED,
                "crypto reassembly buffer full",
            ));
        }
        let cfg = self.cfg();
        loop {
            let c = self.crypto_rx.contiguous();
            if c.len() < 4 {
                break;
            }
            let mlen = 4 + (((c[1] as usize) << 16) | ((c[2] as usize) << 8) | c[3] as usize);
            if mlen > CRYPTO_RECV {
                return Err(TransportError::new(
                    code::CRYPTO_BUFFER_EXCEEDED,
                    "handshake message too large",
                ));
            }
            if c.len() < mlen {
                break;
            }
            {
                let mut sink = Sink {
                    bufs: &mut self.crypto_send,
                };
                self.tls.read_message(
                    cfg,
                    level_of(sp),
                    &self.crypto_rx.data[..mlen],
                    self.local_tp.as_slice(),
                    &mut sink,
                )?;
            }
            self.crypto_rx.consume(mlen);
            self.crypto_rx_off[sp] += mlen as u64;
            self.after_tls(now)?;
            if self.tls.expected_level() as usize != sp {
                if self.crypto_rx.has_unconsumed() {
                    return Err(TransportError::proto("extra handshake data"));
                }
                self.crypto_rx.reset(0);
                break;
            }
        }
        Ok(())
    }

    fn after_tls(&mut self, now: Instant) -> Result<(), TransportError> {
        if let Some((mut rx, mut tx)) = self.tls.take_handshake_secrets() {
            self.keys[HANDSHAKE] = Some(LevelKeys {
                rx: DirectionalKeys::from_traffic_secret(self.version, &rx),
                tx: DirectionalKeys::from_traffic_secret(self.version, &tx),
            });
            rx.zeroize();
            tx.zeroize();
        }
        if let Some((mut rx, mut tx)) = self.tls.take_1rtt_secrets() {
            self.app = Some(AppKeys::new(self.version, rx, tx));
            rx.zeroize();
            tx.zeroize();
        }
        // Validate the chosen version as soon as the peer's parameters arrive,
        // before reporting the handshake complete. No compatible switch is offered.
        if let Some(p) = self.tls.peer_params() {
            self.validate_peer_version(p.version_information)?;
        }
        if self.tls.is_complete() && self.state == State::Handshake {
            self.apply_peer_params()?;
            self.state = State::Established;
            self.handshake_deadline = None;
            self.pacing_at = None;
            self.pacing_credit = PACING_BURST;
            self.connected_event = true;
            if !self.is_client {
                self.handshake_done_state = Pending::Pending;
                self.confirm_handshake();
            }
            let _ = now;
        }
        Ok(())
    }

    fn validate_peer_version(
        &self,
        info: Option<VersionInformation>,
    ) -> Result<(), TransportError> {
        match info {
            Some(v) if v.chosen == self.version.wire() => Ok(()),
            // Legacy v1 endpoints need not implement RFC 9368.
            None if self.version == Version::V1 => Ok(()),
            _ => Err(TransportError::new(
                code::VERSION_NEGOTIATION_ERROR,
                "missing or mismatched version_information",
            )),
        }
    }

    fn apply_peer_params(&mut self) -> Result<(), TransportError> {
        let p = self
            .tls
            .peer_params()
            .ok_or(TransportError::internal("no peer params"))?;
        let err = |r| TransportError::new(code::TRANSPORT_PARAMETER_ERROR, r);
        if p.initial_scid != Some(self.peer_initial_scid) {
            return Err(err("initial_source_connection_id mismatch"));
        }
        if self.is_client {
            if p.original_dcid != Some(self.odcid) {
                return Err(err("original_destination_connection_id mismatch"));
            }
            if p.retry_scid != self.retry_scid {
                return Err(err("retry_source_connection_id mismatch"));
            }
            self.peer_reset_token = p.stateless_reset_token;
        }
        self.peer_disable_migration = p.disable_active_migration;
        self.peer_max_data = p.initial_max_data;
        self.peer_max_streams = [p.initial_max_streams_bidi, p.initial_max_streams_uni];
        self.peer_max_ack_delay_us = p.max_ack_delay * 1000;
        self.peer_ack_delay_exponent = p.ack_delay_exponent;
        if p.max_idle_timeout > 0 {
            let peer = p.max_idle_timeout.saturating_mul(1000);
            self.idle_timeout_us = if self.idle_timeout_us == 0 {
                peer
            } else {
                self.idle_timeout_us.min(peer)
            };
        }
        Ok(())
    }

    fn confirm_handshake(&mut self) {
        if self.handshake_confirmed {
            return;
        }
        self.handshake_confirmed = true;
        self.peer_validated_us = true;
        self.confirmed_event = true;
        self.issue_local_cid();
        self.discard_space(INITIAL);
        self.discard_space(HANDSHAKE);
    }

    fn discard_space(&mut self, sp: usize) {
        if self.keys[sp].is_none() {
            return;
        }
        self.keys[sp] = None;
        for p in self
            .sent
            .iter_mut()
            .filter(|p| p.used && p.level as usize == sp)
        {
            self.cc.remove(p.size as u64);
            *p = SentPacket::EMPTY;
        }
        let s = &mut self.spaces[sp];
        s.loss_time = None;
        s.ack_now = false;
        s.ack_unsent = false;
        s.ack_deadline = None;
        s.probes = 0;
        self.pto_count = 0;
    }

    // --- ACK processing (RFC 9002) ---

    fn on_ack(&mut self, now: Instant, sp: usize, a: &AckFrame) -> Result<(), TransportError> {
        if a.largest >= self.spaces[sp].next_pn {
            return Err(TransportError::proto("ACK for unsent packet"));
        }
        let space = &mut self.spaces[sp];
        space.largest_acked = Some(space.largest_acked.map_or(a.largest, |l| l.max(a.largest)));
        let mut largest_newly: Option<Instant> = None;
        let mut any_new = false;
        let mut any_new_eliciting = false;
        for (lo, hi) in a.ranges() {
            for i in 0..P {
                let p = &self.sent[i];
                if p.used && p.level as usize == sp && p.pn >= lo && p.pn <= hi {
                    if p.pn == a.largest {
                        largest_newly = Some(p.time);
                    }
                    any_new = true;
                    any_new_eliciting |= p.ack_eliciting;
                    self.on_packet_acked(i);
                }
            }
        }
        if let Some(t) = largest_newly
            && any_new_eliciting
            && self.rx_path == self.active_path
        {
            if self.first_rtt_sample_at.is_none() {
                self.first_rtt_sample_at = Some(now);
            }
            let latest = now.since(t);
            let delay = if sp == APP {
                a.delay.saturating_mul(1 << self.peer_ack_delay_exponent)
            } else {
                0
            };
            self.rtt.update(
                latest,
                delay,
                self.handshake_confirmed,
                self.peer_max_ack_delay_us,
            );
        }
        if sp == APP
            && let Some(ak) = self.app.as_mut()
            && ak.tx_phase_first_pn.is_some_and(|f| a.largest >= f)
        {
            ak.tx_phase_acked = true;
        }
        self.detect_lost(now, sp);
        if any_new {
            if any_new_eliciting && !(self.is_client && sp == INITIAL) {
                self.pto_count = 0;
            }
            if self.is_client && sp != INITIAL {
                self.peer_validated_us = true;
            }
            if self.is_client && sp == APP && self.state == State::Established {
                self.confirm_handshake();
            }
            // RFC 9002 §6.2.1 / A.7: only an ACK that newly acknowledges
            // something restarts the PTO; duplicates must not postpone it.
            self.pto_anchor = now;
        }
        Ok(())
    }

    fn record_ack_time(&mut self, time: Instant) {
        if self.ack_history.len() < P {
            #[cfg(not(feature = "alloc"))]
            self.ack_history
                .push(time)
                .expect("ACK history capacity checked");
            #[cfg(feature = "alloc")]
            self.ack_history.push(time);
            return;
        }
        let i = self
            .ack_history
            .iter()
            .enumerate()
            .min_by_key(|(_, t)| **t)
            .unwrap()
            .0;
        let oldest = self.ack_history[i];
        let evicted = oldest.min(time);
        if time > oldest {
            self.ack_history[i] = time;
        }
        self.ack_history_floor = Some(self.ack_history_floor.map_or(evicted, |f| f.max(evicted)));
    }

    fn on_packet_acked(&mut self, i: usize) {
        let p = core::mem::replace(&mut self.sent[i], SentPacket::EMPTY);
        self.record_ack_time(p.time);
        self.cc.on_ack(p.size as u64, p.time);
        for r in p.ranges.iter() {
            match r.kind {
                1 => self.crypto_send[p.level as usize].on_ack(r.offset, r.len as u64, false),
                2 => {
                    if let Some(si) = self.find_stream(r.stream_id) {
                        let s = &mut self.streams[si];
                        let before = s.send.free_space();
                        s.send.on_ack(r.offset, r.len as u64, r.fin);
                        if s.want_writable && s.send.free_space() > before {
                            s.want_writable = false;
                            s.ev_writable = true;
                        }
                        if s.send.fin
                            && s.send.all_acked()
                            && s.reset == Pending::None
                            && !s.finished_reported
                        {
                            s.finished_reported = true;
                            s.ev_finished = true;
                        }
                        self.maybe_free(si);
                    }
                }
                _ => {}
            }
        }
        if p.ctrl & ctrl::HANDSHAKE_DONE != 0 {
            self.handshake_done_state = Pending::Acked;
        }
        if p.ctrl & ctrl::NEW_CID != 0 {
            for c in self.local_ids.iter_mut().flatten() {
                if c.seq == p.new_cid_seq {
                    c.pending = Pending::Acked;
                }
            }
        }
        if p.ctrl & ctrl::RETIRE_CID != 0 {
            self.retire_outstanding = self.retire_outstanding.saturating_sub(1);
        }
        for si in 0..S {
            if p.stop & (1 << si) != 0
                && self.streams[si].active
                && matches!(self.streams[si].stop, Pending::Sent | Pending::Pending)
            {
                self.streams[si].stop = Pending::Acked;
            }
            if p.reset & (1 << si) != 0
                && self.streams[si].active
                && matches!(self.streams[si].reset, Pending::Sent | Pending::Pending)
            {
                self.streams[si].reset = Pending::Acked;
                self.maybe_free(si);
            }
        }
    }

    fn on_packet_lost(&mut self, i: usize) {
        let p = core::mem::replace(&mut self.sent[i], SentPacket::EMPTY);
        self.stats.packets_lost += 1;
        self.requeue_sent_payload(&p);
    }

    /// Requeue the payload and control frames a sent-packet record describes,
    /// as if the packet carrying them had been lost.
    fn requeue_sent_payload(&mut self, p: &SentPacket) {
        for r in p.ranges.iter() {
            match r.kind {
                1 => self.crypto_send[p.level as usize].on_lost(r.offset, r.len as u64, false),
                2 => {
                    if let Some(si) = self.find_stream(r.stream_id) {
                        let s = &mut self.streams[si];
                        if s.reset == Pending::None {
                            s.send.on_lost(r.offset, r.len as u64, r.fin);
                        }
                    }
                }
                _ => {}
            }
        }
        if p.ctrl & ctrl::HANDSHAKE_DONE != 0 && self.handshake_done_state == Pending::Sent {
            self.handshake_done_state = Pending::Pending;
        }
        if p.ctrl & ctrl::MAX_DATA != 0 {
            self.max_data_pending = true;
        }
        if p.ctrl & ctrl::MAX_STREAMS_BIDI != 0 {
            self.max_streams_pending[0] = true;
        }
        if p.ctrl & ctrl::MAX_STREAMS_UNI != 0 {
            self.max_streams_pending[1] = true;
        }
        if p.ctrl & ctrl::NEW_CID != 0 {
            for c in self.local_ids.iter_mut().flatten() {
                if c.seq == p.new_cid_seq && c.pending == Pending::Sent {
                    c.pending = Pending::Pending;
                }
            }
        }
        if p.ctrl & ctrl::RETIRE_CID != 0 {
            self.requeue_retire(p.retire_seq);
        }
        for (si, s) in self.streams.iter_mut().enumerate() {
            let bit = 1u32 << si;
            if !s.active {
                continue;
            }
            if p.max_stream_data & bit != 0 && s.recv.fin_size.is_none() {
                s.msd_pending = true;
            }
            if p.reset & bit != 0 && s.reset == Pending::Sent {
                s.reset = Pending::Pending;
            }
            if p.stop & bit != 0 && s.stop == Pending::Sent {
                s.stop = Pending::Pending;
            }
        }
    }

    fn detect_lost(&mut self, now: Instant, sp: usize) {
        let Some(largest) = self.spaces[sp].largest_acked else {
            return;
        };
        let loss_delay = self.rtt.loss_delay();
        self.spaces[sp].loss_time = None;
        let mut first_lost: Option<Instant> = None;
        let mut last_lost: Option<Instant> = None;
        let mut latest_lost: Option<Instant> = None;
        for i in 0..P {
            let p = &self.sent[i];
            if !p.used || p.level as usize != sp || p.pn > largest {
                continue;
            }
            if now.since(p.time) >= loss_delay || largest >= p.pn + recovery::PACKET_THRESHOLD {
                self.cc.remove(p.size as u64);
                latest_lost = Some(latest_lost.map_or(p.time, |t| t.max(p.time)));
                if p.ack_eliciting {
                    first_lost = Some(first_lost.map_or(p.time, |t| t.min(p.time)));
                    last_lost = Some(last_lost.map_or(p.time, |t| t.max(p.time)));
                }
                self.on_packet_lost(i);
            } else {
                let t = p.time.add_us(loss_delay);
                let lt = &mut self.spaces[sp].loss_time;
                *lt = Some(lt.map_or(t, |x| x.min(t)));
            }
        }
        if let Some(last) = latest_lost {
            self.cc.on_congestion_event(now, last);
        }
        if let (Some(first), Some(last)) = (first_lost, last_lost) {
            let pc = self
                .pto_duration()
                .saturating_mul(recovery::PERSISTENT_CONGESTION_THRESHOLD);
            // Conservative bounded proof: do not collapse across an ACK or any
            // still-outstanding packet (including another packet number space).
            if self.rtt.has_sample
                && last.since(first) >= pc
                && self.first_rtt_sample_at.is_some_and(|t| t <= first)
                && self.ack_history_floor.is_none_or(|t| t < first)
                && !self.ack_history.iter().any(|&t| t >= first && t <= last)
                && !self
                    .sent
                    .iter()
                    .any(|p| p.used && p.time >= first && p.time <= last)
            {
                self.cc.on_persistent_congestion();
            }
        }
    }

    // --- streams (receive side) ---

    fn find_stream(&self, id: u64) -> Option<usize> {
        self.streams.iter().position(|s| s.active && s.id == id)
    }

    /// Locate (or open, for peer-initiated streams) the stream a frame refers to.
    /// `need_send`/`need_recv` express which side the frame concerns from our
    /// perspective. Returns `None` for streams that already closed.
    fn stream_for_frame(
        &mut self,
        id: u64,
        need_send: bool,
        need_recv: bool,
    ) -> Result<Option<usize>, TransportError> {
        let sid = StreamId(id);
        let local = sid.is_server_initiated() != self.is_client;
        let uni = sid.is_uni();
        if uni && ((local && need_recv) || (!local && need_send)) {
            return Err(TransportError::new(
                code::STREAM_STATE_ERROR,
                "frame for wrong stream direction",
            ));
        }
        let t = uni as usize;
        if local {
            if sid.index() >= self.next_local[t] {
                return Err(TransportError::new(
                    code::STREAM_STATE_ERROR,
                    "frame for unopened local stream",
                ));
            }
            return Ok(self.find_stream(id));
        }
        if sid.index() < self.remote_opened[t] {
            return Ok(self.find_stream(id));
        }
        if sid.index() >= self.local_max_remote[t] {
            return Err(TransportError::new(
                code::STREAM_LIMIT_ERROR,
                "peer exceeded stream limit",
            ));
        }
        let peer = self.tls.peer_params().unwrap_or(TransportParams::DEFAULT);
        let peer_max = if uni {
            0
        } else {
            peer.initial_max_stream_data_bidi_local
        };
        let mut found = None;
        for idx in self.remote_opened[t]..=sid.index() {
            let slot = self
                .streams
                .iter()
                .position(|s| !s.active)
                .ok_or(TransportError::internal("no free stream slot"))?;
            let sid = StreamId::new(idx, self.is_client, uni);
            let s = &mut self.streams[slot];
            s.init(sid.0, !uni, true, peer_max);
            s.ev_opened = true;
            found = Some(slot);
        }
        self.remote_opened[t] = sid.index() + 1;
        Ok(found)
    }

    fn on_stream(
        &mut self,
        id: u64,
        offset: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<(), TransportError> {
        let end = offset
            .checked_add(data.len() as u64)
            .filter(|end| *end <= crate::codec::VARINT_MAX)
            .ok_or(TransportError::new(
                code::FRAME_ENCODING_ERROR,
                "stream offset overflow",
            ))?;
        let Some(i) = self.stream_for_frame(id, false, true)? else {
            return self.check_closed_final_size(id, end, fin);
        };
        let s = &mut self.streams[i];
        if s.recv
            .fin_size
            .is_some_and(|size| end > size || (fin && end != size))
        {
            return Err(TransportError::new(
                code::FINAL_SIZE_ERROR,
                "final size changed",
            ));
        }
        if end > s.local_max {
            return Err(TransportError::new(
                code::FLOW_CONTROL_ERROR,
                "stream flow control exceeded",
            ));
        }
        if s.peer_reset.is_some() {
            return Ok(());
        }
        let old_highest = s.recv.highest;
        match s.recv.insert(offset, data, fin) {
            Ok(()) => {}
            Err(RecvError::FinalSize) => {
                return Err(TransportError::new(
                    code::FINAL_SIZE_ERROR,
                    "final size changed",
                ));
            }
            Err(RecvError::FlowControl) => {
                return Err(TransportError::new(
                    code::FLOW_CONTROL_ERROR,
                    "stream flow control exceeded",
                ));
            }
        }
        let delta = s.recv.highest - old_highest;
        if s.recv.readable() > 0 || s.recv.is_finished() {
            s.ev_readable = s.stop == Pending::None;
        }
        if s.stop != Pending::None {
            // App isn't reading: release flow-control credit immediately.
            let read = s.recv.readable();
            let mut sink = [0u8; 64];
            let mut left = read;
            while left > 0 {
                let (n, _) = s.recv.read(&mut sink[..left.min(64)]);
                left -= n;
                self.data_consumed += n as u64;
            }
            // When the final size is known, discarding the unread gaps must
            // also return their connection-level flow-control credit.
            self.data_consumed += s.recv.discard_final();
        }
        self.data_recvd += delta;
        if self.data_recvd > self.local_max_data {
            return Err(TransportError::new(
                code::FLOW_CONTROL_ERROR,
                "connection flow control exceeded",
            ));
        }
        self.update_max_data();
        self.maybe_free(i);
        Ok(())
    }

    fn on_reset_stream(
        &mut self,
        id: u64,
        code_: u64,
        final_size: u64,
    ) -> Result<(), TransportError> {
        let Some(i) = self.stream_for_frame(id, false, true)? else {
            return self.check_closed_final_size(id, final_size, true);
        };
        let s = &mut self.streams[i];
        if final_size < s.recv.highest || s.recv.fin_size.is_some_and(|f| f != final_size) {
            return Err(TransportError::new(
                code::FINAL_SIZE_ERROR,
                "reset final size mismatch",
            ));
        }
        if final_size > s.local_max {
            return Err(TransportError::new(
                code::FLOW_CONTROL_ERROR,
                "reset beyond flow control",
            ));
        }
        if s.peer_reset.is_some() {
            return Ok(());
        }
        let delta = final_size - s.recv.highest;
        let unread = final_size - s.recv.read_offset();
        s.peer_reset = Some(code_);
        s.recv.fin_size = Some(final_size);
        s.recv.highest = final_size;
        s.ev_reset = s.stop == Pending::None;
        if s.stop != Pending::None {
            s.peer_reset_read = true;
        }
        self.data_recvd += delta;
        self.data_consumed += unread;
        if self.data_recvd > self.local_max_data {
            return Err(TransportError::new(
                code::FLOW_CONTROL_ERROR,
                "connection flow control exceeded",
            ));
        }
        self.update_max_data();
        self.maybe_free(i);
        Ok(())
    }

    fn check_closed_final_size(&self, id: u64, end: u64, fin: bool) -> Result<(), TransportError> {
        if self
            .closed_final_sizes
            .iter()
            .flatten()
            .any(|&(sid, size)| sid == id && (end > size || (fin && end != size)))
        {
            return Err(TransportError::new(
                code::FINAL_SIZE_ERROR,
                "closed stream final size changed",
            ));
        }
        Ok(())
    }

    fn maybe_free(&mut self, i: usize) {
        let s = &self.streams[i];
        if !s.active || !s.send_done() || !s.recv_done() || s.has_pending_events() {
            return;
        }
        let sid = StreamId(s.id);
        if let Some(size) = s.recv.fin_size {
            self.closed_final_sizes[self.closed_final_next] = Some((s.id, size));
            self.closed_final_next = (self.closed_final_next + 1) % S;
        }
        // Retire old slot-index references before this slot can represent a new ID.
        let bit = !(1u32 << i);
        for p in &mut self.sent {
            p.max_stream_data &= bit;
            p.reset &= bit;
            p.stop &= bit;
        }
        self.streams[i].active = false;
        let remote = sid.is_server_initiated() == self.is_client;
        if remote {
            let t = sid.is_uni() as usize;
            self.local_max_remote[t] += 1;
            self.max_streams_pending[t] = true;
        }
    }

    fn update_max_data(&mut self) {
        let window = (S * B) as u64;
        if self.local_max_data - self.data_consumed.min(self.local_max_data) < window / 2 {
            self.local_max_data = self.data_consumed + window;
            self.max_data_pending = true;
        }
    }

    // ---------------------------------------------------------------------
    // Timers

    fn pto_duration(&self) -> u64 {
        self.rtt
            .pto_base()
            .saturating_add(self.peer_max_ack_delay_us)
    }

    fn reset_idle(&mut self, now: Instant) {
        if self.idle_timeout_us > 0 {
            // RFC 9000 §10.1: idle timeout is at least three PTO periods.
            let t = self
                .idle_timeout_us
                .max(self.pto_duration().saturating_mul(3));
            self.idle_deadline = Some(now.add_us(t));
        }
    }

    fn ack_eliciting_in_flight(&self, sp: usize) -> bool {
        self.sent
            .iter()
            .any(|p| p.used && p.ack_eliciting && p.level as usize == sp)
    }

    fn pto_time_and_space(&self) -> Option<(Instant, usize)> {
        let backoff = 1u64 << self.pto_count.min(MAX_PTO_BACKOFF_EXPONENT);
        let base_dur = self.rtt.pto_base().saturating_mul(backoff);
        if !(0..3).any(|s| self.ack_eliciting_in_flight(s)) {
            // Client anti-deadlock: arm PTO even with nothing in flight.
            let sp = if self.keys[HANDSHAKE].is_some() {
                HANDSHAKE
            } else {
                INITIAL
            };
            return Some((self.pto_anchor.add_us(base_dur), sp));
        }
        let mut best: Option<(Instant, usize)> = None;
        for sp in 0..3 {
            if !self.ack_eliciting_in_flight(sp) {
                continue;
            }
            let mut dur = base_dur;
            if sp == APP {
                if !self.handshake_confirmed {
                    break;
                }
                dur = dur.saturating_add(self.peer_max_ack_delay_us.saturating_mul(backoff));
            }
            let t = self.spaces[sp]
                .last_ack_eliciting_tx
                .max(self.pto_anchor)
                .add_us(dur);
            if best.is_none_or(|(b, _)| t < b) {
                best = Some((t, sp));
            }
        }
        best
    }

    fn amplification_blocked(&self) -> bool {
        !self.address_validated
            && self
                .bytes_rx
                .saturating_mul(AMPLIFICATION_FACTOR)
                .saturating_sub(self.bytes_tx)
                < MAX_DATAGRAM as u64
    }

    fn loss_timer(&self) -> Option<Instant> {
        let loss = (0..3).filter_map(|s| self.spaces[s].loss_time).min();
        if loss.is_some() {
            return loss;
        }
        if self.amplification_blocked() {
            return None;
        }
        let in_flight = (0..3).any(|s| self.ack_eliciting_in_flight(s));
        if !in_flight && self.peer_validated_us {
            return None;
        }
        if self.state != State::Handshake && !in_flight {
            return None;
        }
        self.pto_time_and_space().map(|(t, _)| t)
    }

    /// When [`handle_timeout`](Self::handle_timeout) should next be called.
    pub fn poll_timeout(&self) -> Option<Instant> {
        match self.state {
            State::Idle | State::Closed => return None,
            State::Closing | State::Draining => return Some(self.close_deadline),
            _ => {}
        }
        let mut t = self.loss_timer();
        let mut take = |x: Option<Instant>| {
            if let Some(x) = x {
                t = Some(t.map_or(x, |y| y.min(x)));
            }
        };
        take(self.idle_deadline);
        if let Some(p) = self.candidate {
            take(Some(p.expires));
            if !p.mtu_validated && p.attempts < PATH_ATTEMPTS && p.retry_armed {
                take(Some(p.next_probe));
            }
        }
        if self.state == State::Handshake {
            take(self.handshake_deadline);
        }
        take(self.spaces[APP].ack_deadline);
        if self.pacing_credit == 0
            && !self.amplification_blocked()
            && (0..3).any(|sp| {
                self.tx_ready(sp)
                    && self.spaces[sp].probes == 0
                    && self.ack_eliciting_pending(sp)
                    && self.can_send_ack_eliciting(sp)
            })
        {
            take(self.pacing_at);
        }
        if let Some(a) = self.app.as_ref()
            && a.prev_rx.is_some()
        {
            take(Some(a.prev_until));
        }
        if self.state == State::Established
            && self.cfg().keep_alive_ms > 0
            && !self.keepalive_pending
        {
            take(Some(
                self.last_ack_eliciting_tx
                    .add_us(self.cfg().keep_alive_ms * 1000),
            ));
        }
        t
    }

    /// Process expired timers.
    pub fn handle_timeout(&mut self, now: Instant) {
        match self.state {
            State::Idle | State::Closed => return,
            State::Closing | State::Draining => {
                if now >= self.close_deadline {
                    self.state = State::Closed;
                    self.clear_secrets();
                }
                return;
            }
            _ => {}
        }
        if self.pacing_at.is_some_and(|at| now >= at) {
            self.pacing_at = None;
            self.pacing_credit = PACING_BURST;
        }
        if self.candidate.is_some_and(|p| now >= p.expires) {
            self.abandon_candidate(now);
        }
        if let Some(p) = self.candidate.as_mut()
            && now >= p.next_probe
        {
            p.retry_armed = false;
        }
        if self.idle_deadline.is_some_and(|d| now >= d)
            || (self.state == State::Handshake && self.handshake_deadline.is_some_and(|d| now >= d))
        {
            self.state = State::Closed;
            self.close_reason = Some(CloseReason::IdleTimeout);
            self.clear_secrets();
            return;
        }
        if let Some(a) = self.app.as_mut()
            && a.prev_rx.is_some()
            && now >= a.prev_until
        {
            a.prev_rx = None;
        }
        if self.spaces[APP].ack_deadline.is_some_and(|d| now >= d) {
            self.spaces[APP].ack_now = true;
            self.spaces[APP].ack_deadline = None;
        }
        if self.state == State::Established
            && self.cfg().keep_alive_ms > 0
            && now
                >= self
                    .last_ack_eliciting_tx
                    .add_us(self.cfg().keep_alive_ms * 1000)
            && !self.keepalive_pending
        {
            self.keepalive_pending = true;
        }
        if self.loss_timer().is_some_and(|t| now >= t) {
            self.on_loss_timeout(now);
        }
    }

    fn on_loss_timeout(&mut self, now: Instant) {
        if let Some(sp) = (0..3)
            .filter(|&s| self.spaces[s].loss_time.is_some())
            .min_by_key(|&s| self.spaces[s].loss_time)
        {
            self.detect_lost(now, sp);
            return;
        }
        let in_flight = (0..3).any(|s| self.ack_eliciting_in_flight(s));
        let sp = match self.pto_time_and_space() {
            Some((_, sp)) => sp,
            None => return,
        };
        if self.sent.iter().all(|p| p.used) {
            // Fixed memory cannot remember unlimited outstanding probes. Close
            // explicitly instead of deadlocking or falsely declaring packets lost.
            self.stats.recovery_capacity_exhaustions =
                self.stats.recovery_capacity_exhaustions.saturating_add(1);
            self.fail(
                now,
                TransportError::internal("PTO tracking capacity exhausted"),
            );
            return;
        }
        if !in_flight {
            self.spaces[sp].probes = 1;
        } else {
            self.spaces[sp].probes = PTO_PROBE_COUNT;
        }
        if sp != APP {
            self.crypto_send[sp].requeue_unacked();
        } else {
            // Retransmit the oldest unacknowledged stream data in the probe.
            for s in self
                .streams
                .iter_mut()
                .filter(|s| s.active && s.can_send_data())
            {
                if s.send.has_unacked() {
                    s.send.requeue_unacked();
                    break;
                }
            }
        }
        self.pto_count = self.pto_count.saturating_add(1);
        self.pto_anchor = now;
    }

    // ---------------------------------------------------------------------
    // Send path

    fn tx_ready(&self, sp: usize) -> bool {
        match sp {
            APP => self.app.is_some() && self.tls.is_complete(),
            _ => self.keys[sp].is_some(),
        }
    }

    fn ack_due(&self, sp: usize) -> bool {
        let s = &self.spaces[sp];
        s.ack_unsent && s.ack_now
    }

    /// Something ack-eliciting is waiting at this level (ignoring congestion control).
    fn ack_eliciting_pending(&self, sp: usize) -> bool {
        if self.spaces[sp].probes > 0 {
            return true;
        }
        if sp != APP {
            return self.crypto_send[sp].has_pending(u64::MAX);
        }
        if self.handshake_done_state == Pending::Pending
            || self.path_response.is_some()
            || self.migration_ping
            || self.keepalive_pending
            || self
                .local_ids
                .iter()
                .flatten()
                .any(|c| c.pending == Pending::Pending)
            || !self.retire_queue.is_empty()
            || self.max_data_pending
            || self.max_streams_pending.iter().any(|&p| p)
        {
            return true;
        }
        let fresh_budget = self.peer_max_data.saturating_sub(self.data_sent);
        self.streams.iter().any(|s| {
            s.active
                && (s.msd_pending
                    || s.reset == Pending::Pending
                    || s.stop == Pending::Pending
                    || (s.can_send_data()
                        && s.send.has_pending(s.peer_max)
                        && (fresh_budget > 0 || s.send.next_chunk(1, s.peer_max, 0).is_some())))
        })
    }

    fn can_send_ack_eliciting(&self, sp: usize) -> bool {
        if self.spaces[sp].probes > 0 {
            self.sent.iter().any(|p| !p.used)
        } else {
            self.sent[..P - PTO_RESERVE].iter().any(|p| !p.used)
                && self.cc.available() >= MAX_DATAGRAM as u64
        }
    }

    fn pacing_allows(&self, now: Instant, sp: usize) -> bool {
        self.spaces[sp].probes > 0
            || self.pacing_credit > 0
            || self.pacing_at.is_none_or(|at| now >= at)
    }

    fn wants(&self, now: Instant, sp: usize) -> (bool, bool) {
        if !self.tx_ready(sp) {
            return (false, false);
        }
        let ae = self.ack_eliciting_pending(sp)
            && self.can_send_ack_eliciting(sp)
            && self.pacing_allows(now, sp);
        (ae || self.ack_due(sp), ae)
    }

    /// Produce the next datagram to send, if any. `out` must hold at least
    /// 1200 bytes. Returns the datagram length.
    pub fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<usize> {
        // Legacy single-path callers cannot accidentally send a candidate
        // probe on the wrong address. Use the path-aware API for roaming.
        if self.candidate.is_some_and(|p| now >= p.expires) {
            self.abandon_candidate(now);
        }
        if self.candidate.is_some_and(|p| p.id == self.active_path)
            && let Some(n) = self.poll_path_probe(now, out)
        {
            return Some(n);
        }
        self.poll_active_transmit(now, out)
    }

    /// Produce the next datagram and its network path. Always use the returned
    /// path, including for path validation traffic.
    pub fn poll_transmit_on_path(
        &mut self,
        now: Instant,
        out: &mut [u8],
    ) -> Option<(PathId, usize)> {
        if self.candidate.is_some_and(|p| now >= p.expires) {
            self.abandon_candidate(now);
        }
        if let Some(p) = self.candidate
            && let Some(n) = self.poll_path_probe(now, out)
        {
            return Some((p.id, n));
        }
        self.poll_active_transmit(now, out)
            .map(|n| (self.active_path, n))
    }

    fn poll_active_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<usize> {
        if out.len() < MAX_DATAGRAM {
            return None;
        }
        match self.state {
            State::Idle | State::Closed | State::Draining => return None,
            State::Closing => {
                if !self.close_send {
                    return None;
                }
                self.close_send = false;
                return self.build_datagram(now, out, true);
            }
            _ => {}
        }
        if self.sent.iter().all(|p| p.used)
            && self.is_client
            && self.tx_ready(INITIAL)
            && self.ack_due(INITIAL)
        {
            self.stats.recovery_capacity_exhaustions =
                self.stats.recovery_capacity_exhaustions.saturating_add(1);
            self.fail(
                now,
                TransportError::internal("Initial ACK tracking capacity exhausted"),
            );
            self.close_send = false;
            return self.build_datagram(now, out, true);
        }
        self.maybe_initiate_key_update();
        if self
            .app
            .as_ref()
            .is_some_and(|a| a.tx_phase_count >= AEAD_CONFIDENTIALITY_LIMIT - 1)
            || (0..2).any(|sp| {
                self.tx_ready(sp) && self.spaces[sp].next_pn >= AEAD_CONFIDENTIALITY_LIMIT - 1
            })
        {
            self.fail(
                now,
                TransportError::new(code::AEAD_LIMIT_REACHED, "AEAD send limit"),
            );
            self.close_send = false;
            return self.build_datagram(now, out, true);
        }
        let in_flight_before = self.cc.in_flight;
        let n = self.build_datagram(now, out, false);
        self.update_app_limited(now, self.cc.in_flight > in_flight_before);
        n
    }

    /// Classify the sender after a poll (RFC 9002 §7.8). The window counts as
    /// used when it is full, or when data is waiting and only pacing or the
    /// packet just sent holds it back. Otherwise the sender is underusing the
    /// window: it has nothing to send, flow control blocks it, or a local
    /// limit such as sent-packet tracking capacity does.
    fn update_app_limited(&mut self, now: Instant, sent_tracked: bool) {
        if self.cc.available() < MAX_DATAGRAM as u64 {
            self.cc.app_limited = false;
            return;
        }
        let mut pending = false;
        let mut paced = false;
        for sp in 0..3 {
            if self.tx_ready(sp) && self.ack_eliciting_pending(sp) {
                pending = true;
                paced |= !self.pacing_allows(now, sp);
            }
        }
        self.cc.app_limited = !(pending && (paced || sent_tracked));
    }

    fn build_datagram(&mut self, now: Instant, out: &mut [u8], closing: bool) -> Option<usize> {
        let mut limit = MAX_DATAGRAM;
        if !self.address_validated {
            let allowance = self
                .bytes_rx
                .saturating_mul(AMPLIFICATION_FACTOR)
                .saturating_sub(self.bytes_tx);
            if allowance < MAX_DATAGRAM as u64 {
                return None;
            }
            limit = limit.min(allowance.min(MAX_DATAGRAM as u64) as usize);
        }
        let wants: [(bool, bool); 3] = if closing {
            let mut w = [(false, false); 3];
            if self.handshake_confirmed && self.tx_ready(APP) {
                w[APP].0 = true;
            } else if self.is_client {
                // Holding Handshake keys means the server has them too.
                // Prefer them so a padded Initial can't crowd out the alert.
                let level = if self.tx_ready(HANDSHAKE) {
                    HANDSHAKE
                } else if self.tx_ready(APP) {
                    APP
                } else {
                    INITIAL
                };
                w[level].0 = self.tx_ready(level);
            } else {
                // RFC 9000 §10.2.3: until the server has received a Handshake
                // packet (and so still holds Initial keys) the client may not
                // have Handshake keys, so send the close at both levels. Not
                // ack-eliciting, so the server's Initial is not padded and
                // both packets share one datagram.
                w[INITIAL].0 = self.tx_ready(INITIAL);
                w[HANDSHAKE].0 = self.tx_ready(HANDSHAKE);
                if !w[INITIAL].0 && !w[HANDSHAKE].0 {
                    w[APP].0 = self.tx_ready(APP);
                }
            }
            w
        } else {
            [
                self.wants(now, INITIAL),
                self.wants(now, HANDSHAKE),
                self.wants(now, APP),
            ]
        };
        let mut pos = 0;
        let mut sent_handshake = false;
        for (sp, &(wanted, ack_eliciting)) in wants.iter().enumerate() {
            if !wanted {
                continue;
            }
            // A padded Initial occupies the whole datagram. Other levels are
            // sent on subsequent polls, avoiding an unprotected padding tail.
            let pad_to = if sp == INITIAL && (self.is_client || ack_eliciting)
                || (sp == APP && ack_eliciting && self.path_response.is_some())
            {
                MAX_DATAGRAM
            } else {
                0
            };
            let n = self.build_packet(now, sp, &mut out[pos..limit], pad_to, closing);
            if n > 0 && sp == HANDSHAKE {
                sent_handshake = true;
            }
            pos += n;
            if pos == limit || (sp == INITIAL && pad_to != 0 && n > 0) {
                break;
            }
        }
        if pos == 0 {
            return None;
        }
        if sent_handshake && self.is_client && !self.sent_handshake_packet {
            self.sent_handshake_packet = true;
            self.discard_space(INITIAL);
        }
        self.bytes_tx = self.bytes_tx.saturating_add(pos as u64);
        Some(pos)
    }

    /// Build one packet at `sp` into `buf`. Returns bytes written (0 if nothing).
    fn build_packet(
        &mut self,
        now: Instant,
        sp: usize,
        buf: &mut [u8],
        pad_to: usize,
        closing: bool,
    ) -> usize {
        if sp == APP && self.app.as_ref().unwrap().tx_phase_count >= AEAD_CONFIDENTIALITY_LIMIT {
            return 0;
        }
        let pn = self.spaces[sp].next_pn;
        if pn > crate::codec::VARINT_MAX || (sp != APP && pn >= AEAD_CONFIDENTIALITY_LIMIT) {
            return 0;
        }
        let pnl = packet::pn_len(pn, self.spaces[sp].largest_acked);
        // --- header ---
        let (hdr_len, len_at) = {
            let mut w = Writer::new(buf);
            let r: Result<(usize, usize), BufferFull> = (|| {
                if sp == APP {
                    let phase = self.app.as_ref().unwrap().tx_phase as u8;
                    w.u8(packet::FIXED_BIT | phase << packet::KEY_PHASE_SHIFT | (pnl as u8 - 1))?;
                    w.bytes(self.dcid.as_slice())?;
                    let at = w.len();
                    w.bytes(&pn.to_be_bytes()[8 - pnl..])?;
                    Ok((w.len(), at))
                } else {
                    let ty = if sp == INITIAL {
                        LongType::Initial
                    } else {
                        LongType::Handshake
                    };
                    w.u8(packet::LONG_HEADER_BIT
                        | packet::FIXED_BIT
                        | self.version.long_type(ty) << packet::LONG_TYPE_SHIFT
                        | (pnl as u8 - 1))?;
                    w.u32(self.version.wire())?;
                    w.u8(self.dcid.len() as u8)?;
                    w.bytes(self.dcid.as_slice())?;
                    w.u8(self.scid.len() as u8)?;
                    w.bytes(self.scid.as_slice())?;
                    if sp == INITIAL {
                        let tl = if self.is_client { self.token.len() } else { 0 };
                        w.varint(tl as u64)?;
                        w.bytes(&self.token[..tl])?;
                    }
                    let at = w.len();
                    w.u16(0)?; // 2-byte length placeholder
                    w.bytes(&pn.to_be_bytes()[8 - pnl..])?;
                    Ok((w.len(), at))
                }
            })();
            match r {
                Ok(v) => v,
                Err(_) => return 0,
            }
        };
        if buf.len() < hdr_len + TAG_LEN + MIN_BUILD_PAYLOAD {
            return 0;
        }
        let max_payload = buf.len() - hdr_len - TAG_LEN;
        let mut rec = SentPacket::EMPTY;
        let mut ack_eliciting = false;
        let mut padded = false;
        let mut ack_largest = None;
        let payload_len = {
            let (_, rest) = buf.split_at_mut(hdr_len);
            let mut w = Writer::new(&mut rest[..max_payload]);
            if closing {
                self.write_close(&mut w, sp);
            } else {
                // ACK
                if self.spaces[sp].ack_unsent && !self.spaces[sp].rx.is_empty() {
                    let delay = if sp == APP {
                        now.since(self.spaces[sp].largest_rx_time) >> ACK_DELAY_EXPONENT
                    } else {
                        0
                    };
                    let max = w.remaining().min(ACK_FRAME_BUDGET);
                    if let Ok(largest) =
                        frame::write_ack(&mut w, self.spaces[sp].rx.iter(), delay, max)
                    {
                        ack_largest = Some(largest);
                        let s = &mut self.spaces[sp];
                        s.ack_unsent = false;
                        s.ack_now = false;
                        s.ack_eliciting_rx = 0;
                        s.ack_deadline = None;
                    }
                }
                if self.ack_eliciting_pending(sp)
                    && self.can_send_ack_eliciting(sp)
                    && self.pacing_allows(now, sp)
                {
                    let before = w.len();
                    if sp == APP {
                        self.write_app_frames(&mut w, &mut rec);
                    } else {
                        self.write_crypto_frames(&mut w, sp, &mut rec);
                    }
                    if w.len() == before && self.spaces[sp].probes > 0 {
                        let _ = w.varint(frame::ty::PING);
                    }
                    ack_eliciting = w.len() > before;
                }
            }
            // Do not turn an empty packet into a padding-only packet.
            if w.is_empty() {
                return 0;
            }
            // Ensure enough bytes for header-protection sampling, and padding.
            let min_payload = packet::MAX_PN_LEN.saturating_sub(pnl);
            let target = pad_to
                .saturating_sub(hdr_len + TAG_LEN)
                .max(min_payload)
                .min(max_payload);
            if w.len() < target {
                padded = true;
                let n = target - w.len();
                let _ = w.skip(n);
            }
            w.len()
        };
        if payload_len == 0 {
            return 0;
        }
        let total = hdr_len + payload_len + TAG_LEN;
        if sp != APP {
            let l = (pnl + payload_len + TAG_LEN) as u16 | crate::codec::VARINT_2_PREFIX;
            buf[len_at..len_at + 2].copy_from_slice(&l.to_be_bytes());
        }
        // --- protect ---
        {
            let (header, rest) = buf.split_at_mut(hdr_len);
            let (payload, tail) = rest.split_at_mut(payload_len);
            let tag = match sp {
                APP => self.app.as_ref().unwrap().tx.seal(pn, header, payload),
                _ => self.keys[sp]
                    .as_ref()
                    .unwrap()
                    .tx
                    .packet
                    .seal(pn, header, payload),
            };
            tail[..TAG_LEN].copy_from_slice(&tag);
        }
        let pn_offset = hdr_len - pnl;
        match sp {
            APP => packet::protect_header(
                &mut buf[..total],
                pn_offset,
                pnl,
                &self.app.as_ref().unwrap().tx_hp,
            ),
            _ => packet::protect_header(
                &mut buf[..total],
                pn_offset,
                pnl,
                &self.keys[sp].as_ref().unwrap().tx.header,
            ),
        }
        // --- bookkeeping ---
        self.spaces[sp].next_pn += 1;
        self.stats.packets_sent += 1;
        if sp == APP {
            let a = self.app.as_mut().unwrap();
            if a.tx_phase_first_pn.is_none() {
                a.tx_phase_first_pn = Some(pn);
            }
            a.tx_phase_count += 1;
            // The ACK encoder always includes its largest acknowledged PN,
            // even if older ranges are omitted. Only mark an update confirmed
            // after emitting an ACK protected with the matching send keys.
            if a.tx_phase == a.rx_phase
                && ack_largest.is_some_and(|largest| largest >= a.rx_phase_first_pn)
            {
                a.rx_update_unacked = false;
            }
        }
        if !closing && (ack_eliciting || padded) {
            rec.used = true;
            rec.level = sp as u8;
            rec.ack_eliciting = ack_eliciting;
            rec.size = total as u16;
            rec.pn = pn;
            rec.time = now;
            let free = self.sent.iter().position(|p| !p.used);
            match free {
                Some(i) => {
                    // Capacity was checked before mutating frame state.
                    self.sent[i] = rec;
                    self.cc.on_sent(total as u64);
                }
                None => {
                    // Unreachable while the capacity checks above hold. If one
                    // ever breaks, send this datagram untracked and requeue its
                    // payload so loss of the datagram is still retransmitted
                    // instead of panicking.
                    debug_assert!(false, "sent-packet capacity invariant broken");
                    self.requeue_sent_payload(&rec);
                    self.record_ack_time(now);
                }
            }
        } else if !closing {
            // ACK-only packets are not tracked for recovery; conservatively
            // prevent persistent-congestion claims spanning their send time.
            self.record_ack_time(now);
        }
        if ack_eliciting {
            if self.spaces[sp].probes == 0 {
                // A two-packet burst, then wait for the sum of their pacing
                // intervals. ACK-only packets and genuine PTO probes are exempt.
                if self.pacing_at.is_none_or(|at| now >= at) {
                    self.pacing_credit = PACING_BURST;
                    self.pacing_at = None;
                }
                let delay = recovery::pacing_delay(total, self.rtt.smoothed, self.cc.window);
                self.pacing_at = Some(self.pacing_at.unwrap_or(now).max(now).add_us(delay));
                self.pacing_credit = self.pacing_credit.saturating_sub(1);
            }
            self.keepalive_pending = false;
            self.spaces[sp].last_ack_eliciting_tx = now;
            self.last_ack_eliciting_tx = now;
            if self.spaces[sp].probes > 0 {
                self.spaces[sp].probes -= 1;
            }
            if !self.ack_eliciting_since_rx {
                self.ack_eliciting_since_rx = true;
                self.reset_idle(now);
            }
        }
        total
    }

    fn write_close(&mut self, w: &mut Writer, sp: usize) {
        let Some((app, code_, ft, reason)) = self.close_err else {
            return;
        };
        let reason = reason.unwrap_or("");
        // Application closes must be hidden before 1-RTT (RFC 9000 §10.2.3).
        let n = if app && sp != APP {
            1 + crate::codec::varint_len(code::APPLICATION_ERROR) + 2
        } else {
            1 + crate::codec::varint_len(code_)
                + if app { 0 } else { crate::codec::varint_len(ft) }
                + crate::codec::varint_len(reason.len().min(frame::MAX_CLOSE_REASON_LEN) as u64)
                + reason.len().min(frame::MAX_CLOSE_REASON_LEN)
        };
        if w.remaining() < n {
            return;
        }
        let r = if app && sp != APP {
            frame::write_close(w, false, code::APPLICATION_ERROR, 0, b"")
        } else {
            frame::write_close(w, app, code_, ft, reason.as_bytes())
        };
        let _ = r;
    }

    fn write_crypto_frames(&mut self, w: &mut Writer, sp: usize, rec: &mut SentPacket) {
        while rec.ranges.len() < recovery::RANGES_PER_PACKET {
            let room = w.remaining();
            // Local minimum room before reserving CRYPTO header and data.
            if room < 8 {
                break;
            }
            let buf = &self.crypto_send[sp];
            let Some(c) = buf.next_chunk(
                room - frame::crypto_header_len(FRAME_OFFSET_ESTIMATE, room),
                u64::MAX,
                u64::MAX,
            ) else {
                break;
            };
            if c.len == 0 {
                break;
            }
            if frame::write_crypto_header(w, c.offset, c.len).is_err() {
                break;
            }
            let Ok(at) = w.skip(c.len) else { break };
            buf.copy_out(c.offset, &mut w.buf_mut()[at..at + c.len]);
            self.crypto_send[sp].on_sent(&c);
            let range = DataRange {
                kind: 1,
                fin: false,
                len: c.len as u16,
                offset: c.offset,
                stream_id: 0,
            };
            #[cfg(not(feature = "alloc"))]
            rec.ranges
                .push(range)
                .expect("packet range capacity checked");
            #[cfg(feature = "alloc")]
            rec.ranges.push(range);
        }
    }

    fn write_app_frames(&mut self, w: &mut Writer, rec: &mut SentPacket) {
        if self.handshake_done_state == Pending::Pending
            && w.varint(frame::ty::HANDSHAKE_DONE).is_ok()
        {
            self.handshake_done_state = Pending::Sent;
            rec.ctrl |= ctrl::HANDSHAKE_DONE;
        }
        if let Some(d) = self.path_response
            && w.remaining() >= frame::PATH_FRAME_LEN
        {
            let _ = w.varint(frame::ty::PATH_RESPONSE);
            let _ = w.bytes(&d);
            self.path_response = None;
        }
        if self.migration_ping && w.varint(frame::ty::PING).is_ok() {
            self.migration_ping = false;
        }
        // NEW_CONNECTION_ID: type, sequence, retire-prior-to (0), CID length, CID, token.
        if w.remaining()
            >= 1 + crate::codec::MAX_VARINT_LEN + 1 + 1 + LOCAL_CID_LEN + RESET_TOKEN_LEN
            && let Some(c) = self
                .local_ids
                .iter_mut()
                .flatten()
                .find(|c| c.pending == Pending::Pending)
        {
            let _ = w.varint(frame::ty::NEW_CONNECTION_ID);
            let _ = w.varint(c.seq);
            let _ = w.varint(0);
            let _ = w.u8(LOCAL_CID_LEN as u8);
            let _ = w.bytes(c.cid.as_slice());
            let _ = w.bytes(&c.token);
            c.pending = Pending::Sent;
            rec.ctrl |= ctrl::NEW_CID;
            rec.new_cid_seq = c.seq;
        }
        if rec.ctrl & ctrl::RETIRE_CID == 0
            && let Some(&seq) = self.retire_queue.front()
            && w.remaining() >= frame::ONE_VARINT_FRAME_LEN
        {
            let _ = w.varint(frame::ty::RETIRE_CONNECTION_ID);
            let _ = w.varint(seq);
            let _ = self.retire_queue.pop_front();
            rec.ctrl |= ctrl::RETIRE_CID;
            rec.retire_seq = seq;
        }
        if self.max_data_pending && w.remaining() >= frame::ONE_VARINT_FRAME_LEN {
            let _ = w.varint(frame::ty::MAX_DATA);
            let _ = w.varint(self.local_max_data);
            self.max_data_pending = false;
            rec.ctrl |= ctrl::MAX_DATA;
        }
        for t in 0..2 {
            if self.max_streams_pending[t] && w.remaining() >= frame::ONE_VARINT_FRAME_LEN {
                let _ = w.varint(if t == 0 {
                    frame::ty::MAX_STREAMS_BIDI
                } else {
                    frame::ty::MAX_STREAMS_UNI
                });
                let _ = w.varint(self.local_max_remote[t]);
                self.max_streams_pending[t] = false;
                rec.ctrl |= if t == 0 {
                    ctrl::MAX_STREAMS_BIDI
                } else {
                    ctrl::MAX_STREAMS_UNI
                };
            }
        }
        for (i, s) in self.streams.iter_mut().enumerate() {
            if !s.active || w.remaining() < frame::TWO_VARINT_FRAME_LEN {
                continue;
            }
            let bit = 1u32 << i;
            if s.reset == Pending::Pending && w.remaining() >= frame::THREE_VARINT_FRAME_LEN {
                let _ = w.varint(frame::ty::RESET_STREAM);
                let _ = w.varint(s.id);
                let _ = w.varint(s.reset_code);
                let _ = w.varint(s.reset_final);
                s.reset = Pending::Sent;
                rec.reset |= bit;
            }
            if s.stop == Pending::Pending && w.remaining() >= frame::TWO_VARINT_FRAME_LEN {
                let _ = w.varint(frame::ty::STOP_SENDING);
                let _ = w.varint(s.id);
                let _ = w.varint(s.stop_code);
                s.stop = Pending::Sent;
                rec.stop |= bit;
            }
            if s.msd_pending && w.remaining() >= frame::TWO_VARINT_FRAME_LEN {
                let _ = w.varint(frame::ty::MAX_STREAM_DATA);
                let _ = w.varint(s.id);
                let _ = w.varint(s.local_max);
                s.msd_pending = false;
                rec.max_stream_data |= bit;
            }
        }
        // Stream data, round-robin.
        for k in 0..S {
            if rec.ranges.len() == recovery::RANGES_PER_PACKET {
                break;
            }
            let i = (self.rr + k) % S;
            loop {
                if rec.ranges.len() == recovery::RANGES_PER_PACKET {
                    break;
                }
                let s = &self.streams[i];
                if !s.active || !s.can_send_data() {
                    break;
                }
                let room = w.remaining();
                let hdr = frame::stream_header_len(
                    s.id,
                    s.send.sent_offset().max(FRAME_OFFSET_ESTIMATE),
                    room,
                );
                if room <= hdr + 1 {
                    break;
                }
                let fresh_budget = self.peer_max_data.saturating_sub(self.data_sent);
                let Some(c): Option<Chunk> =
                    s.send.next_chunk(room - hdr, s.peer_max, fresh_budget)
                else {
                    break;
                };
                if frame::write_stream_header(w, s.id, c.offset, c.len, c.fin).is_err() {
                    break;
                }
                let Ok(at) = w.skip(c.len) else { break };
                s.send.copy_out(c.offset, &mut w.buf_mut()[at..at + c.len]);
                let id = s.id;
                self.streams[i].send.on_sent(&c);
                self.data_sent += c.fresh;
                let range = DataRange {
                    kind: 2,
                    fin: c.fin,
                    len: c.len as u16,
                    offset: c.offset,
                    stream_id: id,
                };
                #[cfg(not(feature = "alloc"))]
                rec.ranges
                    .push(range)
                    .expect("packet range capacity checked");
                #[cfg(feature = "alloc")]
                rec.ranges.push(range);
                if c.len == 0 {
                    break;
                }
            }
        }
        self.rr = (self.rr + 1) % S;
        if self.keepalive_pending && w.varint(frame::ty::PING).is_ok() {
            self.keepalive_pending = false;
        }
        if self.spaces[APP].probes > 0 && w.is_empty() {
            let _ = w.varint(frame::ty::PING);
        }
    }

    fn maybe_initiate_key_update(&mut self) {
        if !self.handshake_confirmed {
            return;
        }
        if let Some(a) = self.app.as_mut()
            && a.tx_phase_count >= KEY_UPDATE_INTERVAL
            && a.tx_phase_acked
            && !a.rx_update_unacked
            && a.tx_phase == a.rx_phase
        {
            a.rotate_tx();
        }
    }

    /// Start a key update now (RFC 9001 §6). Fails if the handshake is not
    /// confirmed or a previous update is still in progress (including a
    /// peer-initiated update for which we have not yet emitted an ACK).
    pub fn initiate_key_update(&mut self) -> Result<(), Error> {
        if !self.handshake_confirmed {
            return Err(Error::InvalidState);
        }
        let a = self.app.as_mut().ok_or(Error::InvalidState)?;
        if !a.tx_phase_acked || a.rx_update_unacked || a.tx_phase != a.rx_phase {
            return Err(Error::InvalidState);
        }
        a.rotate_tx();
        Ok(())
    }

    // ---------------------------------------------------------------------
    // Closing

    fn fail(&mut self, now: Instant, e: TransportError) {
        self.close_reason = Some(CloseReason::LocalError(e));
        self.start_closing(now, false, e.code, e.frame_type, e.reason);
    }

    fn start_closing(
        &mut self,
        now: Instant,
        app: bool,
        code_: u64,
        ft: u64,
        reason: &'static str,
    ) {
        if matches!(
            self.state,
            State::Closing | State::Draining | State::Closed | State::Idle
        ) {
            return;
        }
        self.close_err = Some((app, code_, ft, Some(reason)));
        self.state = State::Closing;
        self.close_send = true;
        // Keep closing/draining state for three PTOs (RFC 9000 §10.2).
        self.close_deadline = now.add_us(self.pto_duration().saturating_mul(3));
        // Bound occupancy of unauthenticated handshake slots, even on TLS errors.
        if let Some(deadline) = self.handshake_deadline {
            self.close_deadline = self.close_deadline.min(deadline);
        }
    }

    fn enter_draining(&mut self, now: Instant, reason: CloseReason) {
        if self.close_reason.is_none() {
            self.close_reason = Some(reason);
        }
        self.state = State::Draining;
        // Keep closing/draining state for three PTOs (RFC 9000 §10.2).
        self.close_deadline = now.add_us(self.pto_duration().saturating_mul(3));
        if let Some(deadline) = self.handshake_deadline {
            self.close_deadline = self.close_deadline.min(deadline);
        }
        self.clear_secrets();
    }

    /// Close the connection with an application error code.
    /// `code_` is clamped to 2^62-1 (the largest QUIC varint).
    pub fn close(&mut self, now: Instant, code_: u64, reason: &'static str) {
        if self.state == State::Idle {
            return;
        }
        let code_ = code_.min(crate::codec::VARINT_MAX);
        if self.close_reason.is_none() {
            self.close_reason = Some(CloseReason::Local { code: code_ });
        }
        self.start_closing(now, true, code_, 0, reason);
    }

    // ---------------------------------------------------------------------
    // Events

    /// Next pending application event.
    pub fn poll_event(&mut self) -> Option<Event> {
        if self.connected_event {
            self.connected_event = false;
            return Some(Event::Connected);
        }
        if self.confirmed_event && self.state != State::Handshake {
            self.confirmed_event = false;
            return Some(Event::HandshakeConfirmed);
        }
        for i in 0..S {
            let s = &mut self.streams[i];
            if !s.active {
                continue;
            }
            let id = StreamId(s.id);
            let ev = if core::mem::take(&mut s.ev_opened) {
                Some(Event::StreamOpened(id))
            } else if core::mem::take(&mut s.ev_reset) {
                Some(Event::StreamReset {
                    id,
                    code: s.peer_reset.unwrap_or(0),
                })
            } else if core::mem::take(&mut s.ev_stop) {
                Some(Event::StopSending {
                    id,
                    code: s.peer_stop.unwrap_or(0),
                })
            } else if core::mem::take(&mut s.ev_readable) {
                Some(Event::StreamReadable(id))
            } else if core::mem::take(&mut s.ev_writable) {
                Some(Event::StreamWritable(id))
            } else if core::mem::take(&mut s.ev_finished) {
                Some(Event::StreamFinished(id))
            } else {
                None
            };
            if let Some(ev) = ev {
                self.maybe_free(i);
                return Some(ev);
            }
        }
        if matches!(self.state, State::Closed | State::Draining | State::Closing)
            && !self.closed_reported
            && let Some(r) = self.close_reason
            && (self.state == State::Closed || !matches!(r, CloseReason::Local { .. }))
        {
            self.closed_reported = true;
            return Some(Event::Closed(r));
        }
        None
    }

    // ---------------------------------------------------------------------
    // Stream API

    fn open(&mut self, uni: bool) -> Result<StreamId, Error> {
        if self.state != State::Established {
            return Err(Error::InvalidState);
        }
        let t = uni as usize;
        if self.next_local[t] >= self.peer_max_streams[t] {
            return Err(Error::StreamLimit);
        }
        let active = self.streams.iter().filter(|s| s.active).count() as u64;
        let reserved = (self.local_max_remote[0]
            - self.remote_opened[0].min(self.local_max_remote[0]))
            + (self.local_max_remote[1] - self.remote_opened[1].min(self.local_max_remote[1]));
        if active + reserved >= S as u64 {
            return Err(Error::StreamLimit);
        }
        let slot = self
            .streams
            .iter()
            .position(|s| !s.active)
            .ok_or(Error::StreamLimit)?;
        let id = StreamId::new(self.next_local[t], !self.is_client, uni);
        let p = self.tls.peer_params().unwrap_or(TransportParams::DEFAULT);
        let peer_max = if uni {
            p.initial_max_stream_data_uni
        } else {
            p.initial_max_stream_data_bidi_remote
        };
        self.streams[slot].init(id.0, true, !uni, peer_max);
        self.next_local[t] += 1;
        Ok(id)
    }

    /// Open a bidirectional stream.
    pub fn open_bidi(&mut self) -> Result<StreamId, Error> {
        self.open(false)
    }
    /// Open a unidirectional (send-only) stream.
    pub fn open_uni(&mut self) -> Result<StreamId, Error> {
        self.open(true)
    }

    fn stream_mut(&mut self, id: StreamId) -> Result<usize, Error> {
        if self.state == State::Closed
            || self.state == State::Draining
            || self.state == State::Closing
        {
            return Err(Error::Closed);
        }
        self.find_stream(id.0).ok_or(Error::UnknownStream)
    }

    /// Queue data for sending. Returns how many bytes were accepted (may be
    /// fewer than `data.len()` if the send buffer is full; a
    /// [`Event::StreamWritable`] follows when space frees up).
    pub fn stream_write(&mut self, id: StreamId, data: &[u8], fin: bool) -> Result<usize, Error> {
        let i = self.stream_mut(id)?;
        let s = &mut self.streams[i];
        if !s.has_send {
            return Err(Error::StreamClosed);
        }
        if let Some(c) = s.peer_stop {
            return Err(Error::StopSending(c));
        }
        if s.send.fin || s.reset != Pending::None {
            return Err(Error::StreamClosed);
        }
        let n = s.send.write(data);
        if n < data.len() {
            s.want_writable = true;
        } else if fin {
            s.send.fin = true;
        }
        if n == 0 && !data.is_empty() {
            return Err(Error::WouldBlock);
        }
        Ok(n)
    }

    /// Mark the end of the stream's data.
    pub fn stream_finish(&mut self, id: StreamId) -> Result<(), Error> {
        self.stream_write(id, &[], true).map(|_| ())
    }

    /// Free send-buffer space on the stream.
    pub fn stream_send_capacity(&self, id: StreamId) -> Result<usize, Error> {
        let i = self.find_stream(id.0).ok_or(Error::UnknownStream)?;
        Ok(self.streams[i].send.free_space())
    }

    /// Read in-order data. Returns `(bytes, fin)`; `fin` is true once the
    /// whole stream has been read. Returns `WouldBlock` if nothing is available.
    pub fn stream_read(&mut self, id: StreamId, out: &mut [u8]) -> Result<(usize, bool), Error> {
        let i = self.stream_mut(id)?;
        let s = &mut self.streams[i];
        if !s.has_recv {
            return Err(Error::StreamClosed);
        }
        if let Some(c) = s.peer_reset {
            s.peer_reset_read = true;
            self.maybe_free(i);
            return Err(Error::StreamReset(c));
        }
        let (n, fin) = s.recv.read(out);
        if n == 0 && !fin {
            return Err(Error::WouldBlock);
        }
        if s.recv.fin_size.is_none() {
            let new_max = s.recv.read_offset() + B as u64;
            if new_max - s.local_max >= B as u64 / 2 {
                s.local_max = new_max;
                s.msd_pending = true;
            }
        }
        if fin {
            s.fin_read = true;
            s.ev_readable = false;
        }
        self.data_consumed += n as u64;
        self.update_max_data();
        if fin {
            self.maybe_free(i);
        }
        Ok((n, fin))
    }

    /// Abruptly end our sending side (RESET_STREAM).
    pub fn stream_reset(&mut self, id: StreamId, code_: u64) -> Result<(), Error> {
        if code_ > crate::codec::VARINT_MAX {
            return Err(Error::InvalidState);
        }
        let i = self.stream_mut(id)?;
        let s = &mut self.streams[i];
        if !s.has_send {
            return Err(Error::StreamClosed);
        }
        if s.reset == Pending::None && !s.send_done() {
            s.reset = Pending::Pending;
            s.reset_code = code_;
            s.reset_final = s.send.sent_offset();
        }
        Ok(())
    }

    /// Ask the peer to stop sending (STOP_SENDING); further data is discarded.
    pub fn stream_stop_sending(&mut self, id: StreamId, code_: u64) -> Result<(), Error> {
        if code_ > crate::codec::VARINT_MAX {
            return Err(Error::InvalidState);
        }
        let i = self.stream_mut(id)?;
        let s = &mut self.streams[i];
        if !s.has_recv {
            return Err(Error::StreamClosed);
        }
        if s.recv.is_finished() && s.peer_reset.is_none() {
            s.fin_read = true;
            s.ev_readable = false;
        }
        if s.stop == Pending::None && s.peer_reset.is_none() && !s.recv.is_finished() {
            s.stop = Pending::Pending;
            s.stop_code = code_;
            s.ev_readable = false;
            // Drop buffered data and return its credit.
            let mut tmp = [0u8; 64];
            loop {
                let (n, _) = s.recv.read(&mut tmp);
                if n == 0 {
                    break;
                }
                self.data_consumed += n as u64;
            }
            self.data_consumed += s.recv.discard_final();
            self.update_max_data();
        }
        self.maybe_free(i);
        Ok(())
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    static ALPN: [&[u8]; 1] = [b"regression"];
    static CFG: Config<'static> = Config::new(&ALPN);

    fn established() -> Connection<'static, 1, 64> {
        established_with::<48, 256>()
    }

    fn established_with<const P: usize, const M: usize>() -> Connection<'static, 1, 64, P, M> {
        let mut c = Connection::new();
        c.cfg = Some(&CFG);
        c.state = State::Established;
        c.address_validated = true;
        c.peer_validated_us = true;
        c.handshake_confirmed = true;
        let suite = crypto::CIPHER_SUITES[0];
        c.app = Some(AppKeys::new(
            Version::V1,
            TrafficSecret::from_slice(suite, &[1; crypto::MAX_HASH_LEN][..suite.hash_len()]),
            TrafficSecret::from_slice(suite, &[2; crypto::MAX_HASH_LEN][..suite.hash_len()]),
        ));
        c.tls.set_complete_for_test(false);
        c.cc = NewReno::new();
        c.rtt = Rtt::new(1000);
        c
    }

    #[test]
    fn chosen_version_validation() {
        let mut c = Connection::<1, 64>::new();
        assert!(c.validate_peer_version(None).is_ok()); // legacy v1
        c.version = Version::V2;
        assert!(
            c.validate_peer_version(Some(VersionInformation::local(Version::V2, false)))
                .is_ok()
        );
        assert_eq!(
            c.validate_peer_version(Some(VersionInformation::local(Version::V1, false)))
                .unwrap_err()
                .code,
            code::VERSION_NEGOTIATION_ERROR
        );
        assert_eq!(
            c.validate_peer_version(None).unwrap_err().code,
            code::VERSION_NEGOTIATION_ERROR
        );
    }

    #[test]
    fn probing_only_and_wrong_response_do_not_promote_candidate() {
        let mut c = established();
        c.rx_path = PathId(1);
        c.rx_datagram_len = MAX_DATAGRAM;
        let dcid = ConnectionId::new(&[8; 8]).unwrap();
        c.active_rx_cid = dcid;
        let mut challenge = [4; 9];
        challenge[0] = frame::ty::PATH_CHALLENGE as u8;
        c.on_path_packet(Instant(1), dcid, 1, &challenge).unwrap();
        assert_eq!(c.active_path(), PathId::INITIAL);
        let mut out = [0; MAX_DATAGRAM];
        assert_eq!(c.poll_path_probe(Instant(1), &mut out), Some(MAX_DATAGRAM));
        let (token, padded) = c.candidate.unwrap().tokens[0].unwrap();
        assert!(padded);
        let mut response = [0; 9];
        response[0] = frame::ty::PATH_RESPONSE as u8;
        response[1..].copy_from_slice(&token);
        response[1] ^= 1;
        c.on_path_packet(Instant(2), dcid, 2, &response).unwrap();
        assert!(!c.candidate.unwrap().mtu_validated);
        response[1] ^= 1;
        c.on_path_packet(Instant(3), dcid, 3, &response).unwrap();
        assert!(c.candidate.unwrap().mtu_validated);
        assert_eq!(
            c.active_path(),
            PathId::INITIAL,
            "probing alone must not migrate"
        );
        c.on_path_packet(Instant(4), dcid, 4, &[frame::ty::PING as u8])
            .unwrap();
        assert_eq!(c.active_path(), PathId(1));
        assert_eq!(c.candidate_path(), None);
    }

    #[test]
    fn stale_crypto_allows_duplicates_not_new_data() {
        let mut c = established();
        c.crypto_rx_off[INITIAL] = 10;
        c.crypto_rx_off[HANDSHAKE] = 20;
        assert!(c.on_crypto(Instant(0), INITIAL, 9, &[1]).is_ok());
        assert!(c.on_crypto(Instant(0), HANDSHAKE, 18, &[1, 2]).is_ok());
        assert_eq!(
            c.on_crypto(Instant(0), INITIAL, 9, &[1, 2])
                .unwrap_err()
                .code,
            code::PROTOCOL_VIOLATION
        );
        assert_eq!(
            c.on_crypto(Instant(0), HANDSHAKE, 20, &[1])
                .unwrap_err()
                .code,
            code::PROTOCOL_VIOLATION
        );
    }

    #[test]
    fn excess_crypto_at_level_transition_is_protocol_violation() {
        let mut client_cfg = Config::new(&ALPN);
        client_cfg.peer_auth = PeerAuth::InsecureAcceptAnyServer;
        let mut client = Connection::<1, 64>::new();
        client
            .connect(&client_cfg, Instant(0), |b| b.fill(7))
            .unwrap();
        let n = client.crypto_send[INITIAL].written() as usize;
        let mut flight = [0u8; CRYPTO_SEND + 1];
        client.crypto_send[INITIAL].copy_out(0, &mut flight[..n]);

        let identity = crate::auth::test_identity(9);
        let mut server_cfg = Config::new(&ALPN);
        server_cfg.identity = Some(&identity);
        let mut server = Connection::<1, 64>::new();
        server.reinit(&server_cfg, false, Instant(0)).unwrap();
        server.encode_local_tp();
        server.tls.start_server([8; 32], [9; 32]);
        // The extra byte can be contiguous or separated by a gap; either
        // must be rejected when the Initial CRYPTO level is closed.
        server
            .on_crypto(Instant(0), INITIAL, n as u64 + 2, &[1])
            .unwrap();
        let err = server
            .on_crypto(Instant(0), INITIAL, 0, &flight[..n])
            .unwrap_err();
        assert_eq!(err.code, code::PROTOCOL_VIOLATION);
        assert_eq!(err.reason, "extra handshake data");
    }

    #[test]
    fn post_handshake_crypto_reassembles_and_rejects_forbidden_messages() {
        let mut c = established();
        c.is_client = true;
        c.tls.set_complete_for_test(true);
        // Two well-formed tickets; the second is coalesced with the tail
        // of the first, and the first header arrives out of order.
        let ticket = [4, 0, 0, 14, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0];
        let mut both = [0u8; 36];
        both[..18].copy_from_slice(&ticket);
        both[18..].copy_from_slice(&ticket);
        c.on_crypto(Instant(0), APP, 2, &both[2..]).unwrap();
        assert_eq!(c.crypto_rx_off[APP], 0);
        c.on_crypto(Instant(0), APP, 0, &both[..4]).unwrap();
        assert_eq!(c.crypto_rx_off[APP], 36);
        assert!(!c.crypto_rx.has_unconsumed());
        c.on_crypto(Instant(0), APP, 0, &ticket).unwrap();
        assert_eq!(c.crypto_rx_off[APP], 36);
        c.on_crypto(Instant(0), APP, 36, &[13, 0]).unwrap();
        let err = c
            .on_crypto(Instant(0), APP, 38, &[0, 3, 0, 0, 0])
            .unwrap_err();
        assert_eq!(err.code, code::PROTOCOL_VIOLATION);
    }

    #[test]
    fn tls_key_update_is_forbidden_in_both_roles() {
        for is_client in [true, false] {
            let mut c = established();
            c.is_client = is_client;
            c.tls.set_complete_for_test(is_client);
            let err = c
                .on_crypto(Instant(0), APP, 0, &[24, 0, 0, 1, 0])
                .unwrap_err();
            assert_eq!(
                err.code,
                code::CRYPTO_ERROR + crate::tls::alert::UNEXPECTED_MESSAGE as u64
            );
        }
    }

    #[test]
    fn post_handshake_crypto_is_bounded() {
        let mut c = established();
        c.is_client = true;
        c.tls.set_complete_for_test(true);
        let err = c
            .on_crypto(Instant(0), APP, CRYPTO_RECV as u64, &[1])
            .unwrap_err();
        assert_eq!(err.code, code::CRYPTO_BUFFER_EXCEEDED);
        // Declared body is a whole receive window, plus a four-byte header.
        let len = (CRYPTO_RECV as u32).to_be_bytes();
        let err = c
            .on_crypto(Instant(0), APP, 0, &[4, len[1], len[2], len[3]])
            .unwrap_err();
        assert_eq!(err.code, code::CRYPTO_BUFFER_EXCEEDED);
    }

    // Authenticate with the actual next receive key, bypassing only header
    // protection, to exercise the update gate rather than forging state.
    fn receive_next_phase(
        c: &mut Connection<'_, 1, 64>,
        pn: u64,
        corrupt: bool,
    ) -> Result<(), PacketError> {
        let a = c.app.as_ref().unwrap();
        let first = 0x40 | (((!a.rx_phase) as u8) << 2);
        let header = [first];
        let mut payload = [1u8]; // PING
        let mut tag = a.next_rx.seal(pn, &header, &mut payload);
        if corrupt {
            tag[0] ^= 1;
        }
        c.open_1rtt(Instant(1), first, pn, &header, &mut payload, &tag)
    }

    #[test]
    fn reordered_key_generation_boundaries() {
        let mut c = established();
        fn current(c: &mut Connection<'_, 1, 64>, pn: u64) -> Result<(), PacketError> {
            let a = c.app.as_ref().unwrap();
            let first = 0x40 | ((a.rx_phase as u8) << 2);
            let header = [first];
            let mut payload = [1];
            let tag = a.rx.seal(pn, &header, &mut payload);
            c.open_1rtt(Instant(1), first, pn, &header, &mut payload, &tag)
        }
        assert!(current(&mut c, 5).is_ok());
        assert!(matches!(receive_next_phase(&mut c, 4, false),
            Err(PacketError::Fatal(e)) if e.code == code::KEY_UPDATE_ERROR));
        assert!(receive_next_phase(&mut c, 10, false).is_ok());
        assert!(current(&mut c, 8).is_ok());
        assert_eq!(c.app.as_ref().unwrap().rx_phase_first_pn, 8);
        assert_eq!(c.app.as_ref().unwrap().rx_phase_max_pn, Some(10));
        // A delayed old-generation packet extends the known old boundary.
        let a = c.app.as_ref().unwrap();
        let first = 0x40 | (((!a.rx_phase) as u8) << 2);
        let mut payload = [1];
        let tag = a.prev_rx.as_ref().unwrap().seal(7, &[first], &mut payload);
        assert!(
            c.open_1rtt(Instant(2), first, 7, &[first], &mut payload, &tag)
                .is_ok()
        );
        assert!(matches!(current(&mut c, 6),
            Err(PacketError::Fatal(e)) if e.code == code::KEY_UPDATE_ERROR));
        assert_eq!(c.stats.key_updates, 1);
    }

    #[test]
    fn reset_stream_final_size_survives_slot_reuse() {
        let mut c = established();
        c.local_max_remote[1] = 1;
        c.local_max_data = 64;
        let id = StreamId::new(0, false, true);
        c.on_reset_stream(id.0, 7, 10).unwrap();
        assert_eq!(
            c.on_stream(id.0, 10, &[1], false).unwrap_err().code,
            code::FINAL_SIZE_ERROR
        );
        assert_eq!(
            c.on_stream(id.0, 5, &[], true).unwrap_err().code,
            code::FINAL_SIZE_ERROR
        );
        c.on_stream(id.0, 0, &[1; 10], true).unwrap();
        assert_eq!(c.stream_read(id, &mut [0; 1]), Err(Error::StreamReset(7)));
        while c.poll_event().is_some() {}
        assert!(c.find_stream(id.0).is_none());
        assert_eq!(
            c.on_stream(id.0, 11, &[], false).unwrap_err().code,
            code::FINAL_SIZE_ERROR
        );
        assert_eq!(
            c.on_reset_stream(id.0, 7, 9).unwrap_err().code,
            code::FINAL_SIZE_ERROR
        );
        c.on_reset_stream(id.0, 7, 10).unwrap();
    }

    #[test]
    fn reset_token_is_bound_to_candidate_and_retired_on_abandon() {
        let mut c = established();
        c.dcid = ConnectionId::new(&[1; 8]).unwrap();
        c.peer_reset_token = Some([8; RESET_TOKEN_LEN]);
        c.spare_cid = Some((1, ConnectionId::new(&[2; 8]).unwrap(), [9; RESET_TOKEN_LEN]));
        let path = PathId(1);
        let mut candidate = CandidatePath::new(path, false, c.dcid, true, Instant(0), 1000);
        candidate.fresh_seq = Some(1);
        candidate.tx = 100;
        c.candidate = Some(candidate);
        let mut reset = [0x40; 32];
        reset[32 - RESET_TOKEN_LEN..].fill(9);
        assert!(!c.try_stateless_reset(Instant(1), c.active_path, &reset));
        c.abandon_candidate(Instant(2));
        assert!(!c.try_stateless_reset(Instant(3), path, &reset));
        assert!(c.spare_cid.is_none());
        assert!(c.retired_peer_cids.contains(1));
        // New candidate with another actually used CID.
        c.spare_cid = Some((
            2,
            ConnectionId::new(&[3; 8]).unwrap(),
            [10; RESET_TOKEN_LEN],
        ));
        candidate.fresh_seq = Some(2);
        c.candidate = Some(candidate);
        reset[32 - RESET_TOKEN_LEN..].fill(10);
        assert!(c.try_stateless_reset(Instant(4), path, &reset));
        assert_eq!(c.close_reason(), Some(CloseReason::StatelessReset));
    }

    #[test]
    fn cid_retransmission_requires_same_token() {
        let mut c = established();
        c.dcid = ConnectionId::new(&[1; 8]).unwrap();
        c.on_new_cid(1, 0, &[2; 8], [3; RESET_TOKEN_LEN]).unwrap();
        c.on_new_cid(1, 0, &[2; 8], [3; RESET_TOKEN_LEN]).unwrap();
        assert_eq!(
            c.on_new_cid(1, 0, &[2; 8], [4; RESET_TOKEN_LEN])
                .unwrap_err()
                .code,
            code::PROTOCOL_VIOLATION
        );
    }

    #[test]
    fn pacing_bounds_burst_and_exempts_real_pto() {
        let mut c = established();
        let mut out = [0; MAX_DATAGRAM];
        let now = Instant(1000);
        for _ in 0..PACING_BURST {
            c.keepalive_pending = true;
            assert!(c.poll_transmit(now, &mut out).is_some());
        }
        c.keepalive_pending = true;
        assert!(c.poll_transmit(now, &mut out).is_none());
        let next = c.pacing_at.unwrap();
        assert!(next > now);
        assert_eq!(c.poll_timeout(), Some(next));
        c.spaces[APP].probes = 1;
        assert!(c.poll_transmit(now, &mut out).is_some());
        assert_eq!(c.spaces[APP].probes, 0);
        c.keepalive_pending = true;
        c.handle_timeout(next);
        assert!(c.poll_transmit(next, &mut out).is_some());
    }

    #[test]
    fn keepalive_uses_ordinary_congestion_budget() {
        static KEEPALIVE_CFG: Config<'static> = {
            let mut cfg = Config::new(&ALPN);
            cfg.keep_alive_ms = 1;
            cfg
        };
        let mut c = established();
        c.cfg = Some(&KEEPALIVE_CFG);
        c.cc.window = 0;
        let now = Instant(1000);
        c.handle_timeout(now);
        assert!(c.keepalive_pending);
        assert_eq!(c.spaces[APP].probes, 0);
        assert!(c.poll_transmit(now, &mut [0; MAX_DATAGRAM]).is_none());
        c.cc.window = recovery::INITIAL_WINDOW;
        assert!(c.poll_transmit(now, &mut [0; MAX_DATAGRAM]).is_some());
        assert!(!c.keepalive_pending);
    }

    #[test]
    fn failed_handshake_closing_is_bounded_by_deadline() {
        let mut c = established();
        c.state = State::Handshake;
        c.handshake_deadline = Some(Instant(100));
        c.fail(Instant(90), TransportError::internal("test"));
        assert_eq!(c.poll_timeout(), Some(Instant(100)));
        c.handle_timeout(Instant(100));
        assert!(c.is_closed());
    }

    #[test]
    fn consecutive_peer_key_updates_need_ack() {
        let mut c = established();
        assert!(receive_next_phase(&mut c, 10, false).is_ok());
        assert!(c.app.as_ref().unwrap().rx_update_unacked);
        assert!(matches!(
            receive_next_phase(&mut c, 11, true),
            Err(PacketError::Drop)
        ));
        assert!(
            matches!(receive_next_phase(&mut c, 11, false), Err(PacketError::Fatal(e)) if e.code == code::KEY_UPDATE_ERROR)
        );
        assert_eq!(c.stats.key_updates, 1);
    }

    #[test]
    fn ack_of_current_phase_allows_another_peer_update() {
        let mut c = established();
        assert!(receive_next_phase(&mut c, 10, false).is_ok());
        let mut out = [0u8; MAX_DATAGRAM];
        // An ACK for an older packet does not confirm the update.
        assert!(c.spaces[APP].rx.insert(9, 10));
        c.spaces[APP].ack_unsent = true;
        c.spaces[APP].ack_now = true;
        assert!(c.poll_transmit(Instant(2), &mut out).is_some());
        assert!(c.app.as_ref().unwrap().rx_update_unacked);
        // ACK a packet in the new phase, using updated send keys.
        assert!(c.spaces[APP].rx.insert(10, 11));
        c.spaces[APP].ack_unsent = true;
        c.spaces[APP].ack_now = true;
        assert!(c.poll_transmit(Instant(3), &mut out).is_some());
        assert!(!c.app.as_ref().unwrap().rx_update_unacked);
        assert!(receive_next_phase(&mut c, 11, false).is_ok());
        assert_eq!(c.stats.key_updates, 2);
    }

    #[test]
    fn local_key_update_response_is_not_a_second_peer_update() {
        let mut c = established();
        c.app.as_mut().unwrap().tx_phase_acked = true;
        c.initiate_key_update().unwrap();
        assert!(receive_next_phase(&mut c, 10, false).is_ok());
        assert!(!c.app.as_ref().unwrap().rx_update_unacked);
        assert_eq!(
            c.app.as_ref().unwrap().tx_phase,
            c.app.as_ref().unwrap().rx_phase
        );
    }

    #[test]
    fn invalid_client_sni_rejected_before_rng() {
        let mut cfg = Config::new(&ALPN);
        cfg.peer_auth = PeerAuth::InsecureAcceptAnyServer;
        cfg.server_name = Some("example.com.");
        let mut c = Connection::<1, 64>::new();
        assert_eq!(
            c.connect(&cfg, Instant(0), |_| panic!(
                "RNG called for invalid config"
            )),
            Err(Error::InvalidConfig("invalid SNI hostname"))
        );
    }

    #[test]
    fn ack_history_keeps_latest_send_times_when_full() {
        let mut c = established();
        for i in 1..=MAX_SENT {
            c.record_ack_time(Instant(i as u64));
        }
        c.record_ack_time(Instant(0));
        assert_eq!(c.ack_history_floor, Some(Instant(0)));
        assert_eq!(c.ack_history.len(), MAX_SENT);
        assert!(c.ack_history.contains(&Instant(1)));
        c.record_ack_time(Instant(MAX_SENT as u64 + 1));
        assert_eq!(c.ack_history_floor, Some(Instant(1)));
        assert!(!c.ack_history.contains(&Instant(1)));
        assert!(c.ack_history.contains(&Instant(MAX_SENT as u64 + 1)));
    }

    #[test]
    fn ack_history_can_exceed_u8_capacity() {
        let mut c = established_with::<300, 8>();
        for i in 0..300 {
            c.record_ack_time(Instant(i));
        }
        assert_eq!(c.ack_history.len(), 300);
        c.record_ack_time(Instant(300));
        assert_eq!(c.ack_history.len(), 300);
        assert_eq!(c.ack_history_floor, Some(Instant(0)));
        assert!(c.ack_history.contains(&Instant(300)));
    }

    #[test]
    fn retirement_queue_preserves_fifo_after_pop_and_requeue() {
        let mut c = established();
        c.retire_outstanding = 3;
        c.requeue_retire(10);
        c.requeue_retire(20);
        c.requeue_retire(30);
        let mut out = [0; 8];
        let mut w = Writer::new(&mut out);
        let mut rec = SentPacket::EMPTY;
        c.write_app_frames(&mut w, &mut rec);
        assert_eq!(rec.ctrl & ctrl::RETIRE_CID, 0);
        assert_eq!(c.retire_queue.front(), Some(&10));
        let mut out = [0; 9];
        let mut w = Writer::new(&mut out);
        c.write_app_frames(&mut w, &mut rec);
        assert_eq!(rec.retire_seq, 10);
        assert_ne!(rec.ctrl & ctrl::RETIRE_CID, 0);
        c.requeue_retire(10); // lost in flight
        assert!(c.retire_queue.iter().copied().eq([20, 30, 10]));
        assert_eq!(c.retire_outstanding, 3);
    }

    #[test]
    fn retirement_queue_rejects_new_entries_at_capacity() {
        let mut c = established();
        for seq in 0..RETIRE_LIMIT as u64 {
            c.queue_retire(seq).unwrap();
        }
        assert_eq!(
            c.queue_retire(RETIRE_LIMIT as u64).unwrap_err().code,
            code::CONNECTION_ID_LIMIT_ERROR
        );
        assert_eq!(c.retire_outstanding as usize, RETIRE_LIMIT);
        assert!(c.retire_queue.iter().copied().eq(0..RETIRE_LIMIT as u64));
    }

    #[test]
    fn stream_frames_respect_packet_range_capacity() {
        let mut c = Connection::<4, 64, 48, 8>::new();
        c.peer_max_data = 64;
        for (i, stream) in c.streams.iter_mut().enumerate() {
            stream.init((i * 4) as u64, true, true, 64);
            assert_eq!(stream.send.write(&[i as u8]), 1);
        }
        let mut out = [0; MAX_DATAGRAM];
        let mut w = Writer::new(&mut out);
        let mut rec = SentPacket::EMPTY;
        c.write_app_frames(&mut w, &mut rec);
        assert_eq!(rec.ranges.len(), recovery::RANGES_PER_PACKET);
        assert_eq!(c.data_sent, recovery::RANGES_PER_PACKET as u64);

        let mut w = Writer::new(&mut out);
        let mut rec = SentPacket::EMPTY;
        c.write_app_frames(&mut w, &mut rec);
        assert_eq!(rec.ranges.len(), 1);
        assert_eq!(c.data_sent, 4);
    }

    #[test]
    fn full_normal_table_still_sends_pto_probe() {
        check_pto_reserve::<20, 8>();
        check_pto_reserve::<48, 256>();
        check_pto_reserve::<300, 8>();
    }

    fn check_pto_reserve<const P: usize, const M: usize>() {
        let mut c = established_with::<P, M>();
        // Isolate tracking capacity from the congestion window for this test.
        c.cc.window = (P as u64 + 1) * MAX_DATAGRAM as u64;
        let normal = P - PTO_RESERVE;
        for (i, p) in c.sent[..normal].iter_mut().enumerate() {
            *p = SentPacket {
                used: true,
                level: APP as u8,
                ack_eliciting: true,
                size: 100,
                pn: i as u64,
                time: Instant(1000),
                ..SentPacket::EMPTY
            };
            c.cc.on_sent(100);
        }
        c.spaces[APP].next_pn = normal as u64;
        assert!(!c.can_send_ack_eliciting(APP));
        c.on_loss_timeout(Instant(10_000));
        assert!(c.can_send_ack_eliciting(APP));
        let mut out = [0; MAX_DATAGRAM];
        assert!(c.poll_transmit(Instant(10_000), &mut out).is_some());
        assert_eq!(c.sent.iter().filter(|p| p.used).count(), normal + 1);
        assert_eq!(c.stats.packets_lost, 0);
        // ACK the probe; older outstanding packets can now be declared lost.
        let mut ack = [0; 32];
        let mut w = Writer::new(&mut ack);
        let pn = normal as u64;
        frame::write_ack(&mut w, core::iter::once(pn..pn + 1), 0, 32).unwrap();
        let mut r = Reader::new(w.written());
        let (Frame::Ack(a), _) = frame::parse(&mut r).unwrap() else {
            panic!()
        };
        c.on_ack(Instant(20_000), APP, &a).unwrap();
        assert!(c.sent[..normal].iter().any(|p| !p.used));
        assert!(c.can_send_ack_eliciting(APP));
    }

    #[test]
    fn total_probe_reserve_exhaustion_closes_without_declaring_loss() {
        let mut c = established();
        c.sent.fill(SentPacket {
            used: true,
            level: APP as u8,
            ack_eliciting: true,
            size: 100,
            time: Instant(1000),
            ..SentPacket::EMPTY
        });
        c.on_loss_timeout(Instant(10_000));
        assert_eq!(c.state, State::Closing);
        assert_eq!(c.stats.packets_lost, 0);
        assert_eq!(c.stats().recovery_capacity_exhaustions, 1);
    }

    #[test]
    fn zero_length_fin_is_observable_and_retired_slot_references_are_cleared() {
        let mut c = established();
        c.streams[0].init(2, false, true, 0);
        c.streams[0].recv.fin_size = Some(0);
        c.streams[0].ev_readable = true;
        c.sent[0].used = true;
        c.sent[0].reset = 1;
        c.sent[0].stop = 1;
        c.sent[0].max_stream_data = 1;
        assert_eq!(c.poll_event(), Some(Event::StreamReadable(StreamId(2))));
        assert!(c.streams[0].active);
        assert_eq!(c.stream_read(StreamId(2), &mut []), Ok((0, true)));
        assert!(!c.streams[0].active);
        assert_eq!(
            (c.sent[0].reset, c.sent[0].stop, c.sent[0].max_stream_data),
            (0, 0, 0)
        );
    }

    #[test]
    fn stream_controls_are_not_partially_serialized() {
        let mut c = established();
        let s = &mut c.streams[0];
        s.init(1 << 30, true, true, 64);
        s.reset = Pending::Pending;
        s.reset_code = crate::codec::VARINT_MAX;
        s.reset_final = crate::codec::VARINT_MAX;
        s.stop = Pending::Pending;
        s.stop_code = crate::codec::VARINT_MAX;
        s.msd_pending = true;
        let mut rec = SentPacket::EMPTY;
        let mut out = [0; 25];
        let mut w = Writer::new(&mut out);
        c.write_app_frames(&mut w, &mut rec);
        let mut r = Reader::new(w.written());
        assert!(matches!(
            frame::parse(&mut r),
            Ok((Frame::ResetStream { .. }, _))
        ));
        assert!(r.is_empty());
        assert_eq!(rec.reset, 1);
        assert_eq!(rec.stop, 0);
        assert_eq!(c.streams[0].stop, Pending::Pending);
        assert!(c.streams[0].msd_pending);
    }

    #[test]
    fn acknowledged_packet_inside_loss_interval_prevents_persistent_congestion() {
        let mut c = established();
        c.rtt.update(1000, 0, true, 0);
        c.first_rtt_sample_at = Some(Instant(1));
        c.peer_max_ack_delay_us = 0;
        c.spaces[APP].largest_acked = Some(3);
        for (i, t) in [1000, 10_000].into_iter().enumerate() {
            c.sent[i] = SentPacket {
                used: true,
                level: APP as u8,
                ack_eliciting: true,
                size: 100,
                pn: i as u64,
                time: Instant(t),
                ..SentPacket::EMPTY
            };
            c.cc.on_sent(100);
        }
        c.record_ack_time(Instant(5000));
        c.detect_lost(Instant(30_000), APP);
        assert_eq!(c.stats.packets_lost, 2);
        assert!(c.cc.window > recovery::MIN_WINDOW);
    }

    #[test]
    fn aead_limit_closes_before_encrypting_with_exhausted_key() {
        let mut c = established();
        c.app.as_mut().unwrap().tx_phase_count = AEAD_CONFIDENTIALITY_LIMIT - 1;
        let mut out = [0; MAX_DATAGRAM];
        assert!(c.poll_transmit(Instant(1000), &mut out).is_some());
        assert!(
            matches!(c.close_reason(), Some(CloseReason::LocalError(e)) if e.code == code::AEAD_LIMIT_REACHED)
        );
        assert_eq!(
            c.app.as_ref().unwrap().tx_phase_count,
            AEAD_CONFIDENTIALITY_LIMIT
        );
        c.close_send = true;
        assert!(c.poll_transmit(Instant(1001), &mut out).is_none());
    }

    fn track_sent(c: &mut Connection<'static, 1, 64>, pn: u64, t: u64) -> usize {
        let i = c.sent.iter().position(|p| !p.used).unwrap();
        c.sent[i] = SentPacket {
            used: true,
            level: APP as u8,
            ack_eliciting: true,
            size: MAX_DATAGRAM as u16,
            pn,
            time: Instant(t),
            ..SentPacket::EMPTY
        };
        c.cc.on_sent(MAX_DATAGRAM as u64);
        i
    }

    #[test]
    fn idle_sender_is_app_limited_and_window_does_not_grow() {
        let mut c = established();
        let mut out = [0; MAX_DATAGRAM];
        while c.poll_transmit(Instant(1000), &mut out).is_some() {}
        assert!(c.cc.app_limited);
        let window = c.cc.window;
        let i = track_sent(&mut c, 1000, 1000);
        c.on_packet_acked(i);
        assert_eq!(c.cc.window, window);
    }

    #[test]
    fn cwnd_blocked_sender_grows_window() {
        let mut c = established();
        let mut out = [0; MAX_DATAGRAM];
        c.keepalive_pending = true;
        c.cc.in_flight = c.cc.window;
        assert!(c.poll_transmit(Instant(1000), &mut out).is_none());
        assert!(!c.cc.app_limited);
        let window = c.cc.window;
        let i = track_sent(&mut c, 1000, 1000);
        c.on_packet_acked(i);
        assert!(c.cc.window > window);
    }

    #[test]
    fn pacing_blocked_sender_is_not_app_limited() {
        let mut c = established();
        let mut out = [0; MAX_DATAGRAM];
        c.cc.app_limited = true;
        c.keepalive_pending = true;
        c.pacing_credit = 0;
        c.pacing_at = Some(Instant(5000));
        assert!(c.cc.available() >= MAX_DATAGRAM as u64);
        assert!(c.poll_transmit(Instant(1000), &mut out).is_none());
        assert!(!c.cc.app_limited);
    }

    #[test]
    fn rng_rejection_and_default_client_auth() {
        let mut c = Connection::<1, 64>::new();
        assert!(matches!(
            c.connect(&CFG, Instant(0), |b| b.fill(7)),
            Err(Error::InvalidConfig(_))
        ));
        // The seed is also the P-256 scalar, so zero is resampled.
        let mut scalar = [0; 32];
        let mut retries = 0;
        assert!(valid_scalar(&mut scalar, &mut |b: &mut [u8]| {
            retries += 1;
            b.fill(7);
        }));
        assert_eq!(retries, usize::from(cfg!(feature = "secp256r1")));
        let mut scalar = [0; 32];
        assert_eq!(
            valid_scalar(&mut scalar, &mut |b: &mut [u8]| b.fill(0)),
            !cfg!(feature = "secp256r1")
        );
    }
}

#[cfg(test)]
#[path = "fuzz_tests.rs"]
mod fuzz_tests;
