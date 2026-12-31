//! Server-side datagram routing: stateless helpers plus a thin [`Endpoint`].
//!
//! Use the helpers ([`peek`], [`write_version_negotiation`]) if you manage
//! connections yourself, or [`Endpoint`] to have them routed for you.

use crate::config::Config;
use crate::connection::{Connection, Event, MIN_STATELESS_RESET_LEN};
use crate::entropy::FillResult;
use crate::packet::MIN_INITIAL_SIZE;
use crate::transport_params::MAX_UDP_PAYLOAD_SIZE;
use crate::types::{ConnectionId, Error, Instant, LOCAL_CID_LEN};
use core::hash::Hash;
use core::net::SocketAddr;
use defmt_or_log::trace;

mod retry;
mod routing;
mod store;

pub use retry::{RetryTokens, TokenCheck};
pub use routing::{Route, peek, write_version_negotiation};
#[cfg(feature = "alloc")]
pub use store::HeapStore;
pub use store::{ArrayStore, Slot, SlotStore};

/// Handle to a connection inside an [`Endpoint`]: a slot index plus a
/// generation, so a handle to a released connection never reaches its successor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ConnHandle(usize, u64);

/// Outcome of [`Endpoint::handle_datagram`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Handled {
    /// Delivered to an existing connection.
    Delivered(ConnHandle),
    /// A new connection was created.
    Accepted(ConnHandle),
    /// A Version Negotiation or Retry reply of this length was written to
    /// `reply`; send it back to the datagram's source.
    Reply(usize),
    /// Dropped (unroutable, or no free connection slot).
    Dropped,
}

/// Datagrams an [`Endpoint`] dropped before any connection processed them,
/// by reason. Packets a connection receives and drops are counted in that
/// connection's [`Stats::dropped`](crate::Stats::dropped) instead.
/// With the `defmt` or `log` feature each drop is also logged at trace level.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub struct EndpointDrops {
    /// No connection uses the destination connection ID (or the header did
    /// not parse), and the datagram is not a stateless reset.
    pub unroutable: u64,
    /// Unsupported QUIC version, and no Version Negotiation reply was due
    /// or it did not fit `reply`.
    pub unsupported_version: u64,
    /// An Initial that cannot open a connection: datagram under 1200 bytes,
    /// over `Config::max_udp_payload_size`, or a destination connection ID
    /// shorter than 8 bytes.
    pub unacceptable_initial: u64,
    /// A known connection ID from an address that the connection is not
    /// using or validating (one new address is validated at a time, plus two
    /// for each additional multipath path and NAT traversal attempt). When
    /// the connection itself refused the new path, it also counts the
    /// datagram as [`DropReason::WrongPath`](crate::DropReason::WrongPath).
    pub wrong_address: u64,
    /// An Initial whose Retry token failed validation.
    pub invalid_token: u64,
    /// A Retry was due but not sent: the Retry budget
    /// ([`Endpoint::set_retry_limit`]) was used up, the RNG failed, or
    /// `reply` was too small.
    pub retry_not_sent: u64,
    /// A new connection was refused by [`AdmissionLimits`], or no slot was free.
    pub admission_refused: u64,
    /// [`Connection::accept`] rejected the Initial: it failed
    /// authentication, or the RNG or an allocation failed.
    pub accept_failed: u64,
}

impl EndpointDrops {
    const ZERO: Self = Self {
        unroutable: 0,
        unsupported_version: 0,
        unacceptable_initial: 0,
        wrong_address: 0,
        invalid_token: 0,
        retry_not_sent: 0,
        admission_refused: 0,
        accept_failed: 0,
    };

    /// All drops.
    pub fn total(&self) -> u64 {
        let Self {
            unroutable,
            unsupported_version,
            unacceptable_initial,
            wrong_address,
            invalid_token,
            retry_not_sent,
            admission_refused,
            accept_failed,
        } = *self;
        [
            unroutable,
            unsupported_version,
            unacceptable_initial,
            wrong_address,
            invalid_token,
            retry_not_sent,
            admission_refused,
            accept_failed,
        ]
        .into_iter()
        .fold(0u64, u64::saturating_add)
    }
}

/// Field selector for [`EndpointDrops`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
enum Dropped {
    Unroutable,
    UnsupportedVersion,
    UnacceptableInitial,
    WrongAddress,
    InvalidToken,
    RetryNotSent,
    AdmissionRefused,
    AcceptFailed,
}

/// Bounded server admission policy. Counts new Initial attempts, not existing connections.
/// Address identity is the endpoint's `A` (often an IP/port pair).
#[derive(Clone, Copy, Debug)]
pub struct AdmissionLimits {
    pub max_pending: usize,
    pub max_pending_per_address: usize,
    pub attempts_per_second: u32,
    pub attempts_per_address_per_second: u32,
}
impl AdmissionLimits {
    pub const DEFAULT: Self = Self {
        max_pending: 8,
        max_pending_per_address: 2,
        attempts_per_second: 32,
        attempts_per_address_per_second: 8,
    };
}
impl Default for AdmissionLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

const ADMISSION_ADDRESSES: usize = 16;
const ADMISSION_WINDOW_US: u64 = 1_000_000;

/// Default cap on stateless Retry packets per one-second window; see
/// [`Endpoint::set_retry_limit`].
pub const DEFAULT_RETRIES_PER_SECOND: u32 = 128;
// Public docs give this value as a number, since the constant is not exported.
const _: () = assert!(DEFAULT_RETRIES_PER_SECOND == 128);

/// Global fixed-window budget for stateless Retry replies.
#[derive(Clone, Copy, Debug)]
struct RetryBudget {
    limit: u32,
    window: Instant,
    count: u32,
}

impl RetryBudget {
    const DEFAULT: Self = Self {
        limit: DEFAULT_RETRIES_PER_SECOND,
        window: Instant(0),
        count: 0,
    };

    fn take(&mut self, now: Instant) -> bool {
        if now.since(self.window) >= ADMISSION_WINDOW_US {
            self.window = now;
            self.count = 0;
        }
        if self.count >= self.limit {
            return false;
        }
        self.count += 1;
        true
    }
}

/// A server endpoint: routes datagrams to connections by connection ID.
///
/// `A` is your address type (e.g. `SocketAddr`, or an IP/port tuple).
/// A connection's slot is released once the connection has fully closed and
/// all its events, including [`Event::Closed`], have been returned by
/// [`poll_event`](Self::poll_event). Release happens on a later call to
/// `poll_event`, [`handle_timeout`](Self::handle_timeout), or
/// [`handle_datagram`](Self::handle_datagram) (when a slot is needed); after
/// that its [`ConnHandle`] no longer resolves. The capacity parameters `S`,
/// `B`, `P`, `D`, `M` and `H` must match the store and use the same units as
/// [`Connection`].
pub struct Endpoint<
    'a,
    A,
    St,
    const S: usize = 4,
    const B: usize = 2048,
    const P: usize = 48,
    const D: usize = 0,
    const M: usize = 0,
    const H: usize = 0,
> {
    cfg: &'a Config<'a>,
    store: St,
    retry: Option<RetryTokens>,
    socket_addr: Option<fn(&A) -> Option<SocketAddr>>,
    admission: AdmissionLimits,
    admission_window: Instant,
    admission_count: u32,
    admission_addresses: [Option<(A, u32)>; ADMISSION_ADDRESSES],
    retry_budget: RetryBudget,
    rr: usize,
    event_rr: usize,
    next_generation: u64,
    drops: EndpointDrops,
}

impl<
    'a,
    A: Copy + PartialEq + Hash,
    St,
    const S: usize,
    const B: usize,
    const P: usize,
    const D: usize,
    const M: usize,
    const H: usize,
> Endpoint<'a, A, St, S, B, P, D, M, H>
where
    St: SlotStore<'a, A, S, B, P, D, M, H>,
{
    pub const fn new(cfg: &'a Config<'a>, store: St) -> Self {
        Self {
            cfg,
            store,
            retry: None,
            socket_addr: None,
            admission: AdmissionLimits::DEFAULT,
            admission_window: Instant(0),
            admission_count: 0,
            admission_addresses: [None; ADMISSION_ADDRESSES],
            retry_budget: RetryBudget::DEFAULT,
            rr: 0,
            event_rr: 0,
            next_generation: 1,
            drops: EndpointDrops::ZERO,
        }
    }

    /// Datagrams dropped before reaching a connection, by reason.
    pub fn drops(&self) -> EndpointDrops {
        self.drops
    }

    fn dropped(&mut self, why: Dropped) -> Handled {
        let d = &mut self.drops;
        let c = match why {
            Dropped::Unroutable => &mut d.unroutable,
            Dropped::UnsupportedVersion => &mut d.unsupported_version,
            Dropped::UnacceptableInitial => &mut d.unacceptable_initial,
            Dropped::WrongAddress => &mut d.wrong_address,
            Dropped::InvalidToken => &mut d.invalid_token,
            Dropped::RetryNotSent => &mut d.retry_not_sent,
            Dropped::AdmissionRefused => &mut d.admission_refused,
            Dropped::AcceptFailed => &mut d.accept_failed,
        };
        *c = c.saturating_add(1);
        trace!("embedded-quic: endpoint dropped datagram: {:?}", why);
        Handled::Dropped
    }

    /// Give connections the socket address of their clients, for those that
    /// want to know their own (see
    /// [`Config::address_discovery`](crate::Config::address_discovery)).
    /// `socket_addr` extracts it from your address type.
    pub fn observe_addresses(&mut self, socket_addr: fn(&A) -> Option<SocketAddr>) {
        self.socket_addr = Some(socket_addr);
    }

    /// Take part in the NAT traversal attempt that
    /// [`Event::PunchRequested`] announced for connection `h`. `to` is the
    /// client's address from the event; if you serve several sockets, your
    /// address type must also say which to use, here the one that the event
    /// names as `base`. See [`Connection::accept_punch`], which this replaces,
    /// for what to check first.
    ///
    /// Fails with [`Error::InvalidState`] if the connection is gone or the
    /// attempt is not waiting for an answer.
    pub fn accept_punch(
        &mut self,
        now: Instant,
        h: ConnHandle,
        id: u64,
        to: A,
    ) -> Result<(), Error> {
        let slot = self
            .store
            .get(h.0)
            .filter(|s| s.generation == h.1)
            .ok_or(Error::InvalidState)?;
        slot.sync_paths();
        if let Some(path) = slot.path_of(to) {
            return slot.conn.accept_punch(now, id, path);
        }
        let path = slot.new_path().ok_or(Error::WouldBlock)?;
        slot.conn.accept_punch(now, id, path)?;
        slot.learn(path, to);
        Ok(())
    }

    /// Require new clients to complete a stateless Retry before any
    /// handshake work or slot is spent on them. Strongly recommended for
    /// servers reachable from untrusted networks. Pass `None` to disable.
    pub fn set_retry(&mut self, tokens: Option<RetryTokens>) {
        self.retry = tokens;
    }

    /// Configure handshake admission. Choose a pending limit below the store
    /// capacity if other connections need reserved capacity. Zero limits reject
    /// new connection allocations (stateless Retry can still be generated).
    /// Existing connections are unaffected. Limits use a one-second fixed window.
    pub fn set_admission_limits(&mut self, limits: AdmissionLimits) {
        self.admission = limits;
    }

    /// Cap the stateless Retry packets sent per one-second fixed window
    /// (default 128). Each Retry costs an RNG draw,
    /// an HMAC and an AEAD tag; past the cap, tokenless Initials are dropped
    /// before any of that work. The budget is global, not per address, since
    /// a token-less Initial's source address is unauthenticated. It is
    /// separate from [`AdmissionLimits`], so Retry traffic never consumes the
    /// handshake budget of validated clients. A fragmented ClientHello can
    /// draw one Retry per Initial datagram. `0` sends no Retries (no new
    /// clients can be admitted while Retry is enabled); `u32::MAX` removes
    /// the cap. Has no effect unless [`set_retry`](Self::set_retry) is enabled.
    pub fn set_retry_limit(&mut self, per_second: u32) {
        self.retry_budget.limit = per_second;
    }

    fn admit_attempt(&mut self, now: Instant, from: A) -> bool {
        if now.since(self.admission_window) >= ADMISSION_WINDOW_US {
            self.admission_window = now;
            self.admission_count = 0;
            self.admission_addresses = [None; ADMISSION_ADDRESSES];
        }
        if self.admission_count >= self.admission.attempts_per_second {
            return false;
        }
        let Some(i) = self
            .admission_addresses
            .iter()
            .position(|v| v.is_some_and(|(a, _)| a == from))
            .or_else(|| self.admission_addresses.iter().position(Option::is_none))
        else {
            // Fail closed rather than let rotating addresses evict rate history.
            return false;
        };
        let count = self.admission_addresses[i].map_or(0, |(_, n)| n);
        if count >= self.admission.attempts_per_address_per_second {
            return false;
        }
        self.admission_addresses[i] = Some((from, count + 1));
        self.admission_count += 1;
        true
    }

    fn admit_slot(&self, from: A) -> bool {
        let mut total = 0;
        let mut same = 0;
        for i in 0..self.store.len() {
            if let Some(slot) = self.store.get_ref(i).filter(|s| s.conn.admission_pending()) {
                total += 1;
                if slot.peer == Some(from) {
                    same += 1;
                }
            }
        }
        total < self.admission.max_pending && same < self.admission.max_pending_per_address
    }

    fn reset_fallback(&mut self, now: Instant, from: A, datagram: &[u8]) -> Handled {
        match self.try_reset(now, from, datagram) {
            Some(h) => h,
            None => self.dropped(Dropped::Unroutable),
        }
    }

    /// Deliver a stateless reset to the connection it belongs to, if any.
    fn try_reset(&mut self, now: Instant, from: A, datagram: &[u8]) -> Option<Handled> {
        if datagram.len() < MIN_STATELESS_RESET_LEN || datagram[0] & 0xc0 != 0x40 {
            return None;
        }
        for i in 0..self.store.len() {
            let Some(slot) = self.store.get(i) else {
                continue;
            };
            slot.sync_paths();
            let path = slot.path_of(from);
            if path.is_some_and(|path| slot.conn.try_stateless_reset(now, path, datagram)) {
                return Some(Handled::Delivered(ConnHandle(i, slot.generation)));
            }
        }
        None
    }

    pub fn connection(&mut self, h: ConnHandle) -> Option<&mut Connection<'a, S, B, P, D, M, H>> {
        self.store
            .get(h.0)
            .filter(|s| s.generation == h.1)
            .map(|s| &mut s.conn)
    }

    pub fn peer(&self, h: ConnHandle) -> Option<A> {
        self.store
            .get_ref(h.0)
            .filter(|s| s.generation == h.1)
            .and_then(|s| s.peer)
    }

    /// Iterate live connection handles.
    pub fn handles(&self) -> impl Iterator<Item = ConnHandle> + '_ {
        (0..self.store.len())
            .filter_map(|i| self.store.get_ref(i).map(|s| ConnHandle(i, s.generation)))
    }

    fn find(&self, dcid: &ConnectionId) -> Option<usize> {
        (0..self.store.len()).find(|&i| {
            self.store
                .get_ref(i)
                .is_some_and(|s| s.conn.accepts_local_cid(dcid))
        })
    }

    /// Route a received datagram. `reply` receives a Version Negotiation or
    /// Retry packet when needed (give it at least 97 bytes; Version Negotiation needs at most 529). `rng` is used only for
    /// a new connection or a Retry; if it fails, the datagram is dropped.
    pub fn handle_datagram<R: FillResult>(
        &mut self,
        now: Instant,
        from: A,
        datagram: &mut [u8],
        reply: &mut [u8],
        mut rng: impl FnMut(&mut [u8]) -> R,
    ) -> Handled {
        let remote = self.socket_addr.and_then(|f| f(&from));
        match peek(datagram) {
            Route::Drop => self.reset_fallback(now, from, datagram),
            Route::UnsupportedVersion { respond } => self.refuse_version(respond, datagram, reply),
            Route::Existing { dcid } => match self.find(&dcid) {
                Some(i) => {
                    let slot = self.store.get(i).unwrap();
                    let (routed, processed) = Self::deliver(slot, now, from, remote, datagram);
                    let handle = ConnHandle(i, slot.generation);
                    // The connection counted its own drop; only a reset for
                    // another connection remains to be checked.
                    if !processed && let Some(reset) = self.try_reset(now, from, datagram) {
                        return reset;
                    }
                    if routed {
                        Handled::Delivered(handle)
                    } else {
                        self.dropped(Dropped::WrongAddress)
                    }
                }
                None => self.reset_fallback(now, from, datagram),
            },
            Route::Initial {
                dcid,
                version,
                acceptable,
            } => {
                if let Some(i) = self.find(&dcid) {
                    let slot = self.store.get(i).unwrap();
                    if slot.peer != Some(from) {
                        return self.dropped(Dropped::WrongAddress);
                    }
                    // Not necessarily the initial path: the client may have
                    // migrated since.
                    let path = slot.peer_path();
                    slot.conn.process_datagram_from(now, path, remote, datagram);
                    return Handled::Delivered(ConnHandle(i, slot.generation));
                }
                if !self.cfg.versions.contains(&version) {
                    let respond = datagram.len() >= MIN_INITIAL_SIZE;
                    return self.refuse_version(respond, datagram, reply);
                }
                if !acceptable
                    || datagram.len() as u64
                        > self
                            .cfg
                            .max_udp_payload_size
                            .clamp(MIN_INITIAL_SIZE as u64, MAX_UDP_PAYLOAD_SIZE)
                {
                    return self.dropped(Dropped::UnacceptableInitial);
                }
                let mut retried_from = None;
                if let Some(rt) = &self.retry {
                    match rt.validate(now, &from, datagram) {
                        TokenCheck::Valid(odcid) => retried_from = Some(odcid),
                        TokenCheck::Invalid => return self.dropped(Dropped::InvalidToken),
                        TokenCheck::Absent => {
                            // Budget check first: no RNG or crypto work past the cap.
                            if !self.retry_budget.take(now) {
                                return self.dropped(Dropped::RetryNotSent);
                            }
                            let mut cid = [0u8; LOCAL_CID_LEN];
                            if !rng(&mut cid).succeeded() {
                                return self.dropped(Dropped::RetryNotSent);
                            }
                            return match rt.write_retry(now, &from, datagram, &cid, reply) {
                                Some(n) => Handled::Reply(n),
                                None => self.dropped(Dropped::RetryNotSent),
                            };
                        }
                    }
                }
                if !self.admit_slot(from) || !self.admit_attempt(now, from) {
                    return self.dropped(Dropped::AdmissionRefused);
                }
                let generation = self.next_generation;
                let Some(next_generation) = generation.checked_add(1) else {
                    return self.dropped(Dropped::AdmissionRefused);
                };
                // Provisional reservation only. accept() performs the single
                // authoritative Initial AEAD check, then processes the frames.
                // Invalid packet protection releases the slot synchronously;
                // a protected TLS error keeps the closing slot for transmission.
                // Free any fully drained closed slots first, so capacity does
                // not depend on the application's next poll_event call.
                self.reclaim(None);
                let Some(i) = self.store.insert() else {
                    return self.dropped(Dropped::AdmissionRefused);
                };
                let slot = self.store.get(i).unwrap();
                slot.start(from, generation);
                let r = slot.conn.accept(self.cfg, now, datagram, retried_from, rng);
                if r.is_err() {
                    self.store.remove(i);
                    return self.dropped(Dropped::AcceptFailed);
                }
                self.next_generation = next_generation;
                Handled::Accepted(ConnHandle(i, generation))
            }
        }
    }

    /// Answer a datagram whose version we do not use with a Version
    /// Negotiation packet, if it is long enough to `respond` to.
    fn refuse_version(&mut self, respond: bool, datagram: &[u8], reply: &mut [u8]) -> Handled {
        match respond
            .then(|| write_version_negotiation(self.cfg.versions, datagram, reply))
            .flatten()
        {
            Some(n) => Handled::Reply(n),
            None => self.dropped(Dropped::UnsupportedVersion),
        }
    }

    /// Returns whether the datagram's source address is acceptable to the
    /// connection, and whether the connection processed the datagram.
    fn deliver(
        slot: &mut Slot<'a, A, S, B, P, D, M, H>,
        now: Instant,
        from: A,
        remote: Option<SocketAddr>,
        datagram: &mut [u8],
    ) -> (bool, bool) {
        slot.sync_paths();
        if let Some(path) = slot.path_of(from) {
            let known = slot.peer == Some(from);
            let processed = slot.conn.process_datagram_from(now, path, remote, datagram);
            let routed = known || slot.conn.uses_network_path(path);
            slot.sync_paths();
            return (routed || Self::was_reset(slot, processed), processed);
        }
        let Some(path) = slot.new_path() else {
            return (false, false); // no room for another address
        };
        // A routed CID is not proof of authenticity. Only keep the new address
        // if the connection actually accepted an authenticated packet on it.
        let processed = slot.conn.process_datagram_from(now, path, remote, datagram);
        let routed = slot.conn.uses_network_path(path);
        if routed {
            slot.learn(path, from);
        }
        slot.sync_paths();
        (routed || Self::was_reset(slot, processed), processed)
    }

    fn was_reset(slot: &Slot<'a, A, S, B, P, D, M, H>, processed: bool) -> bool {
        processed && slot.conn.close_reason() == Some(crate::CloseReason::StatelessReset)
    }

    /// Next datagram to send, with its destination.
    pub fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<(A, usize)> {
        let n = self.store.len();
        for k in 0..n {
            let i = (self.rr + k) % n;
            if let Some(slot) = self.store.get(i) {
                if let Some((path, len)) = slot.conn.poll_transmit(now, out) {
                    // Before forgetting addresses: this can be the last
                    // datagram on its path.
                    let to = slot.address_of(path);
                    slot.sync_paths();
                    if let Some(peer) = to {
                        self.rr = (i + 1) % n.max(1);
                        return Some((peer, len));
                    }
                } else {
                    slot.sync_paths();
                }
            }
        }
        None
    }

    /// Earliest timer across all connections.
    pub fn poll_timeout(&self) -> Option<Instant> {
        (0..self.store.len())
            .filter_map(|i| self.store.get_ref(i)?.conn.poll_timeout())
            .min()
    }

    /// Drive every connection's timers, then release slots of connections
    /// that have fully closed and whose events have all been returned.
    pub fn handle_timeout(&mut self, now: Instant) {
        for i in 0..self.store.len() {
            if let Some(s) = self.store.get(i) {
                s.conn.handle_timeout(now);
                s.sync_paths();
            }
        }
        self.reclaim(None);
    }

    /// Next event from any connection. Connections are visited round-robin,
    /// so a busy connection cannot delay the others' events. Every call also
    /// releases each slot whose connection has fully closed and whose events,
    /// including `Event::Closed`, have all been returned, other than the slot
    /// whose event this call returns.
    pub fn poll_event(&mut self) -> Option<(ConnHandle, Event)> {
        let n = self.store.len();
        let mut found = None;
        for k in 0..n {
            let i = (self.event_rr + k) % n;
            let Some(s) = self.store.get(i) else { continue };
            if let Some(e) = s.conn.poll_event() {
                found = Some((ConnHandle(i, s.generation), e));
                self.event_rr = (i + 1) % n;
                break;
            }
        }
        self.reclaim(found.map(|(h, _)| h.0));
        found
    }

    /// Release closed slots whose events have all been delivered. `keep` is
    /// a slot whose event is being returned right now: the application may
    /// still inspect it through its handle until a later call.
    fn reclaim(&mut self, keep: Option<usize>) {
        for i in 0..self.store.len() {
            if Some(i) == keep {
                continue;
            }
            if self
                .store
                .get_ref(i)
                .is_some_and(|s| s.conn.is_closed() && !s.conn.has_pending_event())
            {
                self.store.remove(i);
            }
        }
    }

    pub fn store(&self) -> &St {
        &self.store
    }
}

#[cfg(test)]
mod tests;
