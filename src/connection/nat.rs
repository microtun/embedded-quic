//! NAT traversal (draft-seemann-quic-nat-traversal-04), and the server address
//! advertisements it builds on
//! (draft-munizaga-quic-alternative-server-address-02).
//!
//! Each grant from the server allows one attempt. A grant's number modulo `H`
//! is the index of its [`Attempt`], and an attempt is only cleared for the
//! grant `H` later once both sides are done with it. So late frames about old
//! grants are recognized by number alone, and need no history.
//!
//! Probes are packets of their own that loss recovery knows nothing about,
//! like those in `path`. Everything else travels in ordinary packets on the
//! existing paths.

use super::*;
use crate::frame::PunchRequest;
use crate::types::{AlternativeAddress, PunchStatus, ServerAddress, canonical};
use core::mem::{replace, swap, take};
use core::net::{IpAddr, SocketAddr};
use defmt_or_log::debug;

/// Attempts are tracked in `u16` bitmasks, and the addresses of a full
/// advertisement fit in a packet.
const MAX_ATTEMPTS: usize = 16;
/// With multipath, packets to punching connection IDs share a packet number
/// space under this reserved path ID.
pub(super) const PUNCH_PATH_ID: u32 = u32::MAX;
/// Probes sent on schedule, one per `path_interval`. The attempt then fails.
const PROBES: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Client: the grant has yet to arrive. Server: yet to be issued.
    Idle,
    Granted,
    /// Server: waiting for the application's decision.
    Requested,
    Probing,
    /// We reported a result, but still answer the peer's probes.
    Ended,
}

/// Smaller than a `SocketAddr`, whose other fields are always 0 here.
type Address = (IpAddr, u16);

fn compact(address: SocketAddr) -> Address {
    let address = canonical(address);
    (address.ip(), address.port())
}

/// What a PUNCH_REQUEST asks for.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Target {
    client: Address,
    /// Advertisement and entry of the server address.
    seq: u64,
    index: u64,
}

#[derive(Clone)]
struct Attempt {
    grant: u64,
    phase: Phase,
    /// Punching connection IDs of either side. The client sends its first on
    /// an established path, and its second in its probes.
    local_cids: [ConnectionId; 2],
    peer_cids: [ConnectionId; 2],
    target: Option<Target>,
    /// Server: the advertised entry that was selected.
    entry: Option<Entry>,
    /// The path we probe, using the peer's first connection ID, and another
    /// on which probes arrive, answered using the second. A third path would
    /// need an ID that was seen elsewhere, which would link the two.
    path: Option<PathId>,
    other_path: Option<PathId>,
    tokens: heapless::Vec<[u8; frame::PATH_DATA_LEN], { PROBES + 1 }>,
    probes: usize,
    /// Probed once off schedule, together with a response.
    triggered: bool,
    next_probe: Instant,
    /// `next_probe` is still to come, so it counts as a timer.
    armed: bool,
    expires: Instant,
    /// PATH_RESPONSE owed, the path for it and the size of the challenge.
    response: Option<(PathId, [u8; frame::PATH_DATA_LEN], usize)>,
    /// Server: our PUNCH_GRANT. Client: our PUNCH_REQUEST.
    opening: Option<Delivery>,
    /// Our result and the delivery of its PUNCH_DONE.
    status: Option<PunchStatus>,
    done: Option<Delivery>,
    peer_status: Option<PunchStatus>,
    request_event: bool,
    done_event: bool,
    peer_done_event: bool,
}

impl Attempt {
    const fn new(grant: u64) -> Self {
        Self {
            grant,
            phase: Phase::Idle,
            local_cids: [ConnectionId::EMPTY; 2],
            peer_cids: [ConnectionId::EMPTY; 2],
            target: None,
            entry: None,
            path: None,
            other_path: None,
            tokens: heapless::Vec::new(),
            probes: 0,
            triggered: false,
            next_probe: Instant(0),
            armed: false,
            expires: Instant(0),
            response: None,
            opening: None,
            status: None,
            done: None,
            peer_status: None,
            request_event: false,
            done_event: false,
            peer_done_event: false,
        }
    }

    fn start(&mut self, now: Instant, path: PathId, interval: u64) {
        self.phase = Phase::Probing;
        self.path = Some(path);
        if self.other_path == Some(path) {
            self.other_path = None;
        }
        self.next_probe = now;
        self.armed = false;
        self.expires = now.add_us(interval.saturating_mul(PROBES as u64));
    }

    fn end(&mut self, status: PunchStatus) {
        self.phase = Phase::Ended;
        self.status = Some(status);
        self.done = Some(Delivery::Pending);
        self.request_event = false;
        // The application knows about the others, or never heard of the attempt.
        self.done_event = matches!(status, PunchStatus::Succeeded | PunchStatus::Failed);
    }

    /// Punching connection IDs are in use, until both results are known on
    /// both sides.
    fn is_live(&self) -> bool {
        self.phase != Phase::Idle
            && !(self.done == Some(Delivery::Acked) && self.peer_status.is_some())
    }

    /// Nothing is left to do, or to tell the application.
    fn is_finished(&self) -> bool {
        self.phase != Phase::Idle
            && !self.is_live()
            && !(self.request_event || self.done_event || self.peer_done_event)
    }

    /// Which of the peer's connection IDs to use on `path`, if any.
    fn cid_for(&self, path: PathId) -> Option<usize> {
        let which = if self.path == Some(path) {
            0
        } else if self.other_path.is_none_or(|p| p == path) {
            1
        } else {
            return None;
        };
        (!self.peer_cids[which].is_empty()).then_some(which)
    }

    fn uses(&self, path: PathId) -> bool {
        self.is_live() && (self.path == Some(path) || self.other_path == Some(path))
    }

    fn timer(&self) -> Option<Instant> {
        match self.phase {
            Phase::Requested => Some(self.expires),
            Phase::Probing if self.armed && self.probes < PROBES => {
                Some(self.expires.min(self.next_probe))
            }
            Phase::Probing => Some(self.expires),
            _ => None,
        }
    }

    fn probe_due(&self, now: Instant) -> bool {
        self.phase == Phase::Probing
            && self.probes < PROBES
            && now >= self.next_probe
            && now < self.expires
    }
}

/// An entry of the current ALTERNATIVE_ADDRESS, other than the current path's.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Entry {
    address: Address,
    priority: u64,
    /// Server: `AlternativeAddress::base`. Client: index in the frame.
    tag: u32,
}

/// The packet number space for punching connection IDs when multipath is in
/// use, and the parts of `AppKeys` that go with it (see `StoredPath`). Few
/// packets use it, so this is a good deal smaller than a [`Space`].
struct PunchSpace {
    next_pn: u64,
    largest_acked: Option<u64>,
    largest_rx: Option<u64>,
    largest_rx_time: Instant,
    /// Bit `i` is set if `largest_rx - i` was received.
    window: u64,
    ack_unsent: bool,
    ack_now: bool,
    rx_phase_first_pn: u64,
    rx_phase_max_pn: Option<u64>,
    prev_rx_max_pn: Option<u64>,
    tx_phase_first_pn: Option<u64>,
}

impl PunchSpace {
    const NEW: Self = Self {
        next_pn: 0,
        largest_acked: None,
        largest_rx: None,
        largest_rx_time: Instant(0),
        window: 0,
        ack_unsent: false,
        ack_now: false,
        rx_phase_first_pn: u64::MAX,
        rx_phase_max_pn: None,
        prev_rx_max_pn: None,
        tx_phase_first_pn: None,
    };

    /// Whether `pn` was received before, or is too old to tell.
    fn is_duplicate(&self, pn: u64) -> bool {
        match self.largest_rx.and_then(|l| l.checked_sub(pn)) {
            Some(age) => age >= 64 || self.window >> age & 1 != 0,
            None => false,
        }
    }

    /// Only for a `pn` that is not a duplicate.
    fn record(&mut self, now: Instant, pn: u64, ack_eliciting: bool) {
        match self.largest_rx {
            Some(largest) if pn < largest => self.window |= 1 << (largest - pn),
            largest => {
                let shift = largest.map_or(64, |l| pn - l);
                let older = if shift < 64 { self.window << shift } else { 0 };
                self.window = older | 1;
                self.largest_rx = Some(pn);
                self.largest_rx_time = now;
            }
        }
        self.ack_unsent = true;
        self.ack_now |= ack_eliciting;
    }

    fn received(&self) -> crate::ranges::RangeSet<ACK_RANGES> {
        let mut ranges = crate::ranges::RangeSet::new();
        for age in (0..64).rev().filter(|i| self.window >> i & 1 != 0) {
            if let Some(pn) = self.largest_rx.and_then(|l| l.checked_sub(age)) {
                ranges.insert_evict_low(pn, pn + 1);
            }
        }
        ranges
    }
}

pub(super) struct Nat<const H: usize> {
    /// Both endpoints support NAT traversal.
    enabled: bool,
    /// The client understands ALTERNATIVE_ADDRESS.
    pub(super) alternatives: bool,

    /// The latest advertisement: ours on a server, received on a client.
    entries: heapless::Vec<Entry, H>,
    /// Index of the current path among the entries. On a server also the
    /// number of preferred addresses.
    current_index: u64,
    /// Sequence number of `entries`; on a server `None` until first sent.
    seq: Option<u64>,
    /// Server: sequence number of the next set. Starts at 1, as in `Observer`.
    next_seq: u64,
    advert: Option<Delivery>,
    advert_event: bool,

    /// Client: the lowest grant that is not finished. Server: the next to issue.
    base: u64,
    /// Grants the client accepts, and on a client the last value sent for it.
    limit: u64,
    announced: u64,
    limit_delivery: Delivery,
    grant_event: bool,
    attempts: [Attempt; H],

    /// Only the first is used, with multipath. An array, so that it costs
    /// nothing if `H` is 0.
    space: [PunchSpace; H],
    /// `space` is swapped into the connection's own fields.
    pub(super) in_space: bool,
}

impl<const H: usize> Nat<H> {
    pub(super) const fn new() -> Self {
        assert!(
            H <= MAX_ATTEMPTS,
            "at most 16 NAT traversal attempts at once supported"
        );
        Self {
            enabled: false,
            alternatives: false,
            entries: heapless::Vec::new(),
            current_index: 0,
            seq: None,
            next_seq: 1,
            advert: None,
            advert_event: false,
            base: 0,
            limit: 0,
            announced: 0,
            limit_delivery: Delivery::Acked,
            grant_event: false,
            attempts: [const { Attempt::new(0) }; H],
            space: [const { PunchSpace::NEW }; H],
            in_space: false,
        }
    }

    /// Back to the state before a connection, in place.
    pub(super) fn reset(&mut self) {
        self.enabled = false;
        self.alternatives = false;
        self.entries.clear();
        self.current_index = 0;
        self.seq = None;
        self.next_seq = 1;
        self.advert = None;
        self.advert_event = false;
        self.base = 0;
        self.limit = 0;
        self.announced = 0;
        self.limit_delivery = Delivery::Acked;
        self.grant_event = false;
        for (i, a) in self.attempts.iter_mut().enumerate() {
            *a = Attempt::new(i as u64);
        }
        for s in &mut self.space {
            *s = PunchSpace::NEW;
        }
        self.in_space = false;
    }

    /// See `Multipath::on_rotate_rx`.
    pub(super) fn on_rotate_rx(&mut self) {
        for s in &mut self.space {
            s.prev_rx_max_pn = s.rx_phase_max_pn.or(s.prev_rx_max_pn);
            s.rx_phase_max_pn = None;
            s.rx_phase_first_pn = u64::MAX;
        }
    }

    pub(super) fn on_rotate_tx(&mut self) {
        for s in &mut self.space {
            s.tx_phase_first_pn = None;
        }
    }

    #[cfg(test)]
    pub(super) fn space_for_test(&self) -> (u64, Option<u64>) {
        (self.space[0].next_pn, self.space[0].largest_acked)
    }

    #[cfg(test)]
    pub(super) fn has_request_for_test(&self, i: usize) -> bool {
        self.attempts[i].phase == Phase::Requested
    }

    fn index(grant: u64) -> usize {
        grant.checked_rem(H as u64).unwrap_or(0) as usize
    }

    pub(super) fn uses(&self, path: PathId) -> bool {
        self.enabled && self.attempts.iter().any(|a| a.uses(path))
    }

    /// The attempt that one of our punching connection IDs belongs to.
    pub(super) fn attempt_of_cid(&self, cid: &ConnectionId) -> Option<usize> {
        self.attempts
            .iter()
            .position(|a| self.enabled && a.is_live() && a.local_cids.contains(cid))
            .filter(|_| !cid.is_empty())
    }

    pub(super) fn frames_pending(&self) -> bool {
        let pending = Some(Delivery::Pending);
        self.advert == pending
            || self.limit_delivery == Delivery::Pending
            || self
                .attempts
                .iter()
                .any(|a| a.opening == pending || a.done == pending)
    }

    pub(super) fn timer(&self) -> Option<Instant> {
        self.attempts.iter().filter_map(Attempt::timer).min()
    }

    /// Packets in the reserved space wait for a PATH_ACK.
    pub(super) fn ack_due(&self) -> bool {
        self.space
            .first()
            .is_some_and(|s| s.ack_unsent && s.ack_now)
    }
}

/// Addresses that no peer can have. Everything else is up to the application.
fn unusable((ip, port): Address) -> bool {
    port == 0
        || ip.is_unspecified()
        || ip.is_multicast()
        || matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
}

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
    // ---------------------------------------------------------------------
    // Negotiation

    pub(super) fn local_nat_traversal(&self) -> Option<NatTraversal> {
        if H == 0 || self.cfg().max_punch_attempts == 0 {
            None
        } else if self.is_client {
            Some(NatTraversal::Client(self.grant_window(0)))
        } else {
            Some(NatTraversal::Server)
        }
    }

    /// Client: the grant limit while `base` is the lowest unfinished one.
    fn grant_window(&self, base: u64) -> u64 {
        base.saturating_add(H as u64)
            .min(self.cfg().max_punch_attempts)
            .min(crate::codec::VARINT_MAX)
    }

    pub(super) fn enable_nat_traversal(&mut self, p: &TransportParams) {
        if H == 0 {
            return;
        }
        // A client with `H` above 0 always asks for advertisements.
        self.nat.alternatives = self.is_client || p.alternative_address;
        if self.local_nat_traversal().is_none() {
            return;
        }
        match p.nat_traversal {
            Some(NatTraversal::Client(limit)) if !self.is_client => {
                self.nat.enabled = true;
                self.nat.limit = limit;
            }
            Some(NatTraversal::Server) if self.is_client => {
                self.nat.enabled = true;
                self.nat.limit = self.grant_window(0);
                self.nat.announced = self.nat.limit;
            }
            _ => {}
        }
    }

    // ---------------------------------------------------------------------
    // Public API

    /// Whether both endpoints support NAT traversal. Known from
    /// [`Event::Connected`] on; always false if `H` is 0.
    pub fn is_nat_traversal(&self) -> bool {
        self.nat.enabled
    }

    /// Server: tell the client at which other addresses it can reach us, best
    /// first. `preferred` ones are better than the path in use (a relay, say),
    /// `backup` ones worse. This replaces the previous set, so call it again
    /// whenever an address is found or lost; there is no need to wait until
    /// all are known.
    ///
    /// An address reachable through several sockets must be listed once for
    /// each, with its own `base`. As long as an address is advertised, the
    /// entries for it must keep their order, and a new base goes after them:
    /// their position is how the client tells them apart.
    ///
    /// Errors:
    /// * [`Error::InvalidState`] on a client, before [`Event::Connected`], or
    ///   if the client did not ask for addresses.
    /// * [`Error::InvalidConfig`] if there are more than `H`, or they are not
    ///   ordered as described.
    pub fn advertise_addresses(
        &mut self,
        preferred: &[AlternativeAddress],
        backup: &[AlternativeAddress],
    ) -> Result<(), Error> {
        if self.is_client || self.state != State::Established || !self.nat.alternatives {
            return Err(Error::InvalidState);
        }
        if preferred.len() + backup.len() > H {
            return Err(Error::InvalidConfig("more than H addresses"));
        }
        for side in [preferred, backup] {
            if !side.is_sorted_by_key(|a| a.priority) {
                return Err(Error::InvalidConfig("addresses not in priority order"));
            }
        }
        let new = || {
            preferred.iter().chain(backup).map(|a| Entry {
                address: compact(a.address),
                priority: a.priority.into(),
                tag: a.base,
            })
        };
        for e in new() {
            let mut bases = new().filter(|n| n.address == e.address).map(|n| n.tag);
            let mut old = self.nat.entries.iter().filter(|o| o.address == e.address);
            if !old.all(|o| bases.next() == Some(o.tag)) {
                return Err(Error::InvalidConfig("base of an address changed"));
            }
        }
        let current_index = preferred.len() as u64;
        if self.nat.advert.is_some()
            && self.nat.current_index == current_index
            && self.nat.entries.iter().copied().eq(new())
        {
            return Ok(());
        }
        self.nat.entries.clear();
        self.nat.entries.extend(new());
        self.nat.current_index = current_index;
        self.nat.seq = None;
        self.nat.advert = Some(Delivery::Pending);
        // The previous set must not be sent again.
        self.forget_ctrl(ctrl::ALTERNATIVE_ADDRESS);
        Ok(())
    }

    /// Client: the addresses that the server currently advertises, in its
    /// order of preference (up to the first `H`). See
    /// [`Event::ServerAddresses`].
    ///
    /// The same address may be listed more than once; the server then has
    /// several sockets for it, and each entry is worth an attempt. A directly
    /// reachable address needs none: just use a path to it with
    /// [`migrate`](Self::migrate) or [`open_path`](Self::open_path).
    pub fn server_addresses(&self) -> impl Iterator<Item = ServerAddress> + '_ {
        let seq = self.nat.seq.filter(|_| self.is_client);
        self.nat
            .entries
            .iter()
            .filter_map(move |e| Some((seq?, e)))
            .map(|(seq, e)| ServerAddress {
                address: e.address.into(),
                priority: e.priority,
                preferred: u64::from(e.tag) < self.nat.current_index,
                seq,
                index: e.tag,
            })
    }

    /// Client: how many attempts [`punch`](Self::punch) can start now.
    pub fn available_punches(&self) -> usize {
        let granted = |a: &&Attempt| a.phase == Phase::Granted;
        if self.is_client {
            self.nat.attempts.iter().filter(granted).count()
        } else {
            0
        }
    }

    /// Client: try to open a direct path through NATs between `local`, an
    /// address of ours as seen from outside (from
    /// [`Event::ObservedAddress`] on another connection of the same socket, for
    /// example), and `server`, one of [`server_addresses`](Self::server_addresses).
    /// Returns the attempt's number.
    ///
    /// `path` is your identifier for the socket behind `local` and the server's
    /// address: send there what [`poll_transmit`](Self::poll_transmit) returns
    /// for it. Meanwhile, also pass datagrams that arrive from any other
    /// address to [`handle_datagram`](Self::handle_datagram), under a `PathId`
    /// of its own for each pair of socket and address, and send what is
    /// returned for that; a NAT may show the server at an unexpected address.
    ///
    /// [`Event::PunchDone`] reports the result. If it is
    /// [`PunchStatus::Succeeded`], the path can be used at once:
    /// [`migrate`](Self::migrate) to it, or [`open_path`](Self::open_path)
    /// with multipath. Until then data stays on the existing path.
    ///
    /// Errors:
    /// * [`Error::WouldBlock`] if the server has to grant another attempt
    ///   first: wait for [`Event::PunchAvailable`].
    /// * [`Error::InvalidState`] on a server, before
    ///   [`Event::HandshakeConfirmed`], if the server does not support this, or
    ///   if `server` is from an advertisement that has been replaced.
    /// * [`Error::InvalidConfig`] if one address is IPv4 and the other IPv6.
    pub fn punch(
        &mut self,
        now: Instant,
        path: PathId,
        local: SocketAddr,
        server: &ServerAddress,
    ) -> Result<u64, Error> {
        if !self.is_client
            || !self.nat.enabled
            || self.state != State::Established
            || !self.handshake.confirmed
            || self.nat.seq != Some(server.seq)
        {
            return Err(Error::InvalidState);
        }
        let client = compact(local);
        if client.0.is_ipv4() != server.address.is_ipv4() {
            return Err(Error::InvalidConfig("address families differ"));
        }
        let i = (0..H)
            .filter(|&i| self.nat.attempts[i].phase == Phase::Granted)
            .min_by_key(|&i| self.nat.attempts[i].grant)
            .ok_or(Error::WouldBlock)?;
        let grant = self.nat.attempts[i].grant;
        let local_cids = self.punch_cids(grant);
        let interval = self.path_interval();
        let a = &mut self.nat.attempts[i];
        a.local_cids = local_cids;
        a.target = Some(Target {
            client,
            seq: server.seq,
            index: server.index.into(),
        });
        a.opening = Some(Delivery::Pending);
        a.start(now, path, interval);
        debug!("embedded-quic: NAT traversal attempt {}", grant);
        Ok(grant)
    }

    /// Server: take part in the attempt that [`Event::PunchRequested`]
    /// announced. `path` is your identifier for the socket that the event names
    /// as `base` and the client's address: send there what
    /// [`poll_transmit`](Self::poll_transmit) returns for it. The advice on
    /// other addresses given for [`punch`](Self::punch) applies here too. With
    /// an [`Endpoint`](crate::Endpoint), use its method of the same name.
    ///
    /// The client chose this address, and nothing shows yet that it is there
    /// or wants our packets. Before accepting, check that it is not one that
    /// only you can reach, such as a service in your own network.
    ///
    /// Fails with [`Error::InvalidState`] if the attempt is not, or no longer,
    /// waiting for an answer.
    pub fn accept_punch(&mut self, now: Instant, id: u64, path: PathId) -> Result<(), Error> {
        self.requested(id)?;
        let interval = self.path_interval();
        self.requested(id)?.start(now, path, interval);
        Ok(())
    }

    /// Server: decline an attempt. The client learns that it should not try
    /// this pair of addresses again. Requests that are not answered in time
    /// are declined as well. Fails like [`accept_punch`](Self::accept_punch).
    pub fn reject_punch(&mut self, id: u64) -> Result<(), Error> {
        self.requested(id)?.end(PunchStatus::Rejected);
        Ok(())
    }

    fn requested(&mut self, id: u64) -> Result<&mut Attempt, Error> {
        let established = self.state == State::Established && self.nat.enabled;
        self.nat
            .attempts
            .get_mut(Nat::<H>::index(id))
            .filter(|a| established && a.grant == id && a.phase == Phase::Requested)
            .ok_or(Error::InvalidState)
    }

    // ---------------------------------------------------------------------
    // Attempts

    /// Two connection IDs for `grant` that we use for nothing else.
    fn punch_cids(&self, grant: u64) -> [ConnectionId; 2] {
        let mut cids = [ConnectionId::EMPTY; 2];
        let mut context = [0u8; 9];
        context[..8].copy_from_slice(&grant.to_be_bytes());
        for i in 0..2 {
            while cids[i].is_empty() || cids[i] == cids[1 - i] || self.accepts_local_cid(&cids[i]) {
                let mut cid = [0; LOCAL_CID_LEN];
                crypto::hkdf_expand_label(&self.path.secret, b"quic punch cid", &context, &mut cid);
                cids[i] = ConnectionId::new(&cid).unwrap();
                context[8] = context[8].wrapping_add(1);
            }
        }
        cids
    }

    #[cfg(test)]
    pub(super) fn punch_cids_for_test(&self, grant: u64) -> [ConnectionId; 2] {
        self.nat.attempts[Nat::<H>::index(grant)].local_cids
    }

    /// Clear finished attempts. A client then allows as many more grants, and
    /// a server issues what it can.
    pub(super) fn service_punches(&mut self) {
        if !self.nat.enabled || self.state != State::Established {
            return;
        }
        if self.is_client {
            loop {
                let a = &mut self.nat.attempts[Nat::<H>::index(self.nat.base)];
                if !a.is_finished() {
                    break;
                }
                *a = Attempt::new(self.nat.base + H as u64);
                self.forget_punch(Nat::<H>::index(self.nat.base));
                self.nat.base += 1;
            }
            let limit = self.grant_window(self.nat.base);
            if limit > self.nat.limit {
                self.nat.limit = limit;
                self.nat.limit_delivery = Delivery::Pending;
                self.forget_ctrl(ctrl::MAX_PUNCH_GRANTS);
            }
        } else {
            let limit = self.nat.limit.min(self.cfg().max_punch_attempts);
            while self.nat.base < limit {
                let grant = self.nat.base;
                let i = Nat::<H>::index(grant);
                let a = &self.nat.attempts[i];
                if a.phase != Phase::Idle && !a.is_finished() {
                    break;
                }
                let local_cids = self.punch_cids(grant);
                self.nat.attempts[i] = Attempt {
                    phase: Phase::Granted,
                    local_cids,
                    opening: Some(Delivery::Pending),
                    ..Attempt::new(grant)
                };
                self.forget_punch(i);
                self.nat.base += 1;
            }
        }
    }

    pub(super) fn handle_punch_timeout(&mut self, now: Instant) {
        for a in &mut self.nat.attempts {
            if now >= a.next_probe {
                a.armed = false;
            }
            if now >= a.expires {
                match a.phase {
                    Phase::Probing => a.end(PunchStatus::Failed),
                    Phase::Requested => a.end(PunchStatus::Rejected),
                    _ => {}
                }
            }
        }
    }

    // ---------------------------------------------------------------------
    // Frames in ordinary packets

    /// Process a frame of these extensions from an ordinary packet.
    pub(super) fn on_nat_frame(&mut self, now: Instant, f: Frame) -> Result<(), TransportError> {
        let negotiated = match f {
            Frame::AlternativeAddress { .. } => self.nat.alternatives,
            _ => self.nat.enabled,
        };
        if !negotiated {
            // Without negotiation these types do not exist (RFC 9000 §12.4).
            return Err(TransportError::frame("unknown frame type"));
        }
        let from_server = match f {
            Frame::AlternativeAddress { .. } | Frame::PunchGrant { .. } => true,
            Frame::MaxPunchGrants(_) | Frame::PunchRequest(_) => false,
            _ => self.is_client,
        };
        if from_server != self.is_client {
            return Err(TransportError::proto("frame not allowed from this role"));
        }
        match f {
            Frame::AlternativeAddress { seq, entries } => {
                if self.nat.seq.is_some_and(|last| seq <= last) {
                    return Ok(());
                }
                self.nat.seq = Some(seq);
                self.nat.entries.clear();
                for (i, entry) in entries.iter().enumerate() {
                    match entry {
                        None => self.nat.current_index = i as u64,
                        Some((priority, address)) => {
                            // No room for more than `H`: the rest are worse.
                            let _ = self.nat.entries.push(Entry {
                                address: compact(address),
                                priority,
                                tag: i as u32,
                            });
                        }
                    }
                }
                self.nat.advert_event = true;
            }
            Frame::PunchGrant { grant, cids } => self.on_punch_grant(grant, cids)?,
            Frame::MaxPunchGrants(max) => self.nat.limit = self.nat.limit.max(max),
            Frame::PunchRequest(r) => self.on_punch_request(now, r, None)?,
            Frame::PunchDone { grant, status } => self.on_punch_done(grant, status)?,
            _ => {}
        }
        Ok(())
    }

    fn on_punch_grant(&mut self, grant: u64, cids: [&[u8]; 2]) -> Result<(), TransportError> {
        if grant >= self.nat.announced {
            return Err(TransportError::proto("PUNCH_GRANT above limit"));
        }
        if grant < self.nat.base {
            return Ok(()); // repeated, and long finished
        }
        let cids = cids.map(|c| ConnectionId::new(c).unwrap_or_default());
        let a = &mut self.nat.attempts[Nat::<H>::index(grant)];
        if a.phase == Phase::Idle {
            if cids[0] == cids[1] || cids.contains(&self.dcid) {
                return Err(TransportError::proto("punching cid reuse"));
            }
            a.peer_cids = cids;
            a.phase = Phase::Granted;
            self.nat.grant_event = true;
        } else if a.peer_cids != cids {
            return Err(TransportError::proto("conflicting PUNCH_GRANT"));
        }
        Ok(())
    }

    /// `direct` is the attempt whose connection ID the packet was sent to, if
    /// it was a probe rather than a packet on an established path.
    fn on_punch_request(
        &mut self,
        now: Instant,
        r: PunchRequest,
        direct: Option<usize>,
    ) -> Result<(), TransportError> {
        if self.is_client {
            return Err(TransportError::proto("PUNCH_REQUEST from server"));
        }
        if r.grant >= self.nat.base {
            return Err(TransportError::proto("PUNCH_REQUEST without grant"));
        }
        let interval = self.path_interval();
        let i = Nat::<H>::index(r.grant);
        let a = &mut self.nat.attempts[i];
        if direct.is_some_and(|d| d != i || a.grant != r.grant) {
            return Err(TransportError::proto("PUNCH_REQUEST to wrong cid"));
        }
        if a.grant != r.grant {
            return Ok(()); // repeated, and long finished
        }
        let target = Target {
            client: compact(r.client),
            seq: r.seq,
            index: r.index,
        };
        let cid = ConnectionId::new(r.cid).unwrap_or_default();
        // Which of the client's connection IDs this form carries.
        let form = direct.is_some() as usize;
        let known = a.peer_cids[form];
        if a.target.is_some_and(|t| t != target)
            || (!known.is_empty() && known != cid)
            || a.peer_cids[1 - form] == cid
        {
            return Err(TransportError::proto("conflicting PUNCH_REQUEST"));
        }
        if !known.is_empty() {
            return Ok(()); // repeated
        }
        a.peer_cids[form] = cid;
        a.target = Some(target);
        if direct.is_some() {
            return Ok(());
        }
        // The form on an established path starts the attempt.
        a.opening = Some(Delivery::Acked);
        // Ours start at 1.
        if r.seq == 0 || r.seq >= self.nat.next_seq {
            return Err(TransportError::proto("unknown address advertisement"));
        }
        if self.nat.seq != Some(r.seq) {
            a.end(PunchStatus::StaleAdvertisement);
            return Ok(());
        }
        let current = self.nat.current_index;
        let entry = (r.index != current)
            .then(|| usize::try_from(r.index - (r.index > current) as u64).ok())
            .flatten()
            .and_then(|i| self.nat.entries.get(i))
            .ok_or(TransportError::proto("invalid address index"))?;
        // Later advertisements do not affect this attempt.
        a.entry = Some(*entry);
        if unusable(target.client) || target.client.0.is_ipv4() != entry.address.0.is_ipv4() {
            a.end(PunchStatus::Rejected);
            return Ok(());
        }
        a.phase = Phase::Requested;
        a.expires = now.add_us(interval.saturating_mul(PROBES as u64));
        a.request_event = true;
        Ok(())
    }

    fn on_punch_done(&mut self, grant: u64, status: PunchStatus) -> Result<(), TransportError> {
        let end = if self.is_client {
            self.nat.announced
        } else {
            self.nat.base
        };
        if grant >= end {
            return Err(TransportError::proto("PUNCH_DONE without grant"));
        }
        if !self.is_client && !matches!(status, PunchStatus::Succeeded | PunchStatus::Failed) {
            return Err(TransportError::frame("PUNCH_DONE status from client"));
        }
        let a = &mut self.nat.attempts[Nat::<H>::index(grant)];
        if a.grant != grant {
            return Ok(()); // repeated, and long finished
        }
        if self.is_client && matches!(a.phase, Phase::Idle | Phase::Granted) {
            return Err(TransportError::proto("PUNCH_DONE without request"));
        }
        match a.peer_status {
            Some(s) if s != status => {
                return Err(TransportError::proto("conflicting PUNCH_DONE"));
            }
            Some(_) => {}
            None => {
                a.peer_status = Some(status);
                a.peer_done_event = true;
                // No need to repeat a request that was answered. A server may
                // still be waiting for it, but has no more need for its grant.
                a.opening = Some(Delivery::Acked);
            }
        }
        Ok(())
    }

    pub(super) fn write_nat_frames(&mut self, w: &mut Writer, rec: &mut SentPacket) {
        if !self.nat.frames_pending() {
            return;
        }
        self.write_advertisement(w, rec);
        let pending = Some(Delivery::Pending);
        if self.nat.limit_delivery == Delivery::Pending && w.remaining() >= frame::PUNCH_VARINTS_LEN
        {
            let _ = w.varint(frame::ty::MAX_PUNCH_GRANTS);
            let _ = w.varint(self.nat.limit);
            self.nat.announced = self.nat.limit;
            self.nat.limit_delivery = Delivery::Sent;
            rec.ctrl |= ctrl::MAX_PUNCH_GRANTS;
        }
        for (i, a) in self.nat.attempts.iter_mut().enumerate() {
            let opening_len = if self.is_client {
                frame::PUNCH_REQUEST_LEN
            } else {
                frame::PUNCH_GRANT_LEN
            };
            if a.opening == pending && w.remaining() >= opening_len {
                let _ = if self.is_client {
                    write_request(w, a, 0)
                } else {
                    let [one, two] = &a.local_cids;
                    frame::write_punch_grant(w, a.grant, [one.as_slice(), two.as_slice()])
                };
                a.opening = Some(Delivery::Sent);
                rec.punch |= 1 << i;
            }
            if a.done == pending
                && let Some(status) = a.status
                && w.remaining() >= frame::PUNCH_VARINTS_LEN
            {
                let _ = w.varint(frame::ty::PUNCH_DONE);
                let _ = w.varint(a.grant);
                let _ = w.varint(status.wire());
                a.done = Some(Delivery::Sent);
                rec.punch_done |= 1 << i;
            }
        }
    }

    fn write_advertisement(&mut self, w: &mut Writer, rec: &mut SentPacket) {
        if self.nat.advert != Some(Delivery::Pending) {
            return;
        }
        // The same set is repeated under the same number, so that requests
        // based on either copy are good.
        let seq = self.nat.seq.unwrap_or(self.nat.next_seq);
        let (preferred, backup) = self.nat.entries.split_at(self.nat.current_index as usize);
        let list = |e: &Entry| Some((e.priority, e.address.into()));
        let all = preferred
            .iter()
            .map(list)
            .chain(core::iter::once(None))
            .chain(backup.iter().map(list));
        // Frame type, sequence number, count, and the entry of the current path.
        let mut len = 4 + 8 + 1 + 1;
        for e in &self.nat.entries {
            let ip = if e.address.0.is_ipv4() { 4 } else { 16 };
            len += 1 + crate::codec::varint_len(e.priority) + ip + 2;
        }
        if w.remaining() < len {
            return;
        }
        let _ = frame::write_alternative_address(w, seq, all);
        self.nat.seq = Some(seq);
        self.nat.next_seq = seq + 1;
        self.nat.advert = Some(Delivery::Sent);
        rec.ctrl |= ctrl::ALTERNATIVE_ADDRESS;
    }

    /// A packet with frames from [`write_nat_frames`](Self::write_nat_frames)
    /// was acknowledged or lost.
    pub(super) fn settle_nat_frames(&mut self, p: &SentPacket, acked: bool) {
        let settle = |d: &mut Delivery| {
            if acked {
                *d = Delivery::Acked;
            } else if *d == Delivery::Sent {
                *d = Delivery::Pending;
            }
        };
        if p.ctrl & ctrl::MAX_PUNCH_GRANTS != 0 {
            settle(&mut self.nat.limit_delivery);
        }
        if p.ctrl & ctrl::ALTERNATIVE_ADDRESS != 0 {
            self.nat.advert.as_mut().map(settle);
        }
        for (i, a) in self.nat.attempts.iter_mut().enumerate() {
            if p.punch & (1 << i) != 0 {
                a.opening.as_mut().map(settle);
            }
            if p.punch_done & (1 << i) != 0 {
                a.done.as_mut().map(settle);
            }
        }
    }

    /// What becomes of packets that carried this frame no longer matters.
    fn forget_ctrl(&mut self, bit: u16) {
        for p in self.recovery.sent.iter_mut() {
            p.ctrl &= !bit;
        }
    }

    fn forget_punch(&mut self, i: usize) {
        for p in self.recovery.sent.iter_mut() {
            p.punch &= !(1 << i);
            p.punch_done &= !(1 << i);
        }
    }

    // ---------------------------------------------------------------------
    // Packets to and from punching connection IDs

    /// Run `f` with the packet number space of punching connection IDs in
    /// place of the application space. Without multipath they are the same.
    pub(super) fn in_punch_space<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        if !self.mp.enabled {
            return f(self);
        }
        debug_assert_eq!(self.mp.cur(), 0);
        let Some(s) = self.nat.space.first() else {
            return f(self);
        };
        // What building or opening a packet needs. Receipt is tracked in
        // `PunchSpace` itself.
        let space = Space {
            next_pn: s.next_pn,
            largest_acked: s.largest_acked,
            largest_rx: s.largest_rx,
            ..Space::NEW
        };
        let app_space = replace(&mut self.spaces[Application.index()], space);
        self.swap_punch_phases();
        self.nat.in_space = true;
        let r = f(self);
        self.nat.in_space = false;
        self.swap_punch_phases();
        let space = replace(&mut self.spaces[Application.index()], app_space);
        self.nat.space[0].next_pn = space.next_pn;
        r
    }

    fn swap_punch_phases(&mut self) {
        if let (Some(a), Some(s)) = (&mut self.app, self.nat.space.first_mut()) {
            swap(&mut a.rx_phase_first_pn, &mut s.rx_phase_first_pn);
            swap(&mut a.rx_phase_max_pn, &mut s.rx_phase_max_pn);
            swap(&mut a.prev_rx_max_pn, &mut s.prev_rx_max_pn);
            swap(&mut a.tx_phase_first_pn, &mut s.tx_phase_first_pn);
        }
    }

    /// PATH_ACK for the reserved path ID. Probes are not tracked, so there is
    /// little to do.
    pub(super) fn on_punch_ack(&mut self, ack: &AckFrame) -> Result<(), TransportError> {
        let Some(space) = self.nat.space.first_mut() else {
            return Ok(());
        };
        if ack.largest >= space.next_pn {
            return Err(TransportError::proto("ACK for unsent packet"));
        }
        space.largest_acked = space.largest_acked.max(Some(ack.largest));
        Ok(())
    }

    /// Whether `id` is the reserved path ID and may be used.
    pub(super) fn is_punch_path_id(&self, id: u64) -> bool {
        id == PUNCH_PATH_ID as u64 && self.nat.enabled && self.mp.enabled
    }

    pub(super) fn write_punch_ack(&mut self, now: Instant, w: &mut Writer) {
        let Some(s) = self.nat.space.first_mut() else {
            return;
        };
        if !s.ack_unsent {
            return;
        }
        let max = w.remaining().min(ACK_FRAME_BUDGET);
        let delay = now.since(s.largest_rx_time) >> ACK_DELAY_EXPONENT;
        let received = s.received();
        if let Ok(largest) = frame::write_path_ack(w, PUNCH_PATH_ID, received.iter(), delay, max) {
            s.ack_unsent = false;
            s.ack_now = false;
            if let Some(a) = &mut self.app
                && a.tx_phase == a.rx_phase
                && largest >= s.rx_phase_first_pn
            {
                a.rx_update_unacked = false;
            }
        }
    }

    /// The attempt that a datagram is a probe for, going by its connection ID.
    pub(super) fn attempt_of_datagram(&self, buf: &[u8]) -> Option<usize> {
        if !self.nat.enabled || self.state != State::Established || !self.handshake.confirmed {
            return None;
        }
        let h = packet::parse_header(buf, LOCAL_CID_LEN).ok()?;
        if h.form != HeaderForm::Short {
            return None;
        }
        self.nat.attempt_of_cid(&ConnectionId::new(h.dcid)?)
    }

    /// Process a datagram sent to a punching connection ID of attempt `i`.
    /// Such packets may arrive on any path, and never affect where ordinary
    /// packets go. Returns whether it was authentic.
    pub(super) fn on_punch_datagram(
        &mut self,
        now: Instant,
        path: PathId,
        i: usize,
        buf: &mut [u8],
    ) -> bool {
        self.path.rx_path = path;
        match self.on_punch_packet(now, path, i, buf) {
            Ok(()) => true,
            Err(PacketError::Drop(reason)) => {
                self.note_drop(reason);
                false
            }
            Err(PacketError::Fatal(e)) => {
                self.fail(now, e);
                true
            }
        }
    }

    fn on_punch_packet(
        &mut self,
        now: Instant,
        path: PathId,
        i: usize,
        buf: &mut [u8],
    ) -> Result<(), PacketError> {
        if buf.len() as u64 > self.max_rx_datagram() {
            return Err(PacketError::Drop(DropReason::TooLarge));
        }
        if self.failed_auth >= AEAD_INTEGRITY_LIMIT {
            return Err(PacketError::Drop(DropReason::DecryptionFailed));
        }
        let (first, pn, hdr_len) =
            self.in_punch_space(|c| c.unprotect(now, Application, 1 + LOCAL_CID_LEN, buf))?;
        if first & packet::SHORT_RESERVED_BITS != 0 {
            return Err(TransportError::proto("reserved header bits set").into());
        }
        let duplicate = if self.mp.enabled {
            self.nat.space[0].is_duplicate(pn)
        } else {
            self.spaces[Application.index()].is_duplicate(pn)
        };
        if duplicate {
            self.note_drop(DropReason::Duplicate);
            return Ok(());
        }
        self.stats.packets_received += 1;
        let mut challenge = None;
        let mut ack_eliciting = false;
        let mut r = Reader::new(&buf[hdr_len..buf.len() - TAG_LEN]);
        if r.is_empty() {
            return Err(TransportError::proto("packet without frames").into());
        }
        while !r.is_empty() {
            let (f, ty) = frame::parse(&mut r)?;
            ack_eliciting |= f.ack_eliciting();
            let result = match f {
                _ if !f.is_probing() => {
                    Err(TransportError::proto("non-probing packet to punching cid").into())
                }
                Frame::PunchRequest(r) => self
                    .on_punch_request(now, r, Some(i))
                    .map_err(PacketError::from),
                Frame::PathChallenge(d) => {
                    // Answered below, once we know which connection ID to use.
                    challenge = Some(d);
                    Ok(())
                }
                Frame::PathResponse(d) => {
                    // Validates the path that the challenge was sent on, even
                    // if this arrives on another (RFC 9000 §8.2.3).
                    let a = &mut self.nat.attempts[i];
                    if a.phase == Phase::Probing && a.tokens.iter().any(|t| crypto::ct_eq(&d, t)) {
                        a.end(PunchStatus::Succeeded);
                    }
                    Ok(())
                }
                f => self.on_frame(now, Application, f),
            };
            result.map_err(|e| match e {
                PacketError::Fatal(mut e) => {
                    if e.frame_type == 0 {
                        e.frame_type = ty;
                    }
                    PacketError::Fatal(e)
                }
                e => e,
            })?;
        }
        let a = &mut self.nat.attempts[i];
        if let Some(d) = challenge
            && let Some(which) = a.cid_for(path)
        {
            if which == 1 {
                a.other_path = Some(path);
            }
            a.response = Some((path, d, buf.len()));
        }
        if self.mp.enabled {
            self.nat.space[0].record(now, pn, ack_eliciting);
        } else {
            self.record_packet(now, Application, pn, ack_eliciting, false);
        }
        self.timers.ack_eliciting_since_rx = false;
        self.reset_idle(now);
        Ok(())
    }

    /// The next PATH_CHALLENGE or PATH_RESPONSE of any attempt.
    ///
    /// The peer's address is not validated. A response is limited to three
    /// times what prompted it, and challenges to `PROBES` for an attempt. A
    /// further one is sent only along with a response, once the peer's first
    /// probe shows that the path may work: ours may have come too early, before
    /// the peer's NAT let it through, and the next would be a while.
    pub(super) fn poll_punch(&mut self, now: Instant, out: &mut [u8]) -> Option<(PathId, usize)> {
        if !self.nat.enabled || self.state != State::Established || out.len() < MAX_DATAGRAM {
            return None;
        }
        for i in 0..H {
            let a = &self.nat.attempts[i];
            let scheduled = a.probe_due(now);
            let (path, probe, limit) = match (a.response, a.path) {
                (Some((path, _, len)), probed) => {
                    let probe = probed == Some(path)
                        && a.phase == Phase::Probing
                        && now < a.expires
                        && (scheduled || !a.triggered);
                    (
                        path,
                        probe,
                        len.saturating_mul(AMPLIFICATION_FACTOR as usize),
                    )
                }
                (None, Some(path)) if scheduled => (path, true, MAX_DATAGRAM),
                _ => continue,
            };
            let Some(which) = a.cid_for(path) else {
                self.nat.attempts[i].response = None;
                continue;
            };
            let dcid = a.peer_cids[which];
            let token = if probe {
                Some(self.next_challenge()?)
            } else {
                None
            };
            let total = if probe {
                MAX_DATAGRAM
            } else {
                limit.min(MAX_DATAGRAM)
            };
            let a = self.nat.attempts[i].clone();
            let is_client = self.is_client;
            let sent = self.in_punch_space(|c| {
                c.seal_probe(out, &dcid, total, |w| {
                    if let Some((_, d, _)) = a.response {
                        w.varint(frame::ty::PATH_RESPONSE)?;
                        w.bytes(&d)?;
                    }
                    if let Some(d) = token {
                        w.varint(frame::ty::PATH_CHALLENGE)?;
                        w.bytes(&d)?;
                        if is_client {
                            write_request(w, &a, 1)?;
                        }
                    }
                    Ok(())
                })
            });
            let interval = self.path_interval();
            let a = &mut self.nat.attempts[i];
            a.response = None;
            let Some(n) = sent else { continue };
            if let Some(token) = token {
                let _ = a.tokens.push(token);
                if scheduled {
                    a.probes += 1;
                    a.next_probe = now.add_us(interval);
                    a.armed = true;
                } else {
                    a.triggered = true;
                }
            }
            return Some((path, n));
        }
        None
    }

    // ---------------------------------------------------------------------
    // Events

    pub(super) fn take_nat_event(&mut self) -> Option<Event> {
        if take(&mut self.nat.advert_event) {
            return Some(Event::ServerAddresses);
        }
        if take(&mut self.nat.grant_event) {
            return Some(Event::PunchAvailable);
        }
        self.nat.attempts.iter_mut().find_map(|a| {
            let id = a.grant;
            if take(&mut a.request_event) {
                let entry = a.entry?;
                return Some(Event::PunchRequested {
                    id,
                    client: a.target?.client.into(),
                    server: entry.address.into(),
                    base: entry.tag,
                });
            }
            if take(&mut a.done_event) {
                let status = a.status?;
                return Some(Event::PunchDone { id, status });
            }
            if take(&mut a.peer_done_event) {
                let status = a.peer_status?;
                return Some(Event::PunchPeerDone { id, status });
            }
            None
        })
    }

    pub(super) fn has_nat_event(&self) -> bool {
        self.nat.advert_event
            || self.nat.grant_event
            || self
                .nat
                .attempts
                .iter()
                .any(|a| a.request_event || a.done_event || a.peer_done_event)
    }
}

/// Client: the PUNCH_REQUEST of an attempt in one of its two forms.
fn write_request(w: &mut Writer, a: &Attempt, form: usize) -> Result<(), BufferFull> {
    let target = a.target.ok_or(BufferFull)?;
    frame::write_punch_request(
        w,
        &PunchRequest {
            grant: a.grant,
            cid: a.local_cids[form].as_slice(),
            client: target.client.into(),
            seq: target.seq,
            index: target.index,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;

    #[test]
    fn receive_window() {
        let mut s = PunchSpace::NEW;
        let ranges = |s: &PunchSpace| s.received().iter().collect::<Vec<_>>();
        assert!(!s.is_duplicate(0));
        for pn in [2, 0, 5, 4] {
            assert!(!s.is_duplicate(pn));
            s.record(Instant(1), pn, false);
            assert!(s.is_duplicate(pn));
        }
        assert!(!s.is_duplicate(1) && !s.is_duplicate(3) && !s.is_duplicate(6));
        assert_eq!(ranges(&s), [0..1, 2..3, 4..6]);
        assert!(s.ack_unsent && !s.ack_now);
        s.record(Instant(1), 65, true);
        assert!(s.ack_now);
        assert!(s.is_duplicate(0), "forgotten");
        assert!(s.is_duplicate(2) && !s.is_duplicate(3));
        assert_eq!(ranges(&s), [2..3, 4..6, 65..66]);
        s.record(Instant(1), 129, true);
        assert_eq!(ranges(&s), std::iter::once(129..130).collect::<Vec<_>>());
        assert!(!s.is_duplicate(66) && s.is_duplicate(65));
    }
}
