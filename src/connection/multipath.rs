//! Multiple simultaneous paths (RFC 10069).
//!
//! Each path has a *slot*: 0 for the path the handshake used, 1..=M for the
//! others. The state RFC 9000 keeps for "the" path (connection IDs, the 1-RTT
//! packet number space, loss recovery, congestion control, migration) lives in
//! the fields of [`Connection`] itself for the *current* slot, and in a
//! [`StoredPath`] for every other one. [`Connection::with_slot`] swaps a slot
//! in, so that the rest of this module tree works on one path at a time and
//! needs no notion of slots. Slot 0 is current between calls into the crate.
//!
//! A slot outlives the path in it. Once a path is abandoned and forgotten, its
//! slot takes the next unused path ID, and MAX_PATH_ID tells the peer. Path IDs
//! are never reused, because the packet protection nonce depends on them.

use super::*;
use crate::types::{MultipathId, PathStatus};
use core::mem::swap;
use defmt_or_log::debug;

/// Slots are tracked in `u8` bitmasks: one initial path and seven more.
pub(super) const MAX_EXTRA_PATHS: usize = 7;

/// Consecutive PTOs after which a path no longer counts as usable: data moves
/// to another path until something on this one is acknowledged.
const SUSPECT_PTOS: u32 = 2;
// The lower tiers are 0 and 1.
const _: () = assert!(SUSPECT_PTOS >= 2);

/// Life cycle of the path in a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Stage {
    /// Connection IDs may have been exchanged, but no packets.
    Unused,
    /// Being validated.
    Opening,
    /// Validated and usable.
    Open,
    /// We sent, or owe the peer, PATH_ABANDON. Packets still in transit are
    /// received and acknowledged on another path, but nothing is sent.
    Abandoned,
}

/// What we know about a path besides its transport state.
#[derive(Clone, Copy)]
pub(super) struct PathMeta {
    pub(super) id: u32,
    pub(super) stage: Stage,
    /// `PathState::active` names the path's network path. False until a client
    /// opens the path, or a server has validated the client's address on it.
    pub(super) bound: bool,
    /// Preference we announced, its sequence number and its delivery.
    status: PathStatus,
    status_seq: u64,
    status_delivery: Option<Delivery>,
    peer_status: Option<(u64, PathStatus)>,
    /// Delivery of our PATH_ABANDON, and its error code.
    abandon: Option<Delivery>,
    abandon_code: u64,
    /// The peer's PATH_ABANDON arrived; keep receive state until `drain_until`.
    peer_abandoned: bool,
    drain_until: Instant,
    opened_event: bool,
    closed_event: Option<u64>,
    /// Owe the peer a PATH_CIDS_BLOCKED.
    cids_blocked: bool,
}

impl PathMeta {
    const INITIAL: Self = Self {
        stage: Stage::Open,
        bound: true,
        ..Self::unused(0)
    };

    const fn unused(id: u32) -> Self {
        Self {
            id,
            stage: Stage::Unused,
            bound: false,
            status: PathStatus::Available,
            status_seq: 0,
            status_delivery: None,
            peer_status: None,
            abandon: None,
            abandon_code: 0,
            peer_abandoned: false,
            drain_until: Instant(0),
            opened_event: false,
            closed_event: None,
            cids_blocked: false,
        }
    }

    /// Either side asked for the path to be used only as a fallback.
    fn is_backup(&self) -> bool {
        self.status == PathStatus::Backup
            || matches!(self.peer_status, Some((_, PathStatus::Backup)))
    }

    /// The path is gone at both ends and nothing about it is left to report.
    fn is_finished(&self, now: Instant) -> bool {
        self.drain_deadline().is_some_and(|t| now >= t)
            && !self.opened_event
            && self.closed_event.is_none()
    }

    fn drain_deadline(&self) -> Option<Instant> {
        (self.peer_abandoned && self.abandon == Some(Delivery::Acked)).then_some(self.drain_until)
    }
}

/// Transport state of a path whose slot is not current. Each field stands in
/// for the field of the same name in the part of [`Connection`] noted.
struct StoredPath<const P: usize> {
    // Connection
    dcid: ConnectionId,
    peer_cids: PeerCids,
    space: Space,
    // AppKeys: packet numbers bounding the key phases on this path.
    rx_phase_first_pn: u64,
    rx_phase_max_pn: Option<u64>,
    prev_rx_max_pn: Option<u64>,
    tx_phase_first_pn: Option<u64>,
    // PathState
    active: PathId,
    active_rx_cid: ConnectionId,
    largest_non_probing: Option<u64>,
    candidate: Option<CandidatePath>,
    migration_ping: bool,
    response: Option<[u8; frame::PATH_DATA_LEN]>,
    bytes_rx: u64,
    bytes_tx: u64,
    local_ids: [Option<LocalCid>; 2],
    next_local_cid: u64,
    // RecoveryState
    rtt: Rtt,
    min_rtt_slot: u8,
    cc: Congestion,
    pto_count: u32,
    pacing_at: Option<Instant>,
    pacing_credit: u8,
    pto_anchor: Instant,
    ack_history: BoundedVec<Instant, P>,
    ack_history_floor: Option<Instant>,
    first_rtt_sample_at: Option<Instant>,
    lost_run_start: Option<Instant>,
    // Timers
    eliciting_since_ack: u16,
    ack_nudge_pending: bool,
}

impl<const P: usize> StoredPath<P> {
    const NEW: Self = Self {
        dcid: ConnectionId::EMPTY,
        peer_cids: PeerCids::NEW,
        space: Space::NEW,
        rx_phase_first_pn: u64::MAX,
        rx_phase_max_pn: None,
        prev_rx_max_pn: None,
        tx_phase_first_pn: None,
        active: PathId::INITIAL,
        active_rx_cid: ConnectionId::EMPTY,
        largest_non_probing: None,
        candidate: None,
        migration_ping: false,
        response: None,
        bytes_rx: 0,
        bytes_tx: 0,
        local_ids: [None; 2],
        next_local_cid: 0,
        rtt: Rtt::new(0),
        min_rtt_slot: 0,
        cc: Congestion::IDLE,
        pto_count: 0,
        pacing_at: None,
        pacing_credit: PACING_BURST,
        pto_anchor: Instant(0),
        ack_history: BoundedVec::new(),
        ack_history_floor: None,
        first_rtt_sample_at: None,
        lost_run_start: None,
        eliciting_since_ack: 0,
        ack_nudge_pending: false,
    };
}

/// Read access to a slot's transport state, wherever it lives.
struct PathView<'b> {
    dcid: &'b ConnectionId,
    peer_cids: &'b PeerCids,
    space: &'b Space,
    active: PathId,
    candidate: &'b Option<CandidatePath>,
    local_ids: &'b [Option<LocalCid>; 2],
    next_local_cid: u64,
    rtt: &'b Rtt,
    cc: &'b Congestion,
    pto_count: u32,
    pacing_at: Option<Instant>,
    pacing_credit: u8,
    pto_anchor: Instant,
    /// A frame that only this path can carry is waiting: a PATH_RESPONSE,
    /// PING or OBSERVED_ADDRESS.
    path_frame_pending: bool,
}

/// Multipath state. `M` is the number of paths besides the initial one.
pub(super) struct Multipath<const P: usize, const M: usize> {
    /// Both endpoints sent initial_max_path_id.
    pub(super) enabled: bool,
    /// Highest path ID the peer may use, and whether to announce it.
    local_max: u32,
    pub(super) max_path_id_pending: bool,
    /// Highest path ID we may use, and the peer's initial value for it.
    peer_max: u32,
    peer_initial_max: u32,
    /// Owe the peer a PATHS_BLOCKED.
    paths_blocked: bool,
    /// The slot whose state is in the connection's own fields.
    cur: u8,
    /// The slot the packet being processed arrived on.
    pub(super) rx_slot: u8,
    /// Whether the packet being built may carry frames that are not tied to
    /// its path. True except while another path is preferred for them.
    pub(super) shared: bool,
    first: PathMeta,
    more: [PathMeta; M],
    /// State of slot `i + 1`, or of slot 0 while slot `i + 1` is current.
    stored: [StoredPath<P>; M],
}

impl<const P: usize, const M: usize> Multipath<P, M> {
    pub(super) const fn new() -> Self {
        assert!(M <= MAX_EXTRA_PATHS, "at most 7 additional paths supported");
        Self {
            enabled: false,
            local_max: 0,
            max_path_id_pending: false,
            peer_max: 0,
            peer_initial_max: 0,
            paths_blocked: false,
            cur: 0,
            rx_slot: 0,
            shared: true,
            first: PathMeta::INITIAL,
            more: [PathMeta::unused(0); M],
            stored: [const { StoredPath::NEW }; M],
        }
    }

    /// Back to the state before a connection, in place.
    pub(super) fn reset(&mut self) {
        debug_assert_eq!(self.cur, 0);
        self.enabled = false;
        self.local_max = 0;
        self.max_path_id_pending = false;
        self.peer_max = 0;
        self.peer_initial_max = 0;
        self.paths_blocked = false;
        self.rx_slot = 0;
        self.shared = true;
        self.first = PathMeta::INITIAL;
        for (m, s) in self.more.iter_mut().zip(&mut self.stored) {
            *m = PathMeta::unused(0);
            *s = StoredPath::NEW;
        }
    }

    pub(super) fn meta(&self, slot: usize) -> &PathMeta {
        match slot {
            0 => &self.first,
            i => &self.more[i - 1],
        }
    }

    fn meta_mut(&mut self, slot: usize) -> &mut PathMeta {
        match slot {
            0 => &mut self.first,
            i => &mut self.more[i - 1],
        }
    }

    fn metas(&self) -> impl Iterator<Item = &PathMeta> {
        core::iter::once(&self.first).chain(&self.more)
    }

    fn metas_mut(&mut self) -> impl Iterator<Item = &mut PathMeta> {
        core::iter::once(&mut self.first).chain(&mut self.more)
    }

    pub(super) fn cur(&self) -> usize {
        self.cur as usize
    }

    pub(super) fn current(&self) -> &PathMeta {
        self.meta(self.cur())
    }

    pub(super) fn current_mut(&mut self) -> &mut PathMeta {
        self.meta_mut(self.cur())
    }

    /// Where the state of `slot` is stored, or `None` if it is current.
    fn stored_index(&self, slot: usize) -> Option<usize> {
        match (slot, self.cur()) {
            (s, c) if s == c => None,
            (0, c) => Some(c - 1),
            (s, _) => Some(s - 1),
        }
    }

    fn any_stage(&self, stages: &[Stage]) -> bool {
        self.metas().any(|m| stages.contains(&m.stage))
    }

    /// Our receive keys changed while processing a packet on the current
    /// path. No other path has seen the new key phase yet.
    pub(super) fn on_rotate_rx(&mut self) {
        for s in &mut self.stored {
            s.prev_rx_max_pn = s.rx_phase_max_pn.or(s.prev_rx_max_pn);
            s.rx_phase_max_pn = None;
            s.rx_phase_first_pn = u64::MAX;
        }
    }

    pub(super) fn on_rotate_tx(&mut self) {
        for s in &mut self.stored {
            s.tx_phase_first_pn = None;
        }
    }

    pub(super) fn clear_candidates(&mut self) {
        for s in &mut self.stored {
            s.candidate = None;
        }
    }
}

/// Statistics and state of one path; see [`Connection::path_stats`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub struct PathStats {
    /// The network path (addresses) in use.
    pub network_path: PathId,
    /// The path passed validation and carries data.
    pub validated: bool,
    /// Several probe timeouts in a row went unanswered. While another path
    /// responds, data is sent there instead.
    pub responding: bool,
    /// The preference set with [`Connection::set_path_status`].
    pub status: PathStatus,
    /// The peer's preference, if it stated one.
    pub peer_status: Option<PathStatus>,
    pub smoothed_rtt_us: u64,
    pub min_rtt_us: u64,
    pub cwnd: u64,
    pub bytes_in_flight: u64,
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
    // Slots

    fn swap_stored(&mut self, i: usize) {
        let s = &mut self.mp.stored[i];
        swap(&mut self.dcid, &mut s.dcid);
        swap(&mut self.peer_cids, &mut s.peer_cids);
        swap(&mut self.spaces[Application.index()], &mut s.space);
        if let Some(a) = &mut self.app {
            swap(&mut a.rx_phase_first_pn, &mut s.rx_phase_first_pn);
            swap(&mut a.rx_phase_max_pn, &mut s.rx_phase_max_pn);
            swap(&mut a.prev_rx_max_pn, &mut s.prev_rx_max_pn);
            swap(&mut a.tx_phase_first_pn, &mut s.tx_phase_first_pn);
        }
        let p = &mut self.path;
        swap(&mut p.active, &mut s.active);
        swap(&mut p.active_rx_cid, &mut s.active_rx_cid);
        swap(&mut p.largest_non_probing, &mut s.largest_non_probing);
        swap(&mut p.candidate, &mut s.candidate);
        swap(&mut p.migration_ping, &mut s.migration_ping);
        swap(&mut p.response, &mut s.response);
        swap(&mut p.bytes_rx, &mut s.bytes_rx);
        swap(&mut p.bytes_tx, &mut s.bytes_tx);
        swap(&mut p.local_ids, &mut s.local_ids);
        swap(&mut p.next_local_cid, &mut s.next_local_cid);
        let r = &mut self.recovery;
        swap(&mut r.rtt, &mut s.rtt);
        swap(&mut r.min_rtt_slot, &mut s.min_rtt_slot);
        swap(&mut r.cc, &mut s.cc);
        swap(&mut r.pto_count, &mut s.pto_count);
        swap(&mut r.pacing_at, &mut s.pacing_at);
        swap(&mut r.pacing_credit, &mut s.pacing_credit);
        swap(&mut r.pto_anchor, &mut s.pto_anchor);
        swap(&mut r.ack_history, &mut s.ack_history);
        swap(&mut r.ack_history_floor, &mut s.ack_history_floor);
        swap(&mut r.first_rtt_sample_at, &mut s.first_rtt_sample_at);
        swap(&mut r.lost_run_start, &mut s.lost_run_start);
        let t = &mut self.timers;
        swap(&mut t.eliciting_since_ack, &mut s.eliciting_since_ack);
        swap(&mut t.ack_nudge_pending, &mut s.ack_nudge_pending);
    }

    fn select_slot(&mut self, slot: usize) {
        let cur = self.mp.cur();
        if slot == cur {
            return;
        }
        if cur != 0 {
            self.swap_stored(cur - 1);
        }
        if slot != 0 {
            self.swap_stored(slot - 1);
        }
        self.mp.cur = slot as u8;
    }

    /// Run `f` with `slot` current, then go back to the slot that was.
    pub(super) fn with_slot<R>(&mut self, slot: usize, f: impl FnOnce(&mut Self) -> R) -> R {
        let before = self.mp.cur();
        self.select_slot(slot);
        let r = f(self);
        self.select_slot(before);
        r
    }

    /// Run `f` with each slot that has transport state to look after.
    pub(super) fn for_each_used_path(&mut self, mut f: impl FnMut(&mut Self)) {
        for slot in 0..=M {
            if slot == 0 || self.mp.meta(slot).stage != Stage::Unused {
                self.with_slot(slot, &mut f);
            }
        }
    }

    /// The ID of the current path, an input to its packets' nonces.
    pub(super) fn path_id(&self) -> u32 {
        if self.nat.in_space {
            return nat::PUNCH_PATH_ID;
        }
        self.mp.current().id
    }

    fn view(&self, slot: usize) -> PathView<'_> {
        match self.mp.stored_index(slot) {
            None => PathView {
                dcid: &self.dcid,
                peer_cids: &self.peer_cids,
                space: &self.spaces[Application.index()],
                active: self.path.active,
                candidate: &self.path.candidate,
                local_ids: &self.path.local_ids,
                next_local_cid: self.path.next_local_cid,
                rtt: &self.recovery.rtt,
                cc: &self.recovery.cc,
                pto_count: self.recovery.pto_count,
                pacing_at: self.recovery.pacing_at,
                pacing_credit: self.recovery.pacing_credit,
                pto_anchor: self.recovery.pto_anchor,
                path_frame_pending: self.path.response.is_some()
                    || self.path.migration_ping
                    || self.timers.ack_nudge_pending
                    || self.report_pending(self.path.active),
            },
            Some(i) => {
                let s = &self.mp.stored[i];
                PathView {
                    dcid: &s.dcid,
                    peer_cids: &s.peer_cids,
                    space: &s.space,
                    active: s.active,
                    candidate: &s.candidate,
                    local_ids: &s.local_ids,
                    next_local_cid: s.next_local_cid,
                    rtt: &s.rtt,
                    cc: &s.cc,
                    pto_count: s.pto_count,
                    pacing_at: s.pacing_at,
                    pacing_credit: s.pacing_credit,
                    pto_anchor: s.pto_anchor,
                    path_frame_pending: s.response.is_some()
                        || s.migration_ping
                        || s.ack_nudge_pending
                        || self.report_pending(s.active),
                }
            }
        }
    }

    pub(super) fn local_ids_mut(&mut self, slot: usize) -> &mut [Option<LocalCid>; 2] {
        match self.mp.stored_index(slot) {
            None => &mut self.path.local_ids,
            Some(i) => &mut self.mp.stored[i].local_ids,
        }
    }

    pub(super) fn peer_cids_mut(&mut self, slot: usize) -> &mut PeerCids {
        match self.mp.stored_index(slot) {
            None => &mut self.peer_cids,
            Some(i) => &mut self.mp.stored[i].peer_cids,
        }
    }

    /// The slot that `cid`, one of ours, belongs to.
    pub(super) fn slot_of_local_cid(&self, cid: &ConnectionId) -> Option<usize> {
        (0..=M).find(|&s| {
            let ids = self.view(s).local_ids;
            ids.iter().flatten().any(|c| c.cid == *cid)
        })
    }

    /// Whether the peer gave us `cid` or `token` for a path other than the
    /// current one. Both must be unique (RFC 10069 §3.2.1).
    pub(super) fn peer_cid_used_elsewhere(
        &self,
        cid: &ConnectionId,
        token: &[u8; RESET_TOKEN_LEN],
    ) -> bool {
        (0..=M)
            .filter(|&s| s != self.mp.cur() && self.mp.meta(s).stage != Stage::Abandoned)
            .any(|s| {
                let v = self.view(s);
                v.dcid == cid
                    || v.peer_cids.reset_token.as_ref() == Some(token)
                    || v.peer_cids
                        .spare
                        .as_ref()
                        .is_some_and(|(_, c, t)| c == cid || t == token)
            })
    }

    /// The datagram being processed came from the network path the current
    /// path is bound to, not from one that still has to be validated.
    pub(super) fn rx_on_active_path(&self) -> bool {
        self.on_active_path(self.path.rx_path)
    }

    pub(super) fn on_active_path(&self, path: PathId) -> bool {
        self.mp.current().bound && path == self.path.active
    }

    /// Whether datagrams of this connection may use network path `path`.
    pub(crate) fn uses_network_path(&self, path: PathId) -> bool {
        self.is_transport_path(path) || self.nat.uses(path)
    }

    /// The same, but leaving aside NAT traversal attempts.
    pub(super) fn is_transport_path(&self, path: PathId) -> bool {
        (0..=M).any(|s| {
            let v = self.view(s);
            self.mp.meta(s).bound && v.active == path || v.candidate.is_some_and(|c| c.id == path)
        })
    }

    /// The path that single-path queries describe: the initial one while it
    /// is open, otherwise the one that data prefers.
    pub(super) fn primary_slot(&self) -> usize {
        if self.mp.first.stage == Stage::Open {
            0
        } else {
            self.preferred_slot().unwrap_or(0)
        }
    }

    /// Smoothed RTT, minimum RTT, congestion window and bytes in flight.
    pub(super) fn primary_path_stats(&self) -> (u64, u64, u64, u64) {
        let v = self.view(self.primary_slot());
        (v.rtt.smoothed, v.rtt.min, v.cc.window, v.cc.in_flight)
    }

    /// Network path of the primary path.
    pub(super) fn primary_network_path(&self) -> PathId {
        self.view(self.primary_slot()).active
    }

    /// Largest PTO among the paths in use (RFC 10069 §§2.5, 2.6).
    pub(super) fn max_pto_duration(&self) -> u64 {
        let ack_delay = self.recovery.peer_max_ack_delay_us;
        (0..=M)
            .filter(|&s| self.mp.meta(s).stage != Stage::Unused)
            .map(|s| self.view(s).rtt.pto_base().saturating_add(ack_delay))
            .max()
            .unwrap_or_else(|| self.pto_duration())
    }

    // ---------------------------------------------------------------------
    // Negotiation, path IDs and connection IDs

    /// Our initial_max_path_id transport parameter.
    pub(super) const INITIAL_MAX_PATH_ID: Option<u32> = if M == 0 { None } else { Some(M as u32) };

    /// Apply the peer's initial_max_path_id (RFC 10069 §2.1).
    pub(super) fn enable_multipath(&mut self, peer_max: Option<u32>) -> Result<(), TransportError> {
        let (Some(local_max), Some(peer_max)) = (Self::INITIAL_MAX_PATH_ID, peer_max) else {
            return Ok(());
        };
        // Our own connection IDs are never empty. Every cipher suite has the
        // 12-byte nonce that multipath needs (see `PacketKey::nonce`).
        if self.handshake.peer_initial_scid.is_empty() {
            return Err(TransportError::proto("multipath with zero-length cid"));
        }
        self.mp.enabled = true;
        self.mp.local_max = local_max;
        self.mp.peer_max = peer_max;
        self.mp.peer_initial_max = peer_max;
        let now = self.recovery.pto_anchor;
        for slot in 1..=M {
            *self.mp.meta_mut(slot) = PathMeta::unused(slot as u32);
            self.with_slot(slot, |c| c.reset_path(now));
        }
        Ok(())
    }

    /// Prepare the current slot for a path that has not been used.
    fn reset_path(&mut self, now: Instant) {
        self.dcid = ConnectionId::EMPTY;
        self.peer_cids = PeerCids::NEW;
        self.spaces[Application.index()] = Space::NEW;
        if let Some(a) = &mut self.app {
            a.rx_phase_first_pn = u64::MAX;
            a.rx_phase_max_pn = None;
            a.prev_rx_max_pn = None;
            a.tx_phase_first_pn = None;
        }
        self.path.active_rx_cid = ConnectionId::EMPTY;
        self.path.largest_non_probing = None;
        self.path.candidate = None;
        self.path.migration_ping = false;
        self.path.response = None;
        self.path.bytes_rx = 0;
        self.path.bytes_tx = 0;
        self.path.local_ids = [None; 2];
        self.path.next_local_cid = 0;
        self.recovery.min_rtt_slot = self.mp.cur;
        self.timers.eliciting_since_ack = 0;
        self.timers.ack_nudge_pending = false;
        self.reset_congestion(now);
    }

    /// The slot of the path a frame names, which may be abandoned. `None` if
    /// the path is gone: such frames are ignored (RFC 10069 §4).
    fn slot_of(&self, id: u64) -> Result<Option<usize>, TransportError> {
        if id > self.mp.local_max as u64 {
            return Err(TransportError::proto("path id above limit"));
        }
        Ok((0..=M).find(|&s| self.mp.meta(s).id as u64 == id))
    }

    /// Like [`slot_of`](Self::slot_of), but `None` for abandoned paths too.
    pub(super) fn live_slot_of(&self, id: u64) -> Result<Option<usize>, TransportError> {
        let slot = self.slot_of(id)?;
        Ok(slot.filter(|&s| self.mp.meta(s).stage != Stage::Abandoned))
    }

    /// Keep the peer supplied with connection IDs: one for every path it may
    /// start using, two (its active_connection_id_limit is at least that) for
    /// paths in use, so that it can migrate them.
    pub(super) fn issue_local_cids(&mut self) {
        for slot in 0..=M {
            let m = *self.mp.meta(slot);
            let want = match m.stage {
                _ if slot != 0 && !self.mp.enabled => 0,
                _ if m.id > self.mp.peer_max => 0,
                Stage::Unused => 1,
                Stage::Opening | Stage::Open => 2,
                Stage::Abandoned => 0,
            };
            let have = self.view(slot).local_ids.iter().flatten().count();
            if have < want {
                self.with_slot(slot, |c| {
                    for _ in have..want {
                        c.issue_local_cid();
                    }
                });
            }
        }
    }

    /// Whether a connection ID in any slot has a NEW or RETIRE frame to send.
    pub(super) fn cid_frames_pending(&self) -> bool {
        (0..=M).any(|s| {
            let v = self.view(s);
            !v.peer_cids.retire_queue.is_empty()
                || v.local_ids
                    .iter()
                    .flatten()
                    .any(|c| c.pending == Pending::Pending)
        })
    }

    // ---------------------------------------------------------------------
    // Public API

    /// Whether both endpoints support multipath (RFC 10069), so that a client
    /// can open more paths. Known from [`Event::Connected`] on; always false
    /// if `M` is 0.
    pub fn is_multipath(&self) -> bool {
        self.mp.enabled
    }

    /// The paths being opened or open. Abandoned ones are not listed.
    pub fn paths(&self) -> impl Iterator<Item = MultipathId> + '_ {
        self.mp
            .metas()
            .filter(|m| matches!(m.stage, Stage::Opening | Stage::Open))
            .map(|m| MultipathId(m.id))
    }

    /// State of a path, or `None` if it is not in use. Until multipath is
    /// negotiated only `MultipathId(0)` exists.
    pub fn path_stats(&self, id: MultipathId) -> Option<PathStats> {
        let slot = self.used_slot(id)?;
        let (m, v) = (self.mp.meta(slot), self.view(slot));
        Some(PathStats {
            // A server only knows the path as a candidate until validated.
            network_path: match v.candidate {
                Some(c) if !m.bound => c.id,
                _ => v.active,
            },
            validated: m.stage == Stage::Open,
            responding: v.pto_count < SUSPECT_PTOS,
            status: m.status,
            peer_status: m.peer_status.map(|(_, s)| s),
            smoothed_rtt_us: v.rtt.smoothed,
            min_rtt_us: v.rtt.min,
            cwnd: v.cc.window,
            bytes_in_flight: v.cc.in_flight,
        })
    }

    /// The slot of an opening or open path.
    fn used_slot(&self, id: MultipathId) -> Option<usize> {
        (0..=M).find(|&s| {
            let m = self.mp.meta(s);
            m.id == id.0 && matches!(m.stage, Stage::Opening | Stage::Open)
        })
    }

    /// Client: the slot with the lowest path ID for which both sides have
    /// provided a connection ID (RFC 10069 §3.1).
    fn openable_slot(&self) -> Option<usize> {
        (0..=M)
            .filter(|&s| {
                let v = self.view(s);
                self.mp.meta(s).stage == Stage::Unused
                    && self.mp.meta(s).id <= self.mp.peer_max
                    && !v.dcid.is_empty()
                    && v.local_ids
                        .iter()
                        .flatten()
                        .any(|c| c.pending == Pending::Acked)
            })
            .min_by_key(|&s| self.mp.meta(s).id)
    }

    fn may_open_paths(&self) -> bool {
        self.mp.enabled
            && self.is_client
            && self.state == State::Established
            && self.handshake.confirmed
            && !self.path.peer_disable_migration
    }

    /// Whether [`open_path`](Self::open_path) would succeed now.
    pub fn can_open_path(&self) -> bool {
        self.may_open_paths() && self.openable_slot().is_some()
    }

    /// Client: start using another path alongside the ones in use.
    ///
    /// `network_path` is your identifier for the local and remote address of
    /// the new path, as for [`migrate`](Self::migrate): send what
    /// [`poll_transmit`](Self::poll_transmit) returns for it
    /// from that address, and pass what arrives there to
    /// [`handle_datagram`](Self::handle_datagram). Several
    /// paths may share a network path. The returned ID names the path in the
    /// other multipath methods and events, and is never reused.
    ///
    /// The path carries data after validation, reported by
    /// [`Event::PathOpened`]. If that fails, [`Event::PathClosed`] is reported.
    ///
    /// Errors:
    /// * [`Error::InvalidState`] on a server, before
    ///   [`Event::HandshakeConfirmed`], if multipath was not negotiated, or if
    ///   the server forbids it (`Config::allow_active_migration`).
    /// * [`Error::WouldBlock`] if all paths are in use, or the endpoints have
    ///   not yet exchanged connection IDs for another. The peer is told; try
    ///   again later.
    pub fn open_path(&mut self, now: Instant, network_path: PathId) -> Result<MultipathId, Error> {
        if !self.may_open_paths() {
            return Err(Error::InvalidState);
        }
        let Some(slot) = self.openable_slot() else {
            // Tell the peer if it is what stands in the way.
            if let Some(slot) = (0..=M).find(|&s| self.mp.meta(s).stage == Stage::Unused) {
                if self.mp.meta(slot).id > self.mp.peer_max {
                    self.mp.paths_blocked = true;
                } else if self.view(slot).dcid.is_empty() {
                    self.mp.meta_mut(slot).cids_blocked = true;
                }
            }
            return Err(Error::WouldBlock);
        };
        let m = self.mp.meta_mut(slot);
        m.stage = Stage::Opening;
        m.bound = true;
        let id = m.id;
        debug!("embedded-quic: opening path {}", id);
        self.with_slot(slot, |c| {
            c.path.active = network_path;
            c.recovery.pto_anchor = now;
            c.path.candidate = Some(CandidatePath::new(
                network_path,
                true,
                ConnectionId::EMPTY,
                false,
                now,
                c.path_interval(),
            ));
        });
        self.issue_local_cids();
        Ok(MultipathId(id))
    }

    /// Stop using a path, on either side. `code` tells the peer why: usually
    /// [`code::APPLICATION_ABANDON_PATH`], or another of the codes listed
    /// there for PATH_ABANDON. It is clamped to 2^62-1.
    ///
    /// Data in flight on the path is sent again on the others. Fails with
    /// [`Error::InvalidState`] if the path is not in use, or if it is the only
    /// open one: use [`close`](Self::close) for that.
    pub fn abandon_path(&mut self, id: MultipathId, code: u64) -> Result<(), Error> {
        let slot = self.used_slot(id).ok_or(Error::InvalidState)?;
        let others = (0..=M).any(|s| s != slot && self.mp.meta(s).stage == Stage::Open);
        if self.state != State::Established || !self.mp.enabled || !others {
            return Err(Error::InvalidState);
        }
        let code = code.min(crate::codec::VARINT_MAX);
        self.abandon_slot(slot, code, code);
        Ok(())
    }

    /// Say how a path should be used. The peer is told, and this side follows
    /// the same preference when it chooses where to send.
    ///
    /// Data goes to [`Available`](PathStatus::Available) paths, all of them if
    /// one is not enough. A path that either side marks
    /// [`Backup`](PathStatus::Backup) is used only while no available path
    /// responds.
    pub fn set_path_status(&mut self, id: MultipathId, status: PathStatus) -> Result<(), Error> {
        let slot = self.used_slot(id).ok_or(Error::InvalidState)?;
        if self.state != State::Established || !self.mp.enabled {
            return Err(Error::InvalidState);
        }
        let m = self.mp.meta_mut(slot);
        if m.status == status {
            return Ok(());
        }
        m.status = status;
        if m.status_delivery.replace(Delivery::Pending).is_some() {
            m.status_seq += 1;
        }
        // A frame with the previous status must not be sent again.
        for p in self.recovery.sent.iter_mut() {
            p.status &= !(1 << slot);
        }
        Ok(())
    }

    /// Send a PING on a path, to keep an idle one alive in middleboxes or to
    /// find out if it still works (see [`PathStats::responding`]).
    /// `Config::keep_alive_ms` covers only the path that data prefers.
    pub fn ping_path(&mut self, id: MultipathId) -> Result<(), Error> {
        let slot = self.used_slot(id).ok_or(Error::InvalidState)?;
        if self.state != State::Established || self.mp.meta(slot).stage != Stage::Open {
            return Err(Error::InvalidState);
        }
        self.with_slot(slot, |c| c.path.migration_ping = true);
        Ok(())
    }

    // ---------------------------------------------------------------------
    // Path life cycle

    /// The current path passed validation.
    pub(super) fn on_path_validated(&mut self, rtt: Option<u64>) {
        let m = self.mp.current_mut();
        m.bound = true;
        if m.stage != Stage::Opening {
            return;
        }
        m.stage = Stage::Open;
        m.opened_event = true;
        debug!("embedded-quic: path {} open", m.id);
        // RFC 9002 §6.2.2: the PATH_CHALLENGE round trip may set the initial
        // RTT. Without it, a new path would start out paced for 333 ms.
        if let Some(rtt) = rtt {
            self.recovery.rtt = Rtt::new(rtt.max(recovery::GRANULARITY_US));
        }
    }

    /// The current path was being opened, but validation failed.
    pub(super) fn on_open_failed(&mut self, now: Instant) {
        // Server: the client may have validated the path before us and then
        // abandoned the others. As long as this is all that is left, keep
        // trying rather than close the connection. The idle timeout and the
        // anti-amplification limit still apply.
        if !self.mp.current().bound
            && self.open_slots().next().is_none()
            && let Some(old) = self.path.candidate
        {
            let cid = old.incoming_cid;
            let mut p = CandidatePath::new(old.id, false, cid, false, now, self.path_interval());
            p.migrate = true;
            p.rx = old.rx.saturating_sub(old.tx.div_ceil(AMPLIFICATION_FACTOR));
            p.response = old.response;
            self.path.candidate = Some(p);
            return;
        }
        let code = if self.dcid.is_empty() {
            code::NO_CID_AVAILABLE_FOR_PATH
        } else {
            code::PATH_UNSTABLE_OR_POOR
        };
        self.abandon_slot(self.mp.cur(), code, code);
    }

    /// Stop sending on a path and owe the peer a PATH_ABANDON with `code`
    /// (RFC 10069 §3.4). `reported` is the code for the application.
    fn abandon_slot(&mut self, slot: usize, code: u64, reported: u64) {
        let m = self.mp.meta_mut(slot);
        if m.stage == Stage::Abandoned {
            return;
        }
        debug!("embedded-quic: abandoning path {}, code {:#x}", m.id, code);
        if m.stage != Stage::Unused {
            m.closed_event = Some(reported);
        }
        m.stage = Stage::Abandoned;
        m.abandon = Some(Delivery::Pending);
        m.abandon_code = code;
        m.status_delivery = None;
        m.cids_blocked = false;
        self.with_slot(slot, |c| {
            c.path.candidate = None;
            c.path.response = None;
            c.path.migration_ping = false;
            c.timers.ack_nudge_pending = false;
            // Nothing will be retransmitted here, so do not wait for ACKs.
            c.requeue_path_packets();
            c.recovery.pto_count = 0;
            let space = &mut c.spaces[Application.index()];
            space.loss_time = None;
            space.probes = 0;
            space.ack_now = space.ack_unsent;
            // The peer's connection IDs count as retired, so their reset
            // tokens no longer apply. `dcid` stays for a last CONNECTION_CLOSE.
            c.peer_cids = PeerCids::NEW;
            for id in c.path.local_ids.iter_mut().flatten() {
                id.pending = Pending::Acked;
            }
        });
        // Connection ID and status frames for this path are moot. Packets
        // that carried them must not touch the slot's next path either.
        for p in self.recovery.sent.iter_mut() {
            if p.new_cid_slot as usize == slot {
                p.ctrl &= !ctrl::NEW_CID;
            }
            if p.retire_slot as usize == slot {
                p.ctrl &= !ctrl::RETIRE_CID;
            }
            p.status &= !(1 << slot);
        }
    }

    /// Declare every packet in flight on the current path lost.
    pub(super) fn requeue_path_packets(&mut self) {
        for i in 0..P {
            let p = &self.recovery.sent[i];
            if p.used && p.path == self.mp.cur {
                self.recovery.cc.remove(p.size as u64);
                self.on_packet_lost(i);
            }
        }
    }

    /// Reuse the slots of finished paths, and close the connection if no path
    /// is left. Call after anything that can change the set of paths.
    pub(super) fn service_paths(&mut self, now: Instant) {
        if !self.mp.enabled || self.state != State::Established {
            return;
        }
        if !self.mp.any_stage(&[Stage::Open, Stage::Opening]) {
            // RFC 10069 §3.4: the peer abandoned the only open path.
            self.fail(
                now,
                TransportError::new(code::NO_VIABLE_PATH, "no path left"),
            );
            return;
        }
        for slot in 0..=M {
            if !self.mp.meta(slot).is_finished(now) {
                continue;
            }
            let Some(id) = self.mp.local_max.checked_add(1) else {
                self.mp.meta_mut(slot).drain_until = Instant(u64::MAX);
                continue;
            };
            self.mp.local_max = id;
            self.mp.max_path_id_pending = true;
            *self.mp.meta_mut(slot) = PathMeta::unused(id);
            self.with_slot(slot, |c| c.reset_path(now));
        }
        self.issue_local_cids();
    }

    // ---------------------------------------------------------------------
    // Frames

    /// ACK for a 1-RTT packet (always path ID 0) or PATH_ACK.
    pub(super) fn on_path_ack(
        &mut self,
        now: Instant,
        id: u64,
        ack: &AckFrame,
    ) -> Result<(), TransportError> {
        if self.is_punch_path_id(id) {
            return self.on_punch_ack(ack);
        }
        match self.live_slot_of(id)? {
            Some(slot) => self.with_slot(slot, |c| c.on_ack(now, Application, ack)),
            None => Ok(()),
        }
    }

    /// Process a frame that RFC 10069 defines.
    pub(super) fn on_multipath_frame(
        &mut self,
        now: Instant,
        f: Frame,
    ) -> Result<(), TransportError> {
        if !self.mp.enabled {
            // Without negotiation these types do not exist (RFC 9000 §12.4).
            return Err(TransportError::frame("unknown frame type"));
        }
        match f {
            Frame::PathAck { path, ack } => self.on_path_ack(now, path, &ack)?,
            Frame::PathAbandon { path, code } => {
                if let Some(slot) = self.slot_of(path)?
                    && !self.mp.meta(slot).peer_abandoned
                {
                    let drain = self.max_pto_duration().saturating_mul(3);
                    self.abandon_slot(slot, code::NO_ERROR, code);
                    let m = self.mp.meta_mut(slot);
                    m.peer_abandoned = true;
                    m.drain_until = now.add_us(drain);
                }
            }
            Frame::PathStatus { path, seq, backup } => {
                if let Some(slot) = self.live_slot_of(path)? {
                    let m = self.mp.meta_mut(slot);
                    if m.peer_status.is_none_or(|(last, _)| seq > last) {
                        let status = if backup {
                            PathStatus::Backup
                        } else {
                            PathStatus::Available
                        };
                        m.peer_status = Some((seq, status));
                    }
                }
            }
            Frame::PathNewConnectionId {
                path,
                seq,
                retire_prior_to,
                cid,
                reset_token,
            } => {
                if let Some(slot) = self.live_slot_of(path)? {
                    self.with_slot(slot, |c| {
                        c.on_new_cid(seq, retire_prior_to, cid, reset_token)
                    })?;
                }
            }
            Frame::PathRetireConnectionId { path, seq } => {
                if let Some(slot) = self.live_slot_of(path)? {
                    self.with_slot(slot, |c| c.on_retire_local_cid(seq))?;
                }
            }
            Frame::MaxPathId(max) => {
                let max = u32::try_from(max)
                    .ok()
                    .filter(|&max| max >= self.mp.peer_initial_max)
                    .ok_or(TransportError::proto("invalid MAX_PATH_ID"))?;
                self.mp.peer_max = self.mp.peer_max.max(max);
                self.issue_local_cids();
            }
            // Informational. The limit rises as soon as a slot is free.
            Frame::PathsBlocked(max) => {
                if max > self.mp.local_max as u64 {
                    return Err(TransportError::proto("PATHS_BLOCKED above limit"));
                }
            }
            Frame::PathCidsBlocked { path, next_seq } => {
                if let Some(slot) = self.live_slot_of(path)?
                    && next_seq > self.view(slot).next_local_cid
                {
                    return Err(TransportError::proto("PATH_CIDS_BLOCKED for unissued cid"));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Whether a path management frame, other than for connection IDs, is
    /// waiting to be sent.
    pub(super) fn path_frames_pending(&self) -> bool {
        self.mp.enabled
            && (self.mp.max_path_id_pending
                || self.mp.paths_blocked
                || self.mp.metas().any(|m| {
                    m.abandon == Some(Delivery::Pending)
                        || m.status_delivery == Some(Delivery::Pending)
                        || m.cids_blocked
                }))
    }

    pub(super) fn write_path_frames(&mut self, w: &mut Writer, rec: &mut SentPacket) {
        if !self.path_frames_pending() {
            return;
        }
        let peer_max = self.mp.peer_max;
        for (slot, m) in self.mp.metas_mut().enumerate() {
            let id = m.id as u64;
            if m.abandon == Some(Delivery::Pending)
                && w.remaining() >= frame::MP_PATH_VARINT_FRAME_LEN
            {
                let _ = w.varint(frame::ty::PATH_ABANDON);
                let _ = w.varint(id);
                let _ = w.varint(m.abandon_code);
                m.abandon = Some(Delivery::Sent);
                rec.abandon |= 1 << slot;
            }
            // The peer must know the path ID to accept these.
            if id > peer_max as u64 {
                continue;
            }
            if m.status_delivery == Some(Delivery::Pending)
                && w.remaining() >= frame::MP_PATH_VARINT_FRAME_LEN
            {
                let _ = w.varint(match m.status {
                    PathStatus::Available => frame::ty::PATH_STATUS_AVAILABLE,
                    PathStatus::Backup => frame::ty::PATH_STATUS_BACKUP,
                });
                let _ = w.varint(id);
                let _ = w.varint(m.status_seq);
                m.status_delivery = Some(Delivery::Sent);
                rec.status |= 1 << slot;
            }
            // Only sent for a path that has had no connection ID at all, so
            // the next expected sequence number is 0. Not repeated if lost.
            if m.cids_blocked && w.remaining() >= frame::MP_PATH_VARINT_FRAME_LEN {
                let _ = w.varint(frame::ty::PATH_CIDS_BLOCKED);
                let _ = w.varint(id);
                let _ = w.varint(0);
                m.cids_blocked = false;
            }
        }
        if self.mp.max_path_id_pending && w.remaining() >= frame::MP_PATH_FRAME_LEN {
            let _ = w.varint(frame::ty::MAX_PATH_ID);
            let _ = w.varint(self.mp.local_max as u64);
            self.mp.max_path_id_pending = false;
            rec.ctrl |= ctrl::MAX_PATH_ID;
        }
        if self.mp.paths_blocked && w.remaining() >= frame::MP_PATH_FRAME_LEN {
            let _ = w.varint(frame::ty::PATHS_BLOCKED);
            let _ = w.varint(peer_max as u64);
            self.mp.paths_blocked = false;
        }
    }

    /// A packet with path management frames was acknowledged or lost.
    pub(super) fn settle_path_frames(&mut self, p: &SentPacket, acked: bool) {
        if p.abandon | p.status != 0 {
            let settled = if acked {
                Delivery::Acked
            } else {
                Delivery::Pending
            };
            for (slot, m) in self.mp.metas_mut().enumerate() {
                if p.abandon & (1 << slot) != 0 {
                    m.abandon = Some(settled);
                }
                if p.status & (1 << slot) != 0 {
                    m.status_delivery = Some(settled);
                }
            }
        }
        if !acked && p.ctrl & ctrl::MAX_PATH_ID != 0 {
            self.mp.max_path_id_pending = true;
        }
    }

    /// An authenticated packet arrived on the current path. If the path had
    /// stopped responding, find out now whether it works again in both
    /// directions, without waiting out the PTO backoff. At most once per PTO.
    pub(super) fn on_sign_of_life(&mut self, now: Instant) {
        let last = self.spaces[Application.index()].last_ack_eliciting_tx;
        if self.mp.enabled
            && self.mp.current().stage == Stage::Open
            && self.recovery.pto_count >= SUSPECT_PTOS
            && now.since(last) >= self.pto_duration()
        {
            self.path.migration_ping = true;
        }
    }

    // --- acknowledgments for paths that cannot carry their own ---

    /// Paths we receive on but do not send on: those still being validated,
    /// and abandoned ones. The current path acknowledges their packets.
    fn is_ack_orphan(&self, slot: usize) -> bool {
        slot != self.mp.cur()
            && matches!(self.mp.meta(slot).stage, Stage::Opening | Stage::Abandoned)
    }

    pub(super) fn orphan_ack_due(&self) -> bool {
        self.mp.enabled
            && self.mp.shared
            && (self.nat.ack_due()
                || (0..=M).any(|s| self.is_ack_orphan(s) && self.view(s).space.ack_due()))
    }

    pub(super) fn write_orphan_acks(&mut self, now: Instant, w: &mut Writer) {
        if !self.mp.enabled || !self.mp.shared {
            return;
        }
        self.write_punch_ack(now, w);
        for slot in 0..=M {
            if !self.is_ack_orphan(slot) {
                continue;
            }
            let Some(i) = self.mp.stored_index(slot) else {
                continue;
            };
            let id = self.mp.meta(slot).id;
            let s = &mut self.mp.stored[i];
            if !s.space.ack_unsent || s.space.rx.is_empty() {
                continue;
            }
            let max = w.remaining().min(ACK_FRAME_BUDGET);
            let delay = s.space.app_ack_delay(now);
            if let Ok(largest) = frame::write_path_ack(w, id, s.space.rx.iter(), delay, max) {
                s.space.on_ack_written();
                if let Some(a) = &mut self.app
                    && a.tx_phase == a.rx_phase
                    && largest >= s.rx_phase_first_pn
                {
                    a.rx_update_unacked = false;
                }
            }
        }
    }

    // ---------------------------------------------------------------------
    // Scheduling

    /// How willing we are to send data on an open path; lower is better.
    /// 0: available. 1: a backup. From `SUSPECT_PTOS` on: not responding, and
    /// for how many PTOs. If no path responds, that has them take turns.
    fn tier(&self, slot: usize) -> u32 {
        match self.view(slot).pto_count {
            ptos if ptos >= SUSPECT_PTOS => ptos,
            _ => self.mp.meta(slot).is_backup() as u32,
        }
    }

    fn open_slots(&self) -> impl Iterator<Item = usize> + '_ {
        (0..=M).filter(|&s| self.mp.meta(s).stage == Stage::Open)
    }

    fn best_tier(&self) -> Option<u32> {
        self.open_slots().map(|s| self.tier(s)).min()
    }

    /// The open path with the lowest RTT in the best tier.
    fn preferred_slot(&self) -> Option<usize> {
        self.open_slots()
            .min_by_key(|&s| (self.tier(s), self.view(s).rtt.smoothed))
    }

    /// The path for frames that any path can carry: the one with the lowest
    /// RTT in the best tier that has congestion window and pacing credit left,
    /// or if none does, the preferred one (which can still send ACKs).
    fn data_slot(&self, now: Instant) -> Option<usize> {
        let tier = self.best_tier()?;
        self.open_slots()
            .filter(|&s| self.tier(s) == tier)
            .min_by_key(|&s| {
                let v = self.view(s);
                let ready = v.cc.available() >= MAX_DATAGRAM as u64
                    && (v.pacing_credit > 0 || v.pacing_at.is_none_or(|at| now >= at));
                (!ready, v.rtt.smoothed)
            })
    }

    /// Where to send CONNECTION_CLOSE. If the peer abandoned the last path,
    /// that path is all there is.
    fn closing_slot(&self) -> Option<usize> {
        self.preferred_slot().or_else(|| {
            (0..=M)
                .filter(|&s| self.mp.meta(s).bound && !self.view(s).dcid.is_empty())
                .max_by_key(|&s| self.mp.meta(s).id)
        })
    }

    fn transmit_on(
        &mut self,
        now: Instant,
        out: &mut [u8],
        slot: usize,
        shared: bool,
    ) -> Option<(PathId, usize)> {
        self.mp.shared = shared;
        let r = self.with_slot(slot, |c| {
            c.poll_active_transmit(now, out).map(|n| (c.path.active, n))
        });
        self.mp.shared = true;
        r
    }

    /// Validation traffic for any path.
    pub(super) fn poll_probes(&mut self, now: Instant, out: &mut [u8]) -> Option<(PathId, usize)> {
        for slot in 0..=M {
            let Some(c) = self.view(slot).candidate else {
                continue;
            };
            let (id, expired) = (c.id, now >= c.expires);
            if expired {
                self.with_slot(slot, |c| c.abandon_candidate(now));
                self.service_paths(now);
            } else if let Some(n) = self.with_slot(slot, |c| c.poll_path_probe(now, out)) {
                return Some((id, n));
            }
        }
        None
    }

    /// Choose a path, and send a datagram on it.
    pub(super) fn poll_scheduled(
        &mut self,
        now: Instant,
        out: &mut [u8],
    ) -> Option<(PathId, usize)> {
        if self.state == State::Closing {
            let slot = self.closing_slot()?;
            return self.transmit_on(now, out, slot, true);
        }
        let data = self.data_slot(now)?;
        // ACKs, probes and path frames that belong to the other paths first:
        // there is a bounded amount of them.
        for slot in 0..=M {
            if slot == data || self.mp.meta(slot).stage != Stage::Open {
                continue;
            }
            let v = self.view(slot);
            if (v.space.ack_due() || v.space.probes > 0 || v.path_frame_pending)
                && let Some(r) = self.transmit_on(now, out, slot, false)
            {
                return Some(r);
            }
        }
        if let Some(r) = self.transmit_on(now, out, data, true) {
            return Some(r);
        }
        // Nothing more to send now: see `update_app_limited`. Paths that data
        // may use are judged by the data that is waiting.
        let tier = self.tier(data);
        for slot in 0..=M {
            if self.mp.meta(slot).stage == Stage::Open && self.tier(slot) == tier {
                self.with_slot(slot, |c| c.update_app_limited(now));
            }
        }
        None
    }

    // ---------------------------------------------------------------------
    // Timers

    /// Earliest timer of the paths other than slot 0, and of paths about to
    /// be forgotten.
    pub(super) fn path_timers(&self) -> Option<Instant> {
        if !self.mp.enabled {
            return None;
        }
        let drains = self
            .mp
            .metas()
            // Until its events are read, a finished path waits for nothing.
            .filter(|m| !m.opened_event && m.closed_event.is_none())
            .filter_map(PathMeta::drain_deadline);
        (1..=M)
            .filter(|&s| self.mp.meta(s).stage != Stage::Unused)
            .filter_map(|s| self.path_timer(s))
            .chain(drains)
            .min()
    }

    fn path_timer(&self, slot: usize) -> Option<Instant> {
        let v = self.view(slot);
        let loss = v.space.loss_time.or_else(|| {
            let in_flight = self
                .recovery
                .sent
                .iter()
                .any(|p| p.used && p.ack_eliciting && p.path as usize == slot);
            in_flight.then(|| {
                let backoff = 1u64 << v.pto_count.min(MAX_PTO_BACKOFF_EXPONENT);
                let pto = v
                    .rtt
                    .pto_base()
                    .saturating_add(self.recovery.peer_max_ack_delay_us)
                    .saturating_mul(backoff);
                v.space.last_ack_eliciting_tx.max(v.pto_anchor).add_us(pto)
            })
        });
        let pacing = v.pacing_at.filter(|_| {
            v.pacing_credit == 0
                && self.mp.meta(slot).stage == Stage::Open
                && (v.path_frame_pending || self.ack_eliciting_pending(Application))
        });
        let candidate = v.candidate.as_ref().map(CandidatePath::timer);
        [loss, v.space.ack_deadline, pacing, candidate]
            .into_iter()
            .flatten()
            .min()
    }

    /// The current path stopped answering, but others are open. Unlike on the
    /// only path, waiting for an ACK before declaring loss would needlessly
    /// stall what is in flight here (RFC 10069 §5.7).
    ///
    /// Returns false if there is no other path to fall back on.
    pub(super) fn on_path_pto(&mut self) -> bool {
        let cur = self.mp.cur();
        if !self.open_slots().any(|s| s != cur) {
            return false;
        }
        if self.recovery.pto_count + 1 < SUSPECT_PTOS && self.recovery.sent.iter().any(|p| !p.used)
        {
            // Probe as usual, and give the oldest packet's payload another
            // chance, on whichever path is best.
            let oldest = (0..P)
                .filter(|&i| {
                    let p = &self.recovery.sent[i];
                    p.used && p.ack_eliciting && p.path as usize == cur
                })
                .min_by_key(|&i| self.recovery.sent[i].pn);
            if let Some(i) = oldest {
                let p = &mut self.recovery.sent[i];
                let stripped = p.without_payload();
                let p = core::mem::replace(p, stripped);
                self.requeue_sent_payload(&p);
            }
            self.spaces[Application.index()].probes = PTO_PROBE_COUNT;
            return true;
        }
        // Treat the path as broken for now: move everything to other paths
        // and free the tracking slots they need. A lone PING per backed-off
        // PTO finds out if it recovers.
        self.requeue_path_packets();
        self.recovery.cc.on_persistent_congestion();
        self.recovery.lost_run_start = None;
        let space = &mut self.spaces[Application.index()];
        space.loss_time = None;
        space.probes = 1;
        true
    }

    // ---------------------------------------------------------------------
    // Events

    pub(super) fn take_path_event(&mut self) -> Option<Event> {
        self.mp.metas_mut().find_map(|m| {
            let id = MultipathId(m.id);
            if core::mem::take(&mut m.opened_event) {
                return Some(Event::PathOpened(id));
            }
            let code = m.closed_event.take()?;
            Some(Event::PathClosed { id, code })
        })
    }

    pub(super) fn has_path_event(&self) -> bool {
        self.mp
            .metas()
            .any(|m| m.opened_event || m.closed_event.is_some())
    }
}
