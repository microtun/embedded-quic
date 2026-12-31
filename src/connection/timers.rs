//! Connection timers, loss timeout and PTO scheduling.

use super::*;
use defmt_or_log::debug;

/// Idle timeout and keep-alive bookkeeping.
pub(super) struct Timers {
    pub(super) idle_timeout_us: u64,
    pub(super) idle_deadline: Option<Instant>,
    pub(super) keepalive_pending: bool,
    /// Ack-eliciting 1-RTT packets sent since an ACK last acknowledged
    /// something new.
    pub(super) eliciting_since_ack: u16,
    /// Send a PING so the peer's ACK isn't delayed (see `on_eliciting_sent`).
    pub(super) ack_nudge_pending: bool,
    pub(super) ack_eliciting_since_rx: bool,
    pub(super) last_ack_eliciting_tx: Instant,
}

impl Timers {
    pub(super) const NEW: Self = Self::new(0, Instant(0));

    pub(super) const fn new(idle_timeout_us: u64, now: Instant) -> Self {
        Self {
            idle_timeout_us,
            idle_deadline: if idle_timeout_us > 0 {
                Some(now.add_us(idle_timeout_us))
            } else {
                None
            },
            keepalive_pending: false,
            eliciting_since_ack: 0,
            ack_nudge_pending: false,
            ack_eliciting_since_rx: false,
            last_ack_eliciting_tx: now,
        }
    }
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
    pub(super) fn pto_duration(&self) -> u64 {
        self.recovery
            .rtt
            .pto_base()
            .saturating_add(self.recovery.peer_max_ack_delay_us)
    }

    pub(super) fn reset_idle(&mut self, now: Instant) {
        if self.timers.idle_timeout_us > 0 {
            // RFC 9000 §10.1: idle timeout is at least three PTO periods.
            let t = self
                .timers
                .idle_timeout_us
                .max(self.max_pto_duration().saturating_mul(3));
            self.timers.idle_deadline = Some(now.add_us(t));
        }
    }

    pub(super) fn ack_eliciting_in_flight(&self, sp: PacketSpace) -> bool {
        self.recovery
            .sent
            .iter()
            .any(|p| p.used && p.ack_eliciting && self.is_ours(p, sp))
    }

    pub(super) fn pto_time_and_space(&self) -> Option<(Instant, PacketSpace)> {
        let backoff = 1u64 << self.recovery.pto_count.min(MAX_PTO_BACKOFF_EXPONENT);
        let base_dur = self.recovery.rtt.pto_base().saturating_mul(backoff);
        if !PacketSpace::ALL
            .into_iter()
            .any(|s| self.ack_eliciting_in_flight(s))
        {
            // Client anti-deadlock: arm PTO even with nothing in flight.
            let sp = if self.keys[Handshake.index()].is_some() {
                Handshake
            } else {
                Initial
            };
            return Some((self.recovery.pto_anchor.add_us(base_dur), sp));
        }
        let mut best: Option<(Instant, PacketSpace)> = None;
        for sp in PacketSpace::ALL {
            if !self.ack_eliciting_in_flight(sp) {
                continue;
            }
            let mut dur = base_dur;
            if sp == Application {
                if !self.handshake.confirmed {
                    break;
                }
                dur =
                    dur.saturating_add(self.recovery.peer_max_ack_delay_us.saturating_mul(backoff));
            }
            let t = self.spaces[sp.index()]
                .last_ack_eliciting_tx
                .max(self.recovery.pto_anchor)
                .add_us(dur);
            if best.is_none_or(|(b, _)| t < b) {
                best = Some((t, sp));
            }
        }
        best
    }

    pub(super) fn amplification_blocked(&self) -> bool {
        !self.handshake.address_validated
            && self
                .path
                .bytes_rx
                .saturating_mul(AMPLIFICATION_FACTOR)
                .saturating_sub(self.path.bytes_tx)
                < MAX_DATAGRAM as u64
    }

    pub(super) fn loss_timer(&self) -> Option<Instant> {
        let loss = PacketSpace::ALL
            .into_iter()
            .filter_map(|s| self.spaces[s.index()].loss_time)
            .min();
        if loss.is_some() {
            return loss;
        }
        if self.amplification_blocked() {
            return None;
        }
        let in_flight = PacketSpace::ALL
            .into_iter()
            .any(|s| self.ack_eliciting_in_flight(s));
        if !in_flight && self.handshake.peer_validated_us {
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
            State::Closing | State::Draining => return Some(self.close.deadline),
            _ => {}
        }
        let mut t = self.loss_timer();
        let mut take = |x: Option<Instant>| {
            if let Some(x) = x {
                t = Some(t.map_or(x, |y| y.min(x)));
            }
        };
        take(self.timers.idle_deadline);
        take(self.path.candidate.as_ref().map(CandidatePath::timer));
        take(self.path_timers());
        take(self.nat.timer());
        if self.state == State::Handshake {
            take(self.handshake.deadline);
        }
        take(self.spaces[Application.index()].ack_deadline);
        if self.recovery.pacing_credit == 0
            && !self.amplification_blocked()
            && PacketSpace::ALL.into_iter().any(|sp| {
                self.tx_ready(sp)
                    && self.spaces[sp.index()].probes == 0
                    && self.ack_eliciting_pending(sp)
                    && self.can_send_ack_eliciting(sp)
            })
        {
            take(self.recovery.pacing_at);
        }
        if let Some(a) = self.app.as_ref()
            && a.prev_rx.is_some()
        {
            take(Some(a.prev_until));
        }
        if self.state == State::Established
            && self.cfg().keep_alive_ms > 0
            && !self.timers.keepalive_pending
        {
            take(Some(
                self.timers
                    .last_ack_eliciting_tx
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
                if now >= self.close.deadline {
                    self.state = State::Closed;
                    self.clear_secrets();
                }
                return;
            }
            _ => {}
        }
        self.for_each_used_path(|c| c.handle_path_timeout(now));
        self.handle_punch_timeout(now);
        if self.timers.idle_deadline.is_some_and(|d| now >= d)
            || (self.state == State::Handshake && self.handshake.deadline.is_some_and(|d| now >= d))
        {
            if self.state == State::Handshake {
                debug!("embedded-quic: handshake timed out");
            } else {
                debug!("embedded-quic: idle timeout");
            }
            self.state = State::Closed;
            self.close.reason = Some(CloseReason::IdleTimeout);
            self.clear_secrets();
            return;
        }
        if let Some(a) = self.app.as_mut()
            && a.prev_rx.is_some()
            && now >= a.prev_until
        {
            a.prev_rx = None;
        }
        if self.state == State::Established
            && self.cfg().keep_alive_ms > 0
            && now
                >= self
                    .timers
                    .last_ack_eliciting_tx
                    .add_us(self.cfg().keep_alive_ms * 1000)
            && !self.timers.keepalive_pending
        {
            self.timers.keepalive_pending = true;
        }
        self.for_each_used_path(|c| {
            if matches!(c.state, State::Handshake | State::Established)
                && c.loss_timer().is_some_and(|t| now >= t)
            {
                c.on_loss_timeout(now);
            }
        });
        self.service_paths(now);
    }

    /// Timers of the current path, other than for loss.
    fn handle_path_timeout(&mut self, now: Instant) {
        if self.recovery.pacing_at.is_some_and(|at| now >= at) {
            self.recovery.pacing_at = None;
            self.recovery.pacing_credit = PACING_BURST;
        }
        if self.path.candidate.is_some_and(|p| now >= p.expires) {
            self.abandon_candidate(now);
        }
        if let Some(p) = self.path.candidate.as_mut()
            && now >= p.next_probe
        {
            p.retry_armed = false;
        }
        if self.spaces[Application.index()]
            .ack_deadline
            .is_some_and(|d| now >= d)
        {
            self.spaces[Application.index()].ack_now = true;
            self.spaces[Application.index()].ack_deadline = None;
        }
    }

    pub(super) fn on_loss_timeout(&mut self, now: Instant) {
        if let Some(sp) = PacketSpace::ALL
            .into_iter()
            .filter(|&s| self.spaces[s.index()].loss_time.is_some())
            .min_by_key(|&s| self.spaces[s.index()].loss_time)
        {
            self.detect_lost(now, sp);
            return;
        }
        let in_flight = PacketSpace::ALL
            .into_iter()
            .any(|s| self.ack_eliciting_in_flight(s));
        let sp = match self.pto_time_and_space() {
            Some((_, sp)) => sp,
            None => return,
        };
        if sp == Application && in_flight && self.on_path_pto() {
            self.recovery.pto_count = self.recovery.pto_count.saturating_add(1);
            self.recovery.pto_anchor = now;
            return;
        }
        if self.recovery.sent.iter().all(|p| p.used) {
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
            self.spaces[sp.index()].probes = 1;
        } else {
            self.spaces[sp.index()].probes = PTO_PROBE_COUNT;
        }
        if sp != Application {
            self.crypto_send.requeue_unacked(sp);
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
        self.recovery.pto_count = self.recovery.pto_count.saturating_add(1);
        self.recovery.pto_anchor = now;
    }
}
