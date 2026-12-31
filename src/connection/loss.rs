//! ACK handling, loss detection and retransmission bookkeeping.

use super::*;

/// Flag above any packet size in the per-ACK growth list.
const ACK_GROWS: u32 = 1 << 16;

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
    pub(super) fn on_ack(
        &mut self,
        now: Instant,
        sp: PacketSpace,
        a: &AckFrame,
    ) -> Result<(), TransportError> {
        if a.largest >= self.spaces[sp.index()].next_pn {
            return Err(TransportError::proto("ACK for unsent packet"));
        }
        let space = &mut self.spaces[sp.index()];
        space.largest_acked = Some(space.largest_acked.map_or(a.largest, |l| l.max(a.largest)));
        let mut largest_newly: Option<Instant> = None;
        let mut any_new = false;
        let mut any_new_eliciting = false;
        // RFC 9002 Appendix A.7: the window grows only after this ACK's RTT
        // sample and loss detection. Until then keep just each packet's size
        // and whether it was sent after the current recovery start.
        let recovery_start = self.recovery.cc.recovery_start;
        let mut acked = self.recovery.take_ack_scratch();
        let mut n = 0;
        for (lo, hi) in a.ranges() {
            for i in 0..P {
                let p = &self.recovery.sent[i];
                if p.used && self.is_ours(p, sp) && p.pn >= lo && p.pn <= hi {
                    if p.pn == a.largest {
                        largest_newly = Some(p.time);
                    }
                    any_new = true;
                    any_new_eliciting |= p.ack_eliciting;
                    let (size, time) = self.release_acked(i);
                    let grows = !self.recovery.cc.in_recovery(time);
                    acked[n] = size as u32 | if grows { ACK_GROWS } else { 0 };
                    n += 1;
                }
            }
        }
        if let Some(t) = largest_newly
            && any_new_eliciting
            // Not from an address still being validated.
            && (self.mp.rx_slot as usize != self.mp.cur() || self.rx_on_active_path())
        {
            if self.recovery.first_rtt_sample_at.is_none() {
                self.recovery.first_rtt_sample_at = Some(now);
            }
            let latest = now.since(t);
            let delay = if sp == Application {
                a.delay
                    .saturating_mul(1 << self.recovery.peer_ack_delay_exponent)
            } else {
                0
            };
            // The ACK of a multipath packet can take any path. If it now takes
            // another one, start over with the minimum RTT (RFC 10069 §5.4).
            if self.recovery.min_rtt_slot != self.mp.rx_slot {
                self.recovery.min_rtt_slot = self.mp.rx_slot;
                self.recovery.rtt.min = u64::MAX;
            }
            self.recovery.rtt.update(
                latest,
                delay,
                self.handshake.confirmed,
                self.recovery.peer_max_ack_delay_us,
            );
        }
        if sp == Application
            && let Some(ak) = self.app.as_mut()
            && ak.tx_phase_first_pn.is_some_and(|f| a.largest >= f)
        {
            ak.tx_phase_acked = true;
        }
        self.detect_lost(now, sp);
        // Loss detection may have started a recovery period (now, which no
        // acknowledged packet was sent after) or ended one through persistent
        // congestion (so every packet counts).
        let final_start = self.recovery.cc.recovery_start;
        let rtt = self.recovery.rtt.smoothed;
        for &e in &acked[..n] {
            let grows = if final_start == recovery_start {
                e & ACK_GROWS != 0
            } else {
                final_start.is_none()
            };
            if grows {
                self.recovery.cc.grow((e & !ACK_GROWS) as u64, now, rtt);
            }
        }
        self.recovery.put_ack_scratch(acked);
        if any_new {
            if sp == Application {
                self.timers.eliciting_since_ack = 0;
            }
            if any_new_eliciting && !(self.is_client && sp == Initial) {
                self.recovery.pto_count = 0;
            }
            if self.is_client && sp != Initial {
                self.handshake.peer_validated_us = true;
            }
            if self.is_client && sp == Application && self.state == State::Established {
                self.confirm_handshake();
            }
            // RFC 9002 §6.2.1 / A.7: only an ACK that newly acknowledges
            // something restarts the PTO; duplicates must not postpone it.
            self.recovery.pto_anchor = now;
        }
        Ok(())
    }

    /// Whether `p` was sent in packet space `sp` of the current path.
    pub(super) fn is_ours(&self, p: &SentPacket, sp: PacketSpace) -> bool {
        p.space == sp && p.path as usize == self.mp.cur()
    }

    pub(super) fn record_ack_time(&mut self, time: Instant) {
        self.recovery.record_ack_time(time);
    }

    /// Acknowledge one tracked packet and grow the window at once. Real ACKs
    /// go through `on_ack`, which defers growth until after loss detection.
    #[cfg(test)]
    pub(super) fn on_packet_acked(&mut self, now: Instant, i: usize) {
        let (size, time) = self.release_acked(i);
        if !self.recovery.cc.in_recovery(time) {
            let rtt = self.recovery.rtt.smoothed;
            self.recovery.cc.grow(size as u64, now, rtt);
        }
    }

    /// Settle an acknowledged packet: free its slot, take it out of flight
    /// and deliver its frames. Returns its size and send time for window
    /// growth, which the caller applies.
    pub(super) fn release_acked(&mut self, i: usize) -> (u16, Instant) {
        let p = core::mem::replace(&mut self.recovery.sent[i], SentPacket::EMPTY);
        self.record_ack_time(p.time);
        self.recovery.cc.remove(p.size as u64);
        for r in p.ranges.iter() {
            match r.kind {
                1 => self.crypto_send.on_ack(p.space, r.offset, r.len as u64),
                2 => {
                    if let Some(si) = self.find_stream(r.stream_id) {
                        let s = &mut self.streams[si];
                        let before = s.send.free_space();
                        s.send.on_ack(r.offset, r.len as u64, r.fin);
                        if s.want_writable && s.send.free_space() > before {
                            s.want_writable = false;
                            s.events.set(StreamEvent::Writable, true);
                        }
                        if s.send.fin
                            && s.send.all_acked()
                            && s.reset.is_none()
                            && !s.finished_reported
                        {
                            s.finished_reported = true;
                            s.events.set(StreamEvent::Finished, true);
                        }
                        self.maybe_free(si);
                    }
                }
                _ => {}
            }
        }
        if p.ctrl & ctrl::HANDSHAKE_DONE != 0 {
            self.handshake.done_frame = Pending::Acked;
        }
        if p.ctrl & ctrl::NEW_CID != 0 {
            let ids = self.local_ids_mut(p.new_cid_slot as usize);
            for c in ids.iter_mut().flatten() {
                if c.seq == p.new_cid_seq {
                    c.pending = Pending::Acked;
                }
            }
        }
        if p.ctrl & ctrl::RETIRE_CID != 0 {
            let cids = self.peer_cids_mut(p.retire_slot as usize);
            cids.retire_outstanding = cids.retire_outstanding.saturating_sub(1);
        }
        self.settle_path_frames(&p, true);
        self.settle_report(&p, true);
        self.settle_nat_frames(&p, true);
        for si in 0..S {
            let s = &mut self.streams[si];
            if !s.active {
                continue;
            }
            if p.stop & (1 << si) != 0
                && let Some(st) = &mut s.stop
            {
                st.delivery = Delivery::Acked;
            }
            if p.reset & (1 << si) != 0
                && let Some(r) = &mut s.reset
                && r.delivery != Delivery::Acked
            {
                r.delivery = Delivery::Acked;
                self.maybe_free(si);
            }
        }
        (p.size, p.time)
    }

    pub(super) fn on_packet_lost(&mut self, i: usize) {
        let p = core::mem::replace(&mut self.recovery.sent[i], SentPacket::EMPTY);
        self.stats.packets_lost += 1;
        self.requeue_sent_payload(&p);
    }

    /// Requeue the payload and control frames a sent-packet record describes,
    /// as if the packet carrying them had been lost.
    pub(super) fn requeue_sent_payload(&mut self, p: &SentPacket) {
        for r in p.ranges.iter() {
            match r.kind {
                1 => self.crypto_send.on_lost(p.space, r.offset, r.len as u64),
                2 => {
                    if let Some(si) = self.find_stream(r.stream_id) {
                        let s = &mut self.streams[si];
                        if s.reset.is_none() {
                            s.send.on_lost(r.offset, r.len as u64, r.fin);
                        }
                    }
                }
                _ => {}
            }
        }
        if p.ctrl & ctrl::HANDSHAKE_DONE != 0 && self.handshake.done_frame == Pending::Sent {
            self.handshake.done_frame = Pending::Pending;
        }
        if p.ctrl & ctrl::MAX_DATA != 0 {
            self.flow.update_pending = true;
        }
        if p.ctrl & ctrl::MAX_STREAMS_BIDI != 0 {
            self.stream_limits.update_pending[0] = true;
        }
        if p.ctrl & ctrl::MAX_STREAMS_UNI != 0 {
            self.stream_limits.update_pending[1] = true;
        }
        if p.ctrl & ctrl::NEW_CID != 0 {
            let ids = self.local_ids_mut(p.new_cid_slot as usize);
            for c in ids.iter_mut().flatten() {
                if c.seq == p.new_cid_seq && c.pending == Pending::Sent {
                    c.pending = Pending::Pending;
                }
            }
        }
        if p.ctrl & ctrl::RETIRE_CID != 0 {
            self.with_slot(p.retire_slot as usize, |c| c.requeue_retire(p.retire_seq));
        }
        self.settle_path_frames(p, false);
        self.settle_report(p, false);
        self.settle_nat_frames(p, false);
        for (si, s) in self.streams.iter_mut().enumerate() {
            let bit = 1u32 << si;
            if !s.active {
                continue;
            }
            if p.max_stream_data & bit != 0 && s.recv.fin_size.is_none() {
                s.msd_pending = true;
            }
            if p.reset & bit != 0
                && let Some(r) = &mut s.reset
                && r.delivery == Delivery::Sent
            {
                r.delivery = Delivery::Pending;
            }
            if p.stop & bit != 0
                && let Some(st) = &mut s.stop
                && st.delivery == Delivery::Sent
            {
                st.delivery = Delivery::Pending;
            }
        }
    }

    pub(super) fn detect_lost(&mut self, now: Instant, sp: PacketSpace) {
        let Some(largest) = self.spaces[sp.index()].largest_acked else {
            return;
        };
        let loss_delay = self.recovery.rtt.loss_delay();
        self.spaces[sp.index()].loss_time = None;
        let mut first_lost: Option<Instant> = None;
        let mut last_lost: Option<Instant> = None;
        let mut latest_lost: Option<Instant> = None;
        for i in 0..P {
            let p = &self.recovery.sent[i];
            if !p.used || !self.is_ours(p, sp) || p.pn > largest {
                continue;
            }
            if now.since(p.time) >= loss_delay || largest >= p.pn + recovery::PACKET_THRESHOLD {
                self.recovery.cc.remove(p.size as u64);
                latest_lost = Some(latest_lost.map_or(p.time, |t| t.max(p.time)));
                if p.ack_eliciting {
                    first_lost = Some(first_lost.map_or(p.time, |t| t.min(p.time)));
                    last_lost = Some(last_lost.map_or(p.time, |t| t.max(p.time)));
                }
                self.on_packet_lost(i);
            } else {
                let t = p.time.add_us(loss_delay);
                let lt = &mut self.spaces[sp.index()].loss_time;
                *lt = Some(lt.map_or(t, |x| x.min(t)));
            }
        }
        if let Some(last) = latest_lost {
            self.recovery.cc.on_congestion_event(now, last);
        }
        if let (Some(first), Some(last)) = (first_lost, last_lost) {
            let pc = self
                .pto_duration()
                .saturating_mul(recovery::PERSISTENT_CONGESTION_THRESHOLD);
            // RFC 9002 §7.6.2 pairs any two lost packets, not just two from
            // this call: extend the run back to an earlier loss when nothing
            // in between is acknowledged or still outstanding.
            let carried = self
                .recovery
                .lost_run_start
                .filter(|&s| s < first && self.lost_run_unbroken(s, last));
            let start = carried.or(self.lost_run_unbroken(first, last).then_some(first));
            if let Some(s) = start
                && last.since(s) >= pc
            {
                self.recovery.cc.on_persistent_congestion();
                self.recovery.lost_run_start = None;
            } else {
                // An unproven run restarts at the newest loss.
                self.recovery.lost_run_start = Some(start.unwrap_or(last));
            }
        }
    }

    /// Conservative bounded proof that every packet sent in `[first, last]`
    /// was lost: none was acknowledged (as far as the bounded history can
    /// show) or is still outstanding, in any packet number space of the
    /// current path, and an RTT sample existed before `first` was sent.
    fn lost_run_unbroken(&self, first: Instant, last: Instant) -> bool {
        self.recovery.rtt.has_sample
            && self
                .recovery
                .first_rtt_sample_at
                .is_some_and(|t| t <= first)
            && self.recovery.ack_history_floor.is_none_or(|t| t < first)
            && !self
                .recovery
                .ack_history
                .iter()
                .any(|&t| t >= first && t <= last)
            && !self.recovery.sent.iter().any(|p| {
                p.used && p.path as usize == self.mp.cur() && p.time >= first && p.time <= last
            })
    }

    // --- streams (receive side) ---
}
