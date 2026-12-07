//! ACK handling, loss detection and retransmission bookkeeping.

use super::*;

impl<'a, const S: usize, const B: usize, const P: usize, const D: usize>
    Connection<'a, S, B, P, D>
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
        for (lo, hi) in a.ranges() {
            for i in 0..P {
                let p = &self.recovery.sent[i];
                if p.used && p.space == sp && p.pn >= lo && p.pn <= hi {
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
            && self.path.rx_path == self.path.active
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
        if any_new {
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

    pub(super) fn record_ack_time(&mut self, time: Instant) {
        self.recovery.record_ack_time(time);
    }

    pub(super) fn on_packet_acked(&mut self, i: usize) {
        let p = core::mem::replace(&mut self.recovery.sent[i], SentPacket::EMPTY);
        self.record_ack_time(p.time);
        self.recovery.cc.on_ack(p.size as u64, p.time);
        for r in p.ranges.iter() {
            match r.kind {
                1 => self.crypto_send[p.space.index()].on_ack(r.offset, r.len as u64, false),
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
            for c in self.path.local_ids.iter_mut().flatten() {
                if c.seq == p.new_cid_seq {
                    c.pending = Pending::Acked;
                }
            }
        }
        if p.ctrl & ctrl::RETIRE_CID != 0 {
            self.peer_cids.retire_outstanding = self.peer_cids.retire_outstanding.saturating_sub(1);
        }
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
                1 => self.crypto_send[p.space.index()].on_lost(r.offset, r.len as u64, false),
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
            for c in self.path.local_ids.iter_mut().flatten() {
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
            if !p.used || p.space != sp || p.pn > largest {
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
            // Conservative bounded proof: do not collapse across an ACK or any
            // still-outstanding packet (including another packet number space).
            if self.recovery.rtt.has_sample
                && last.since(first) >= pc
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
                && !self
                    .recovery
                    .sent
                    .iter()
                    .any(|p| p.used && p.time >= first && p.time <= last)
            {
                self.recovery.cc.on_persistent_congestion();
            }
        }
    }

    // --- streams (receive side) ---
}
