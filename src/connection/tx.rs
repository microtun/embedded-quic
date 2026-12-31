//! Datagram and packet construction, pacing and frame scheduling.

use super::*;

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
    pub(super) fn tx_ready(&self, sp: PacketSpace) -> bool {
        match sp {
            Application => self.app.is_some() && self.tls.is_complete(),
            _ => self.keys[sp.index()].is_some(),
        }
    }

    pub(super) fn ack_due(&self, sp: PacketSpace) -> bool {
        self.spaces[sp.index()].ack_due() || (sp == Application && self.orphan_ack_due())
    }

    /// Something ack-eliciting is waiting at this level (ignoring congestion control).
    pub(super) fn ack_eliciting_pending(&self, sp: PacketSpace) -> bool {
        if self.spaces[sp.index()].probes > 0 {
            return true;
        }
        if sp != Application {
            return self.crypto_send.has_pending(sp);
        }
        if self.path.response.is_some()
            || self.path.migration_ping
            || self.timers.ack_nudge_pending
            || self.report_pending(self.path.active)
        {
            return true;
        }
        // The rest can go on any path, so leave it to the best one.
        if !self.mp.shared {
            return false;
        }
        if self.handshake.done_frame == Pending::Pending
            || self.timers.keepalive_pending
            || self.cid_frames_pending()
            || self.path_frames_pending()
            || self.nat.frames_pending()
            || self.flow.update_pending
            || self.stream_limits.update_pending.iter().any(|&p| p)
            || self.datagram_send_pending()
        {
            return true;
        }
        let fresh_budget = self.flow.peer_max.saturating_sub(self.flow.sent);
        self.streams.iter().any(|s| {
            s.active
                && (s.msd_pending
                    || s.reset_pending()
                    || s.stop_pending()
                    || (s.can_send_data()
                        && s.send.has_pending(s.peer_max)
                        && (fresh_budget > 0 || s.send.next_chunk(1, s.peer_max, 0).is_some())))
        })
    }

    /// Called after each ack-eliciting 1-RTT packet. A receiver may hold its
    /// ACK for up to `max_ack_delay` until it has ACK_PACKET_THRESHOLD
    /// ack-eliciting packets (RFC 9000 §13.2.2). If a full send buffer leaves
    /// us with nothing else to send, the data in flight would sit unacknowledged
    /// that long, so make up the count with a PING.
    fn on_eliciting_sent(&mut self) {
        let t = &mut self.timers;
        t.eliciting_since_ack = t.eliciting_since_ack.saturating_add(1);
        if t.eliciting_since_ack >= ACK_PACKET_THRESHOLD || t.ack_nudge_pending {
            return;
        }
        let buffer_full = self
            .streams
            .iter()
            .any(|s| s.active && s.can_send_data() && s.send.free_space() == 0);
        if buffer_full && !self.ack_eliciting_pending(Application) {
            self.timers.ack_nudge_pending = true;
        }
    }

    pub(super) fn can_send_ack_eliciting(&self, sp: PacketSpace) -> bool {
        if self.spaces[sp.index()].probes > 0 {
            self.recovery.sent.iter().any(|p| !p.used)
        } else {
            self.recovery.sent[..P - PTO_RESERVE]
                .iter()
                .any(|p| !p.used)
                && (self.recovery.cc.available() >= MAX_DATAGRAM as u64
                    // One packet for each PATH_CHALLENGE, even if the window is
                    // full: the ACKs that would open it may be waiting for the
                    // peer to validate our new address.
                    || (sp == Application && self.path.response.is_some()))
        }
    }

    pub(super) fn pacing_allows(&self, now: Instant, sp: PacketSpace) -> bool {
        self.spaces[sp.index()].probes > 0
            || self.recovery.pacing_credit > 0
            || self.recovery.pacing_at.is_none_or(|at| now >= at)
    }

    pub(super) fn wants(&self, now: Instant, sp: PacketSpace) -> (bool, bool) {
        if !self.tx_ready(sp) {
            return (false, false);
        }
        let ae = self.ack_eliciting_pending(sp)
            && self.can_send_ack_eliciting(sp)
            && self.pacing_allows(now, sp);
        (ae || self.ack_due(sp), ae)
    }

    /// Produce the next datagram to send, if any, with the network path to
    /// send it on and its length. `out` must hold at least 1200 bytes.
    ///
    /// Always send on the returned path: it can be one that is still being
    /// validated. A connection that never calls [`migrate`](Self::migrate) or
    /// [`open_path`](Self::open_path), and whose peer never changes address,
    /// only returns [`PathId::INITIAL`].
    pub fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<(PathId, usize)> {
        self.service_punches();
        if let Some(probe) = self
            .poll_probes(now, out)
            .or_else(|| self.poll_punch(now, out))
        {
            return Some(probe);
        }
        if self.mp.enabled {
            return self.poll_scheduled(now, out);
        }
        self.poll_active_transmit(now, out)
            .map(|n| (self.path.active, n))
    }

    pub(super) fn poll_active_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<usize> {
        if out.len() < MAX_DATAGRAM {
            return None;
        }
        match self.state {
            State::Idle | State::Closed | State::Draining => return None,
            State::Closing => {
                if !self.close.send_pending {
                    return None;
                }
                self.close.send_pending = false;
                return self.build_datagram(now, out, true);
            }
            _ => {}
        }
        if self.recovery.sent.iter().all(|p| p.used)
            && self.is_client
            && self.tx_ready(Initial)
            && self.ack_due(Initial)
        {
            self.stats.recovery_capacity_exhaustions =
                self.stats.recovery_capacity_exhaustions.saturating_add(1);
            self.fail(
                now,
                TransportError::internal("Initial ACK tracking capacity exhausted"),
            );
            self.close.send_pending = false;
            return self.build_datagram(now, out, true);
        }
        self.maybe_initiate_key_update();
        if self
            .app
            .as_ref()
            .is_some_and(|a| a.tx_phase_count >= AEAD_CONFIDENTIALITY_LIMIT - 1)
            || PacketSpace::INITIAL_AND_HANDSHAKE.into_iter().any(|sp| {
                self.tx_ready(sp)
                    && self.spaces[sp.index()].next_pn >= AEAD_CONFIDENTIALITY_LIMIT - 1
            })
        {
            self.fail(
                now,
                TransportError::new(code::AEAD_LIMIT_REACHED, "AEAD send limit"),
            );
            self.close.send_pending = false;
            return self.build_datagram(now, out, true);
        }
        let n = self.build_datagram(now, out, false);
        self.update_app_limited(now);
        n
    }

    /// Classify the sender after a poll (RFC 9002 §7.8). The window counts as
    /// used when it is full, or when data is waiting that only pacing holds
    /// back. Otherwise the sender is underusing the window: it has nothing to
    /// send, flow control blocks it, a local limit does (sent-packet tracking
    /// capacity or the anti-amplification limit), or the caller stopped
    /// polling while a packet could still go out.
    ///
    /// Each poll overwrites the last classification, so a caller that polls
    /// until `None` leaves the true reason it stopped. A caller that stops
    /// after `Some`, because it is short of CPU or its socket is full, leaves
    /// the window underused, and must not grow it: otherwise the window grows
    /// on every ACK while the flight stays wherever the caller holds it.
    ///
    /// Pacing only excuses a window the sender would otherwise have filled.
    /// Once the window is larger than the sent-packet table can ever carry,
    /// the table, not pacing, is what stops it, so pacing no longer counts.
    pub(super) fn update_app_limited(&mut self, now: Instant) {
        if self.recovery.cc.available() < MAX_DATAGRAM as u64 {
            self.recovery.cc.set_app_limited(false, now);
            return;
        }
        let mut sendable = false;
        let mut paced = false;
        let trackable = ((P - PTO_RESERVE) * MAX_DATAGRAM) as u64;
        if self.recovery.cc.window <= trackable && !self.amplification_blocked() {
            for sp in PacketSpace::ALL {
                if self.tx_ready(sp)
                    && self.ack_eliciting_pending(sp)
                    && self.can_send_ack_eliciting(sp)
                {
                    sendable = true;
                    paced |= !self.pacing_allows(now, sp);
                }
            }
        }
        self.recovery.cc.set_app_limited(!(sendable && paced), now);
    }

    pub(super) fn build_datagram(
        &mut self,
        now: Instant,
        out: &mut [u8],
        closing: bool,
    ) -> Option<usize> {
        let mut limit = MAX_DATAGRAM;
        if !self.handshake.address_validated {
            let allowance = self
                .path
                .bytes_rx
                .saturating_mul(AMPLIFICATION_FACTOR)
                .saturating_sub(self.path.bytes_tx);
            if allowance < MAX_DATAGRAM as u64 {
                return None;
            }
            limit = limit.min(allowance.min(MAX_DATAGRAM as u64) as usize);
        }
        let wants: [(bool, bool); 3] = if closing {
            let mut w = [(false, false); 3];
            if self.handshake.confirmed && self.tx_ready(Application) {
                w[Application.index()].0 = true;
            } else if self.is_client {
                // Holding Handshake keys means the server has them too.
                // Prefer them so a padded Initial can't crowd out the alert.
                let level = if self.tx_ready(Handshake) {
                    Handshake
                } else if self.tx_ready(Application) {
                    Application
                } else {
                    Initial
                };
                w[level.index()].0 = self.tx_ready(level);
            } else {
                // RFC 9000 §10.2.3: until the server has received a Handshake
                // packet (and so still holds Initial keys) the client may not
                // have Handshake keys, so send the close at both levels. Not
                // ack-eliciting, so the server's Initial is not padded and
                // both packets share one datagram.
                w[Initial.index()].0 = self.tx_ready(Initial);
                w[Handshake.index()].0 = self.tx_ready(Handshake);
                if !w[Initial.index()].0 && !w[Handshake.index()].0 {
                    w[Application.index()].0 = self.tx_ready(Application);
                }
            }
            w
        } else {
            [
                self.wants(now, Initial),
                self.wants(now, Handshake),
                self.wants(now, Application),
            ]
        };
        let mut pos = 0;
        let mut sent_handshake = false;
        for (sp, &(wanted, ack_eliciting)) in PacketSpace::ALL.into_iter().zip(wants.iter()) {
            if !wanted {
                continue;
            }
            // A padded Initial occupies the whole datagram. Other levels are
            // sent on subsequent polls, avoiding an unprotected padding tail.
            let pad_to = if sp == Initial && (self.is_client || ack_eliciting)
                || (sp == Application && ack_eliciting && self.path.response.is_some())
            {
                MAX_DATAGRAM
            } else {
                0
            };
            let n = self.build_packet(now, sp, &mut out[pos..limit], pad_to, closing);
            if n > 0 && sp == Handshake {
                sent_handshake = true;
            }
            pos += n;
            if pos == limit || (sp == Initial && pad_to != 0 && n > 0) {
                break;
            }
        }
        if pos == 0 {
            return None;
        }
        if sent_handshake && self.is_client && !self.handshake.sent_handshake_packet {
            self.handshake.sent_handshake_packet = true;
            self.discard_space(Initial);
        }
        self.path.bytes_tx = self.path.bytes_tx.saturating_add(pos as u64);
        Some(pos)
    }

    /// Build one packet at `sp` into `buf`. Returns bytes written (0 if nothing).
    pub(super) fn build_packet(
        &mut self,
        now: Instant,
        sp: PacketSpace,
        buf: &mut [u8],
        pad_to: usize,
        closing: bool,
    ) -> usize {
        if sp == Application
            && self.app.as_ref().unwrap().tx_phase_count >= AEAD_CONFIDENTIALITY_LIMIT
        {
            return 0;
        }
        let pn = self.spaces[sp.index()].next_pn;
        if pn > crate::codec::VARINT_MAX || (sp != Application && pn >= AEAD_CONFIDENTIALITY_LIMIT)
        {
            return 0;
        }
        let pnl = packet::pn_len(pn, self.spaces[sp.index()].largest_acked);
        // --- header ---
        let (hdr_len, len_at) = {
            let mut w = Writer::new(buf);
            let r: Result<(usize, usize), BufferFull> = (|| {
                if sp == Application {
                    let phase = self.app.as_ref().unwrap().tx_phase as u8;
                    w.u8(packet::FIXED_BIT | phase << packet::KEY_PHASE_SHIFT | (pnl as u8 - 1))?;
                    w.bytes(self.dcid.as_slice())?;
                    let at = w.len();
                    w.bytes(&pn.to_be_bytes()[8 - pnl..])?;
                    Ok((w.len(), at))
                } else {
                    let ty = if sp == Initial {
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
                    if sp == Initial {
                        let tl = if self.is_client {
                            self.handshake.token.len()
                        } else {
                            0
                        };
                        w.varint(tl as u64)?;
                        w.bytes(&self.handshake.token[..tl])?;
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
                if self.spaces[sp.index()].ack_unsent && !self.spaces[sp.index()].rx.is_empty() {
                    let space = &self.spaces[sp.index()];
                    let max = w.remaining().min(ACK_FRAME_BUDGET);
                    let ranges = space.rx.iter();
                    let written = if sp != Application {
                        frame::write_ack(&mut w, ranges, 0, max)
                    } else if self.mp.enabled {
                        let id = self.path_id();
                        frame::write_path_ack(&mut w, id, ranges, space.app_ack_delay(now), max)
                    } else {
                        frame::write_ack(&mut w, ranges, space.app_ack_delay(now), max)
                    };
                    if let Ok(largest) = written {
                        ack_largest = Some(largest);
                        self.spaces[sp.index()].on_ack_written();
                    }
                }
                if sp == Application {
                    self.write_orphan_acks(now, &mut w);
                }
                if self.ack_eliciting_pending(sp)
                    && self.can_send_ack_eliciting(sp)
                    && self.pacing_allows(now, sp)
                {
                    let before = w.len();
                    if sp == Application {
                        self.write_app_frames(&mut w, &mut rec);
                    } else {
                        self.write_crypto_frames(&mut w, sp, &mut rec);
                    }
                    if w.len() == before && self.spaces[sp.index()].probes > 0 {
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
        if sp != Application {
            let l = (pnl + payload_len + TAG_LEN) as u16 | crate::codec::VARINT_2_PREFIX;
            buf[len_at..len_at + 2].copy_from_slice(&l.to_be_bytes());
        }
        // --- protect ---
        {
            let (header, rest) = buf.split_at_mut(hdr_len);
            let (payload, tail) = rest.split_at_mut(payload_len);
            let tag = match sp {
                Application => {
                    let path_id = self.path_id();
                    let app = self.app.as_ref().unwrap();
                    app.tx.seal_on_path(path_id, pn, header, payload)
                }
                _ => self.keys[sp.index()]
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
            Application => packet::protect_header(
                &mut buf[..total],
                pn_offset,
                pnl,
                &self.app.as_ref().unwrap().tx_hp,
            ),
            _ => packet::protect_header(
                &mut buf[..total],
                pn_offset,
                pnl,
                &self.keys[sp.index()].as_ref().unwrap().tx.header,
            ),
        }
        // --- bookkeeping ---
        self.spaces[sp.index()].next_pn += 1;
        self.stats.packets_sent += 1;
        if sp == Application {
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
            rec.space = sp;
            rec.path = self.mp.cur() as u8;
            rec.ack_eliciting = ack_eliciting;
            rec.size = total as u16;
            rec.pn = pn;
            rec.time = now;
            let free = self.recovery.sent.iter().position(|p| !p.used);
            match free {
                Some(i) => {
                    // Capacity was checked before mutating frame state.
                    self.recovery.sent[i] = rec;
                    self.recovery.cc.on_sent(total as u64);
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
            if self.spaces[sp.index()].probes == 0 {
                // A two-packet burst, then wait for the sum of their pacing
                // intervals. ACK-only packets and genuine PTO probes are exempt.
                if self.recovery.pacing_at.is_none_or(|at| now >= at) {
                    self.recovery.pacing_credit = PACING_BURST;
                    self.recovery.pacing_at = None;
                }
                // A peer that stalls on handshake crypto inflates the smoothed
                // RTT for dozens of samples. Only pacing follows the newest
                // sample down; loss detection keeps the smoothed RTT.
                let rtt = &self.recovery.rtt;
                let pacing_rtt = if rtt.has_sample {
                    rtt.smoothed.min(rtt.latest)
                } else {
                    rtt.smoothed
                };
                let delay = recovery::pacing_delay(total, pacing_rtt, self.recovery.cc.window);
                self.recovery.pacing_at = Some(
                    self.recovery
                        .pacing_at
                        .unwrap_or(now)
                        .max(now)
                        .add_us(delay),
                );
                self.recovery.pacing_credit = self.recovery.pacing_credit.saturating_sub(1);
            }
            self.timers.keepalive_pending = false;
            if sp == Application {
                self.on_eliciting_sent();
            }
            self.spaces[sp.index()].last_ack_eliciting_tx = now;
            self.timers.last_ack_eliciting_tx = now;
            if self.spaces[sp.index()].probes > 0 {
                self.spaces[sp.index()].probes -= 1;
            }
            if !self.timers.ack_eliciting_since_rx {
                self.timers.ack_eliciting_since_rx = true;
                self.reset_idle(now);
            }
        }
        total
    }

    pub(super) fn write_close(&mut self, w: &mut Writer, sp: PacketSpace) {
        let Some(CloseFrame {
            app,
            code: code_,
            frame_type: ft,
            reason,
        }) = self.close.frame
        else {
            return;
        };
        // Application closes must be hidden before 1-RTT (RFC 9000 §10.2.3).
        let n = if app && sp != Application {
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
        let r = if app && sp != Application {
            frame::write_close(w, false, code::APPLICATION_ERROR, 0, b"")
        } else {
            frame::write_close(w, app, code_, ft, reason.as_bytes())
        };
        let _ = r;
    }

    pub(super) fn write_crypto_frames(
        &mut self,
        w: &mut Writer,
        sp: PacketSpace,
        rec: &mut SentPacket,
    ) {
        // The loop stops at the inline range capacity, so the pushes below
        // cannot fail.
        while rec.ranges.len() < recovery::RANGES_PER_PACKET {
            let room = w.remaining();
            // Local minimum room before reserving CRYPTO header and data.
            if room < 8 {
                break;
            }
            let Some(c) = self.crypto_send.next_chunk(
                sp,
                room - frame::crypto_header_len(FRAME_OFFSET_ESTIMATE, room),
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
            self.crypto_send
                .copy_out(sp, c.offset, &mut w.buf_mut()[at..at + c.len]);
            self.crypto_send.on_sent(sp, &c);
            let range = DataRange {
                kind: 1,
                fin: false,
                len: c.len as u16,
                offset: c.offset,
                stream_id: 0,
            };
            rec.ranges
                .push(range)
                .expect("packet range capacity checked");
        }
    }

    pub(super) fn write_app_frames(&mut self, w: &mut Writer, rec: &mut SentPacket) {
        // Datagrams first: they are latency-sensitive and must fit whole, and
        // the frames below are small or can be split. Nothing is recorded in
        // `rec`, as DATAGRAM frames are never retransmitted (RFC 9221 §5.2).
        if self.mp.shared {
            self.write_datagram_frames(w);
        }
        if self.mp.shared
            && self.handshake.done_frame == Pending::Pending
            && w.varint(frame::ty::HANDSHAKE_DONE).is_ok()
        {
            self.handshake.done_frame = Pending::Sent;
            rec.ctrl |= ctrl::HANDSHAKE_DONE;
        }
        if let Some(d) = self.path.response
            && w.remaining() >= frame::PATH_FRAME_LEN
        {
            let _ = w.varint(frame::ty::PATH_RESPONSE);
            let _ = w.bytes(&d);
            self.path.response = None;
        }
        if self.path.migration_ping && w.varint(frame::ty::PING).is_ok() {
            self.path.migration_ping = false;
        }
        if let Some(row) = self.write_report(w, self.path.active) {
            self.track_report(row, rec);
        }
        if self.mp.shared {
            self.write_shared_frames(w, rec);
        }
        if self.timers.ack_nudge_pending && w.varint(frame::ty::PING).is_ok() {
            self.timers.ack_nudge_pending = false;
        }
        if self.spaces[Application.index()].probes > 0 && w.is_empty() {
            let _ = w.varint(frame::ty::PING);
        }
    }

    /// NEW_CONNECTION_ID and RETIRE_CONNECTION_ID, at most one each. With
    /// multipath the frames name the path that the connection ID is for.
    fn write_cid_frames(&mut self, w: &mut Writer, rec: &mut SentPacket) {
        let multipath = self.mp.enabled;
        // Type, path ID with multipath, and sequence number.
        let retire_len = if multipath {
            frame::MP_PATH_VARINT_FRAME_LEN
        } else {
            frame::ONE_VARINT_FRAME_LEN
        };
        // The same, retire-prior-to (0), CID length, CID and token.
        let new_len = retire_len + 1 + 1 + LOCAL_CID_LEN + RESET_TOKEN_LEN;
        for slot in 0..=M {
            let path_id = self.mp.meta(slot).id;
            if rec.ctrl & ctrl::NEW_CID == 0
                && w.remaining() >= new_len
                && let Some(c) = self
                    .local_ids_mut(slot)
                    .iter_mut()
                    .flatten()
                    .find(|c| c.pending == Pending::Pending)
            {
                if multipath {
                    let _ = w.varint(frame::ty::PATH_NEW_CONNECTION_ID);
                    let _ = w.varint(path_id.into());
                } else {
                    let _ = w.varint(frame::ty::NEW_CONNECTION_ID);
                }
                let _ = w.varint(c.seq);
                let _ = w.varint(0);
                let _ = w.u8(LOCAL_CID_LEN as u8);
                let _ = w.bytes(c.cid.as_slice());
                let _ = w.bytes(&c.token);
                c.pending = Pending::Sent;
                rec.ctrl |= ctrl::NEW_CID;
                rec.new_cid_seq = c.seq;
                rec.new_cid_slot = slot as u8;
            }
            if rec.ctrl & ctrl::RETIRE_CID == 0
                && w.remaining() >= retire_len
                && let Some(seq) = self.peer_cids_mut(slot).retire_queue.pop_front()
            {
                if multipath {
                    let _ = w.varint(frame::ty::PATH_RETIRE_CONNECTION_ID);
                    let _ = w.varint(path_id.into());
                } else {
                    let _ = w.varint(frame::ty::RETIRE_CONNECTION_ID);
                }
                let _ = w.varint(seq);
                rec.ctrl |= ctrl::RETIRE_CID;
                rec.retire_seq = seq;
                rec.retire_slot = slot as u8;
            }
        }
    }

    /// Frames that can be sent on any path.
    fn write_shared_frames(&mut self, w: &mut Writer, rec: &mut SentPacket) {
        self.write_path_frames(w, rec);
        self.write_nat_frames(w, rec);
        self.write_cid_frames(w, rec);
        if self.flow.update_pending && w.remaining() >= frame::ONE_VARINT_FRAME_LEN {
            let _ = w.varint(frame::ty::MAX_DATA);
            let _ = w.varint(self.flow.local_max);
            self.flow.update_pending = false;
            rec.ctrl |= ctrl::MAX_DATA;
        }
        for t in 0..2 {
            if self.stream_limits.update_pending[t] && w.remaining() >= frame::ONE_VARINT_FRAME_LEN
            {
                let _ = w.varint(if t == 0 {
                    frame::ty::MAX_STREAMS_BIDI
                } else {
                    frame::ty::MAX_STREAMS_UNI
                });
                let _ = w.varint(self.stream_limits.local_max[t]);
                self.stream_limits.update_pending[t] = false;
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
            if let Some(r) = &mut s.reset
                && r.delivery == Delivery::Pending
                && w.remaining() >= frame::THREE_VARINT_FRAME_LEN
            {
                let _ = w.varint(frame::ty::RESET_STREAM);
                let _ = w.varint(s.id);
                let _ = w.varint(r.code);
                let _ = w.varint(r.final_size);
                r.delivery = Delivery::Sent;
                rec.reset |= bit;
            }
            if let Some(st) = &mut s.stop
                && st.delivery == Delivery::Pending
                && w.remaining() >= frame::TWO_VARINT_FRAME_LEN
            {
                let _ = w.varint(frame::ty::STOP_SENDING);
                let _ = w.varint(s.id);
                let _ = w.varint(st.code);
                st.delivery = Delivery::Sent;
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
        // Stream data, round-robin. The loops stop at the inline range
        // capacity, so the pushes below cannot fail.
        // The last slot that put data in this packet. The next packet starts
        // after it, so every sending stream gets a turn in slot order, however
        // many slots between them are empty.
        let mut last_sent = None;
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
                let fresh_budget = self.flow.peer_max.saturating_sub(self.flow.sent);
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
                self.flow.sent += c.fresh;
                let range = DataRange {
                    kind: 2,
                    fin: c.fin,
                    len: c.len as u16,
                    offset: c.offset,
                    stream_id: id,
                };
                rec.ranges
                    .push(range)
                    .expect("packet range capacity checked");
                last_sent = Some(i);
                if c.len == 0 {
                    break;
                }
            }
        }
        if let Some(i) = last_sent {
            self.rr = (i + 1) % S;
        }
        if self.timers.keepalive_pending && w.varint(frame::ty::PING).is_ok() {
            self.timers.keepalive_pending = false;
        }
    }
}
