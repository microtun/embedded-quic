//! Datagram receive and authenticated frame dispatch.

use super::*;
use defmt_or_log::{debug, trace};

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
    /// Process a UDP datagram received on network path `path`. The buffer is
    /// decrypted in place.
    ///
    /// Path IDs are yours to assign, and must uniquely identify the
    /// local/remote socket-address pair for the lifetime of a validation
    /// attempt. The one the connection starts on is [`PathId::INITIAL`]; with
    /// a single path, always pass that. Datagrams from a path the connection
    /// does not use are dropped, except that a server can learn a new client
    /// path from authenticated 1-RTT packets, and that during NAT traversal
    /// attempts probes are accepted from anywhere (see [`punch`](Self::punch)).
    pub fn handle_datagram(&mut self, now: Instant, path: PathId, buf: &mut [u8]) {
        self.process_datagram(now, path, buf);
    }

    /// [`handle_datagram`](Self::handle_datagram) for a datagram that came from
    /// the address `remote`. If the peer asked for it and
    /// [`Config::address_discovery`] allows, the peer is told that address, on
    /// the path concerned and again if it changes.
    pub fn handle_datagram_from(
        &mut self,
        now: Instant,
        path: PathId,
        remote: SocketAddr,
        buf: &mut [u8],
    ) {
        self.process_datagram_from(now, path, Some(remote), buf);
    }

    pub(crate) fn process_datagram_from(
        &mut self,
        now: Instant,
        path: PathId,
        remote: Option<SocketAddr>,
        buf: &mut [u8],
    ) -> bool {
        if self.cfg.is_some_and(|cfg| cfg.address_discovery.provides()) {
            self.observe.rx_remote = remote.map(canonical);
        }
        let processed = self.process_datagram(now, path, buf);
        self.observe.rx_remote = None;
        processed
    }

    // Return true for a processed packet (including an authenticated fatal
    // error or a recognized reset). Routing may try other reset tokens only
    // when ordinary packet processing did not succeed.
    pub(crate) fn process_datagram(&mut self, now: Instant, path: PathId, buf: &mut [u8]) -> bool {
        let processed = if let Some(attempt) = self.attempt_of_datagram(buf) {
            self.on_punch_datagram(now, path, attempt, buf)
        } else {
            let slot = self.route(buf);
            self.with_slot(slot, |c| {
                c.mp.rx_slot = slot as u8;
                c.handle_datagram_on_slot(now, path, buf)
            })
        };
        self.path.rx_path = self.path.active;
        self.mp.rx_slot = 0;
        self.service_paths(now);
        processed
    }

    /// The slot of the multipath path that a datagram belongs to, which its
    /// destination connection ID decides (RFC 10069 §3).
    fn route(&self, buf: &[u8]) -> usize {
        if !self.mp.enabled {
            return 0;
        }
        match packet::parse_header(buf, LOCAL_CID_LEN) {
            Ok(h) if h.form == HeaderForm::Short => ConnectionId::new(h.dcid)
                .and_then(|cid| self.slot_of_local_cid(&cid))
                .unwrap_or(0),
            _ => 0,
        }
    }

    fn handle_datagram_on_slot(&mut self, now: Instant, path: PathId, buf: &mut [u8]) -> bool {
        if self.path.candidate.is_some_and(|p| now >= p.expires) {
            self.abandon_candidate(now);
        }
        if !self.on_active_path(path)
            && (self.is_client
                || !self.handshake.confirmed
                || self.state != State::Established
                || buf.first().is_none_or(|b| b & packet::LONG_HEADER_BIT != 0)
                || self.path.candidate.is_some_and(|p| p.id != path))
        {
            if !matches!(self.state, State::Idle | State::Closed | State::Draining) {
                self.note_drop(DropReason::WrongPath);
            }
            return false;
        }
        self.path.rx_path = path;
        self.path.rx_datagram_len = buf.len();
        self.receive_datagram(now, buf)
    }

    pub(super) fn receive_datagram(&mut self, now: Instant, buf: &mut [u8]) -> bool {
        if matches!(self.state, State::Idle | State::Closed | State::Draining) {
            return false;
        }
        if buf.len() as u64 > self.max_rx_datagram() {
            self.note_drop(DropReason::TooLarge);
            return false;
        }
        if self.rx_on_active_path() {
            self.path.bytes_rx = self.path.bytes_rx.saturating_add(buf.len() as u64);
        }
        let total = buf.len();
        let mut off = 0;
        let mut any_ok = false;
        while off < total {
            let (form, dcid, scid, token_empty, pn_offset, plen, raw_off) = {
                let h = match packet::parse_header(&buf[off..], LOCAL_CID_LEN) {
                    Ok(h) => h,
                    Err(_) => {
                        self.note_drop(DropReason::Malformed);
                        break;
                    }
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
            // The version of an Initial from the other side of a compatible
            // version switch. Other packets must match `self.version`.
            let other_version = match form {
                HeaderForm::Long {
                    ty: LongType::Initial,
                    version,
                } => Version::from_wire(version)
                    .filter(|&v| v != self.version && self.accepts_initial_version(v)),
                _ => None,
            };
            let res = match form {
                HeaderForm::VersionNegotiation => {
                    self.on_version_negotiation(now, dcid, scid, &pkt[raw_off..])
                }
                HeaderForm::UnsupportedVersion { .. } => {
                    Err(PacketError::Drop(DropReason::UnsupportedPacket))
                }
                HeaderForm::Long { version, .. }
                    if version != self.version.wire() && other_version.is_none() =>
                {
                    Err(PacketError::Drop(DropReason::UnsupportedPacket))
                }
                HeaderForm::Long {
                    ty: LongType::Retry,
                    ..
                } => self.on_retry(dcid, scid, pkt, raw_off),
                HeaderForm::Long {
                    ty: LongType::ZeroRtt,
                    ..
                } => Err(PacketError::Drop(DropReason::UnsupportedPacket)),
                // RFC 9000 §14.1: a server MUST discard Initial packets in
                // datagrams smaller than 1200 bytes.
                HeaderForm::Long {
                    ty: LongType::Initial,
                    ..
                } if !self.is_client && total < MIN_INITIAL_SIZE => {
                    Err(PacketError::Drop(DropReason::ShortInitial))
                }
                _ => self.on_protected(
                    now,
                    form,
                    other_version,
                    dcid,
                    scid,
                    token_empty,
                    pn_offset,
                    pkt,
                ),
            };
            match res {
                Ok(()) => any_ok = true,
                Err(PacketError::Drop(reason)) => self.note_drop(reason),
                Err(PacketError::Fatal(e)) => {
                    self.fail(now, e);
                    return true;
                }
            }
            if matches!(self.state, State::Closed | State::Draining) {
                return any_ok;
            }
        }
        any_ok || self.try_stateless_reset(now, self.path.rx_path, buf)
    }

    /// Largest datagram we accept.
    pub(super) fn max_rx_datagram(&self) -> u64 {
        self.cfg()
            .max_udp_payload_size
            .clamp(MIN_INITIAL_SIZE as u64, MAX_UDP_PAYLOAD_SIZE)
    }

    pub(super) fn note_drop(&mut self, reason: DropReason) {
        self.stats.dropped.record(reason);
        trace!("embedded-quic: dropped packet: {:?}", reason);
    }

    /// Only call after ordinary packet processing failed or no CID routed it.
    pub(crate) fn try_stateless_reset(&mut self, now: Instant, path: PathId, buf: &[u8]) -> bool {
        if matches!(self.state, State::Idle | State::Closed | State::Draining)
            || buf.len() < MIN_STATELESS_RESET_LEN
            || buf[0] & 0xc0 != 0x40
            || buf.len() as u64 > self.max_rx_datagram()
        {
            return false;
        }
        let mut found = false;
        self.for_each_used_path(|c| {
            found |= c
                .reset_token(now, path)
                .is_some_and(|t| crypto::ct_eq(&buf[buf.len() - RESET_TOKEN_LEN..], &t));
        });
        if found {
            self.enter_draining(now, CloseReason::StatelessReset);
        }
        found
    }

    /// The token that a stateless reset arriving on `path` would carry for the
    /// current multipath path.
    fn reset_token(&self, now: Instant, path: PathId) -> Option<[u8; RESET_TOKEN_LEN]> {
        if self.on_active_path(path) {
            self.peer_cids.reset_token
        } else if let Some(p) = self
            .path
            .candidate
            .filter(|p| p.id == path && p.tx > 0 && now < p.expires)
        {
            if let Some(seq) = p.fresh_seq {
                self.peer_cids
                    .spare
                    .filter(|(s, _, _)| *s == seq)
                    .map(|(_, _, t)| t)
            } else if !p.needs_fresh_cid {
                self.peer_cids.reset_token
            } else {
                None
            }
        } else {
            None
        }
    }

    #[cfg(test)]
    pub(crate) fn initial_pacing_for_test(&self) -> Option<Instant> {
        if self.ack_eliciting_pending(Initial) {
            self.recovery.pacing_at
        } else {
            None
        }
    }

    #[cfg(test)]
    pub(crate) fn retry_scid_for_test(&self) -> Option<ConnectionId> {
        self.handshake.retry_scid
    }

    #[cfg(test)]
    pub(crate) fn set_reset_token_for_test(&mut self, token: [u8; RESET_TOKEN_LEN]) {
        self.peer_cids.reset_token = Some(token);
    }

    pub(crate) fn admission_pending(&self) -> bool {
        self.handshake.deadline.is_some() && !self.is_closed()
    }

    pub(crate) fn release_slot_secrets(&mut self) {
        self.clear_secrets();
    }

    pub(super) fn on_version_negotiation(
        &mut self,
        now: Instant,
        dcid: ConnectionId,
        scid: ConnectionId,
        list: &[u8],
    ) -> Result<(), PacketError> {
        if !self.is_client
            || self.state != State::Handshake
            || self.handshake.got_server_packet
            || self.handshake.retry_scid.is_some()
            // Act on only one (RFC 9368 §4).
            || self.handshake.vn_original.is_some()
        {
            return Err(PacketError::Drop(DropReason::Ignored));
        }
        if dcid != self.scid
            || scid != self.odcid
            || list.is_empty()
            || !list.len().is_multiple_of(4)
        {
            return Err(PacketError::Drop(DropReason::Ignored));
        }
        if list
            .chunks(4)
            .any(|v| v == self.version.wire().to_be_bytes())
        {
            return Err(PacketError::Drop(DropReason::Ignored));
        }
        debug!("embedded-quic: server does not support our QUIC version");
        let mut offered = VersionList::EMPTY;
        for v in list.chunks(4).filter_map(|v| v.try_into().ok()) {
            if let Some(v) = Version::from_wire(u32::from_be_bytes(v)) {
                offered.push(v);
            }
        }
        if let Some(v) = offered.select(self.cfg().versions)
            && self.restart_with_version(now, v).is_ok()
        {
            return Ok(());
        }
        self.state = State::Closed;
        self.clear_secrets();
        self.close.reason = Some(CloseReason::VersionMismatch);
        Ok(())
    }

    pub(super) fn on_retry(
        &mut self,
        dcid: ConnectionId,
        scid: ConnectionId,
        pkt: &[u8],
        tok_off: usize,
    ) -> Result<(), PacketError> {
        if !self.is_client
            || self.handshake.got_server_packet
            || self.handshake.retry_scid.is_some()
            || dcid != self.scid
        {
            return Err(PacketError::Drop(DropReason::Ignored));
        }
        if scid == self.odcid || pkt.len() < tok_off + TAG_LEN {
            return Err(PacketError::Drop(DropReason::Ignored));
        }
        let body = &pkt[..pkt.len() - TAG_LEN];
        let token = &body[tok_off..];
        // Bound the token before the tag check, so the tag check never sees
        // an input it cannot authenticate.
        if token.is_empty() || token.len() > MAX_TOKEN {
            return Err(PacketError::Drop(DropReason::Ignored));
        }
        match crypto::retry_tag(self.version, self.odcid.as_slice(), body) {
            Some(t) if crypto::ct_eq(&t, &pkt[pkt.len() - TAG_LEN..]) => {}
            _ => return Err(PacketError::Drop(DropReason::Ignored)),
        }
        self.handshake.token.clear();
        self.handshake
            .token
            .extend_from_slice(token)
            .map_err(|_| PacketError::Drop(DropReason::Ignored))?;
        self.handshake.retry_scid = Some(scid);
        self.dcid = scid;
        self.install_initial_keys(self.version);
        // Reset recovery for the Initial space and resend the ClientHello.
        for p in self.recovery.sent.iter_mut().filter(|p| p.used) {
            self.recovery.cc.remove(p.size as u64);
            *p = SentPacket::EMPTY;
        }
        self.spaces[Initial.index()].loss_time = None;
        self.recovery.lost_run_start = None;
        self.recovery.pacing_at = None;
        self.recovery.pacing_credit = PACING_BURST;
        self.recovery.pto_count = 0;
        let written = self.crypto_send.written(Initial);
        self.crypto_send.on_lost(Initial, 0, written);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_protected(
        &mut self,
        now: Instant,
        form: HeaderForm,
        other_version: Option<Version>,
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
            } => Initial,
            HeaderForm::Long {
                ty: LongType::Handshake,
                ..
            } => Handshake,
            HeaderForm::Short => Application,
            _ => return Err(PacketError::Drop(DropReason::Malformed)),
        };
        let dcid_ok = if sp == Application {
            self.path.local_ids.iter().flatten().any(|c| c.cid == dcid)
        } else {
            dcid == self.scid || (!self.is_client && dcid == self.odcid)
        };
        if !dcid_ok {
            return Err(PacketError::Drop(DropReason::UnknownConnectionId));
        }
        if sp != Application {
            if self.is_client {
                if self.handshake.got_server_packet && scid != self.handshake.peer_initial_scid {
                    return Err(PacketError::Drop(DropReason::UnknownConnectionId));
                }
                // RFC 9000 §17.2.2: a server's Initial carries no token.
                if sp == Initial && !token_empty {
                    return Err(PacketError::Drop(DropReason::Malformed));
                }
            } else if scid != self.handshake.peer_initial_scid {
                return Err(PacketError::Drop(DropReason::UnknownConnectionId));
            }
        }
        if self.failed_auth >= AEAD_INTEGRITY_LIMIT {
            return Err(PacketError::Drop(DropReason::DecryptionFailed));
        }
        // The keys for an Initial of another version exist only while we open
        // it. Holding them would cost every connection RAM for a few packets.
        if let Some(v) = other_version {
            self.install_initial_keys(v);
        }
        let opened = self.unprotect(now, sp, pn_offset, pkt);
        if let Some(v) = other_version {
            if self.is_client && opened.is_ok() {
                // The server moved us to a compatible version (RFC 9368 §2.3).
                debug!("embedded-quic: server switched to compatible {:?}", v);
                self.version = v;
                self.handshake.version_settled = true;
            } else {
                self.install_initial_keys(self.version);
            }
        }
        let (first, pn, hdr_len) = opened?;
        let payload = &pkt[hdr_len..pkt.len() - TAG_LEN];
        if !self.is_client && sp == Initial {
            self.handshake.initial_integrity_verified = true;
        }
        // Reserved bits must be zero after successful decryption.
        let reserved = if sp == Application {
            first & packet::SHORT_RESERVED_BITS
        } else {
            first & packet::LONG_RESERVED_BITS
        };
        if reserved != 0 {
            return Err(TransportError::proto("reserved header bits set").into());
        }
        if self.spaces[sp.index()].is_duplicate(pn) {
            // Authenticated duplicate (or too old to tell).
            self.note_drop(DropReason::Duplicate);
            return Ok(());
        }
        self.stats.packets_received += 1;
        if self.is_client && sp != Application && !self.handshake.got_server_packet {
            self.handshake.got_server_packet = true;
            self.handshake.peer_initial_scid = scid;
            self.dcid = scid;
        }
        if self.state == State::Closing {
            self.close.send_pending = true;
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

        self.path.rx_dcid = dcid;
        let ack_eliciting = self.process_frames(now, sp, payload)?;
        if sp == Application && self.handshake.confirmed && self.state == State::Established {
            self.on_path_packet(now, dcid, pn, payload)?;
        }
        if self.state == State::Draining {
            return Ok(());
        }

        let largest_rx = self.spaces[sp.index()].largest_rx;
        self.note_remote(largest_rx.is_none_or(|l| pn > l));
        // The peer is about to forget an abandoned path (RFC 10069 §3.4.3).
        let abandoned = self.mp.current().stage == Stage::Abandoned;
        self.record_packet(now, sp, pn, ack_eliciting, abandoned);
        if sp == Application {
            self.on_sign_of_life(now);
        }
        // Idle timer restarts on any successfully processed packet.
        self.timers.ack_eliciting_since_rx = false;
        self.reset_idle(now);
        if !self.is_client && sp == Handshake {
            self.handshake.address_validated = true;
            self.discard_space(Initial);
        }
        Ok(())
    }

    /// Note a processed packet for duplicate detection, and plan its ACK. If
    /// `hurry` is set, an ack-eliciting packet is acknowledged at once.
    pub(super) fn record_packet(
        &mut self,
        now: Instant,
        sp: PacketSpace,
        pn: u64,
        ack_eliciting: bool,
        hurry: bool,
    ) {
        let space = &mut self.spaces[sp.index()];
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
            if sp != Application || space.ack_eliciting_rx >= ACK_PACKET_THRESHOLD || !in_order {
                space.ack_now = true;
            } else if space.ack_deadline.is_none() {
                space.ack_deadline = Some(now.add_us(MAX_ACK_DELAY_US));
            }
            space.ack_now |= hurry;
        }
    }

    /// Remove header protection and decrypt in place. Returns the unprotected
    /// first byte, the packet number and the header length.
    pub(super) fn unprotect(
        &mut self,
        now: Instant,
        sp: PacketSpace,
        pn_offset: usize,
        pkt: &mut [u8],
    ) -> Result<(u8, u64, usize), PacketError> {
        // Header protection.
        let (first, trunc, pn_len) = {
            let hk = match sp {
                Application => {
                    if !self.is_client && !self.tls.is_complete() {
                        // RFC 9001 §5.7
                        return Err(PacketError::Drop(DropReason::NoKeys));
                    }
                    match self.app.as_ref() {
                        Some(a) => &a.rx_hp,
                        None => return Err(PacketError::Drop(DropReason::NoKeys)),
                    }
                }
                _ => match &self.keys[sp.index()] {
                    Some(k) => &k.rx.header,
                    None => return Err(PacketError::Drop(DropReason::NoKeys)),
                },
            };
            packet::unprotect_header(pkt, pn_offset, hk)
                .map_err(|_| PacketError::Drop(DropReason::Malformed))?
        };
        let pn = packet::decode_pn(self.spaces[sp.index()].largest_rx, trunc, pn_len);
        if pn > crate::codec::VARINT_MAX {
            return Err(PacketError::Drop(DropReason::Malformed));
        }
        let hdr_len = pn_offset + pn_len;
        if pkt.len() < hdr_len + TAG_LEN {
            return Err(PacketError::Drop(DropReason::Malformed));
        }
        let plen = pkt.len();
        let (header, rest) = pkt.split_at_mut(hdr_len);
        let (payload, tag) = rest.split_at_mut(plen - hdr_len - TAG_LEN);
        let opened = if sp == Application {
            self.open_1rtt(now, first, pn, header, payload, tag)
        } else {
            let k = self.keys[sp.index()].as_ref().unwrap();
            k.rx.packet
                .open(pn, header, payload, tag)
                .map_err(|_| PacketError::Drop(DropReason::DecryptionFailed))
        };
        match opened {
            Ok(()) => {}
            Err(PacketError::Drop(reason)) => {
                self.failed_auth = self.failed_auth.saturating_add(1);
                if self.failed_auth >= AEAD_INTEGRITY_LIMIT {
                    return Err(TransportError::new(
                        code::AEAD_LIMIT_REACHED,
                        "AEAD receive limit",
                    )
                    .into());
                }
                return Err(PacketError::Drop(reason));
            }
            Err(e) => return Err(e),
        }
        Ok((first, pn, hdr_len))
    }

    pub(super) fn process_frames(
        &mut self,
        now: Instant,
        sp: PacketSpace,
        payload: &[u8],
    ) -> Result<bool, PacketError> {
        let mut r = Reader::new(payload);
        let mut ack_eliciting = false;
        if r.is_empty() {
            return Err(TransportError::proto("packet without frames").into());
        }
        while !r.is_empty() {
            let (f, ty) = frame::parse(&mut r)?;
            if sp != Application && !f.allowed_in_handshake() {
                let mut e = TransportError::proto("frame not allowed at this level");
                e.frame_type = ty;
                return Err(e.into());
            }
            ack_eliciting |= f.ack_eliciting();
            match self.on_frame(now, sp, f) {
                Ok(()) => {}
                Err(PacketError::Fatal(mut e)) => {
                    if e.frame_type == 0 {
                        e.frame_type = ty;
                    }
                    return Err(e.into());
                }
                // Not acknowledged: the peer will retransmit everything in it.
                Err(PacketError::Drop(reason)) => return Err(PacketError::Drop(reason)),
            }
            if self.state == State::Draining {
                break;
            }
        }
        Ok(ack_eliciting)
    }

    pub(super) fn on_frame(
        &mut self,
        now: Instant,
        sp: PacketSpace,
        f: Frame,
    ) -> Result<(), PacketError> {
        match f {
            Frame::Padding | Frame::Ping => {}
            Frame::Datagram { data, frame_len } => self.on_datagram(data, frame_len)?,
            // An ACK of 1-RTT packets is for path ID 0 (RFC 10069 §2.3), and
            // so are the two connection ID frames.
            Frame::Ack(a) if sp == Application => self.on_path_ack(now, 0, &a)?,
            Frame::Ack(a) => self.on_ack(now, sp, &a)?,
            Frame::Crypto { offset, data } => {
                // A server sends CRYPTO only in the negotiated version, so
                // from here on it can no longer switch (RFC 9369 §4).
                if self.is_client {
                    self.handshake.version_settled = true;
                }
                self.on_crypto(now, sp, offset, data)?.or_drop()?
            }
            Frame::Stream {
                id,
                offset,
                data,
                fin,
            } => self.on_stream(id, offset, data, fin)?.or_drop()?,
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
                    s.events.set(StreamEvent::Stop, true);
                    s.reset_send(code);
                }
            }
            Frame::MaxData(m) => self.flow.peer_max = self.flow.peer_max.max(m),
            Frame::MaxStreamData { id, max } => {
                if let Some(i) = self.stream_for_frame(id, true, false)? {
                    let s = &mut self.streams[i];
                    s.peer_max = s.peer_max.max(max);
                }
            }
            Frame::MaxStreams { bidi, max } => {
                let t = (!bidi) as usize;
                self.stream_limits.peer_max[t] = self.stream_limits.peer_max[t].max(max);
            }
            Frame::DataBlocked | Frame::StreamsBlocked => {}
            Frame::StreamDataBlocked { id } => {
                self.stream_for_frame(id, false, true)?;
            }
            Frame::NewToken => {
                if !self.is_client {
                    return Err(TransportError::proto("NEW_TOKEN from client").into());
                }
            }
            Frame::NewConnectionId {
                seq,
                retire_prior_to,
                cid,
                reset_token,
            } => {
                if let Some(slot) = self.live_slot_of(0)? {
                    self.with_slot(slot, |c| {
                        c.on_new_cid(seq, retire_prior_to, cid, reset_token)
                    })?;
                }
            }
            Frame::RetireConnectionId { seq } => {
                if let Some(slot) = self.live_slot_of(0)? {
                    self.with_slot(slot, |c| c.on_retire_local_cid(seq))?;
                }
            }
            Frame::PathAck { .. }
            | Frame::PathAbandon { .. }
            | Frame::PathStatus { .. }
            | Frame::PathNewConnectionId { .. }
            | Frame::PathRetireConnectionId { .. }
            | Frame::MaxPathId(_)
            | Frame::PathsBlocked(_)
            | Frame::PathCidsBlocked { .. } => self.on_multipath_frame(now, f)?,
            Frame::ObservedAddress { seq, address } => self.on_observed_address(seq, address)?,
            Frame::AlternativeAddress { .. }
            | Frame::PunchGrant { .. }
            | Frame::MaxPunchGrants(_)
            | Frame::PunchRequest(_)
            | Frame::PunchDone { .. } => self.on_nat_frame(now, f)?,
            Frame::PathChallenge(d) => {
                if self.rx_on_active_path() && self.mp.current().stage != Stage::Abandoned {
                    self.path.response = Some(d);
                }
            }
            Frame::PathResponse(_) => {}
            Frame::ConnectionClose { app, code, .. } => {
                self.enter_draining(now, CloseReason::Peer { app, code });
            }
            Frame::HandshakeDone => {
                if !self.is_client {
                    return Err(TransportError::proto("HANDSHAKE_DONE from client").into());
                }
                self.confirm_handshake();
            }
        }
        Ok(())
    }
}
