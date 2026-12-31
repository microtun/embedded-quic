//! Path validation, migration and local connection IDs. All of it concerns the
//! current path; see `multipath` for connections with several.

use super::*;

/// The active path, a candidate path being validated, and our own
/// connection IDs.
pub(super) struct PathState {
    pub(super) active: PathId,
    /// Path of the datagram being processed.
    pub(super) rx_path: PathId,
    /// DCID and size of the datagram being processed.
    pub(super) rx_dcid: ConnectionId,
    pub(super) rx_datagram_len: usize,
    /// Our CID the peer currently uses on the active path.
    pub(super) active_rx_cid: ConnectionId,
    pub(super) largest_non_probing: Option<u64>,
    pub(super) candidate: Option<CandidatePath>,
    pub(super) peer_disable_migration: bool,
    pub(super) migration_ping: bool,
    /// PATH_RESPONSE owed on the active path.
    pub(super) response: Option<[u8; frame::PATH_DATA_LEN]>,
    /// Keys PATH_CHALLENGE data and stateless reset tokens. Zeroized on drop.
    pub(super) secret: [u8; 32],
    pub(super) nonce: u64,
    /// Anti-amplification accounting on the active path.
    pub(super) bytes_rx: u64,
    pub(super) bytes_tx: u64,
    pub(super) local_ids: [Option<LocalCid>; 2],
    pub(super) next_local_cid: u64,
}

impl PathState {
    pub(super) const NEW: Self = Self {
        active: PathId::INITIAL,
        rx_path: PathId::INITIAL,
        rx_dcid: ConnectionId::EMPTY,
        rx_datagram_len: 0,
        active_rx_cid: ConnectionId::EMPTY,
        largest_non_probing: None,
        candidate: None,
        peer_disable_migration: false,
        migration_ping: false,
        response: None,
        secret: [0; 32],
        nonce: 0,
        bytes_rx: 0,
        bytes_tx: 0,
        local_ids: [None; 2],
        next_local_cid: 1,
    };
}

impl Drop for PathState {
    fn drop(&mut self) {
        self.secret.zeroize();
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
    /// Connection IDs under which datagrams for this connection may arrive.
    /// Includes the two issued IDs and the server's original DCID (for
    /// routing late Initials to the existing connection rather than accepting again).
    /// Empty entries are unused; prefer `accepts_local_cid` for routing, which
    /// also covers the connection IDs of additional multipath paths.
    pub fn local_cids(&self) -> [ConnectionId; 3] {
        [
            self.path.local_ids[0].map_or(ConnectionId::EMPTY, |c| c.cid),
            self.path.local_ids[1].map_or(ConnectionId::EMPTY, |c| c.cid),
            if !self.is_client {
                self.odcid
            } else {
                ConnectionId::EMPTY
            },
        ]
    }

    pub fn accepts_local_cid(&self, cid: &ConnectionId) -> bool {
        !cid.is_empty()
            && (self.local_cids().contains(cid)
                || self.slot_of_local_cid(cid).is_some()
                || self.nat.attempt_of_cid(cid).is_some())
    }

    /// The network path currently used for ordinary traffic. With several
    /// multipath paths, that of the initial one or, once it is abandoned, of
    /// the one that data prefers; see [`path_stats`](Self::path_stats) for
    /// the others.
    pub fn active_path(&self) -> PathId {
        self.primary_network_path()
    }

    /// The network path that the initial path is migrating to, if any.
    pub fn candidate_path(&self) -> Option<PathId> {
        self.path.candidate.map(|p| p.id)
    }

    /// Whether a client can initiate migration using a fresh peer-issued CID.
    pub fn can_migrate(&self) -> bool {
        self.is_client
            && self.state == State::Established
            && self.handshake.confirmed
            && !self.path.peer_disable_migration
            && self.mp.current().stage == Stage::Open
            && self.peer_cids.spare.is_some()
            && self.path.candidate.is_none()
            && (self.peer_cids.retire_outstanding as usize) < RETIRE_LIMIT
    }

    /// Switch a confirmed client to a new local network path (same server).
    /// From here on, [`poll_transmit`](Self::poll_transmit) returns `path`;
    /// pass it to [`handle_datagram`](Self::handle_datagram) for what arrives
    /// there.
    /// The new path ID must be distinct from the current one. The peer must
    /// permit active migration and have provided an unused connection ID.
    /// This is a break-before-make switch; no socket is opened by this crate.
    /// With multipath it moves the initial path. Prefer
    /// [`open_path`](Self::open_path) and then
    /// [`abandon_path`](Self::abandon_path), which leaves no gap.
    pub fn migrate(&mut self, now: Instant, path: PathId) -> Result<(), Error> {
        if path == self.path.active || !self.can_migrate() {
            return Err(Error::InvalidState);
        }
        self.switch_to_spare().map_err(|_| Error::InvalidState)?;
        self.path.active = path;
        self.path.rx_path = path;
        self.path.response = None;
        self.reset_path_recovery(now);
        self.path.migration_ping = true;
        self.path.candidate = Some(CandidatePath::new(
            path,
            true,
            self.path.active_rx_cid,
            false,
            now,
            self.path_interval(),
        ));
        Ok(())
    }

    pub(super) fn init_path_secret(&mut self, secret: &[u8; 32]) {
        self.path.secret.copy_from_slice(secret);
        self.path.active_rx_cid = self.scid;
        self.path.local_ids[0] = Some(LocalCid {
            seq: 0,
            cid: self.scid,
            token: [0; RESET_TOKEN_LEN],
            pending: Pending::Acked,
        });
    }

    pub(super) fn issue_local_cid(&mut self) {
        let Some(slot) = self.path.local_ids.iter().position(Option::is_none) else {
            return;
        };
        if self.path.next_local_cid > crate::codec::VARINT_MAX {
            return;
        }
        let seq = self.path.next_local_cid;
        // Unique for each path ID and sequence number. The initial path's
        // context, without a path ID, is shorter than any other.
        let mut context = [0u8; 12];
        context[..4].copy_from_slice(&self.path_id().to_be_bytes());
        context[4..].copy_from_slice(&seq.to_be_bytes());
        let context = &context[if self.path_id() == 0 { 4 } else { 0 }..];
        let mut bytes = [0u8; LOCAL_CID_LEN + RESET_TOKEN_LEN];
        crypto::hkdf_expand_label(&self.path.secret, b"quic local cid", context, &mut bytes);
        let cid = ConnectionId::new(&bytes[..LOCAL_CID_LEN]).unwrap();
        let mut token = [0; RESET_TOKEN_LEN];
        token.copy_from_slice(&bytes[LOCAL_CID_LEN..]);
        // Never introduce ambiguous routing within this connection.
        if cid == self.scid || cid == self.odcid || self.accepts_local_cid(&cid) {
            bytes.zeroize();
            return;
        }
        self.path.next_local_cid += 1;
        self.path.local_ids[slot] = Some(LocalCid {
            seq,
            cid,
            token,
            pending: Pending::Pending,
        });
        bytes.zeroize();
    }

    pub(super) fn on_retire_local_cid(&mut self, seq: u64) -> Result<(), TransportError> {
        if seq >= self.path.next_local_cid {
            return Err(TransportError::proto("retiring unknown connection id"));
        }
        if let Some(i) = self
            .path
            .local_ids
            .iter()
            .position(|c| c.is_some_and(|c| c.seq == seq))
        {
            if self.path.local_ids[i].is_some_and(|c| c.cid == self.path.rx_dcid) {
                return Err(TransportError::proto(
                    "retiring packet destination connection id",
                ));
            }
            self.path.local_ids[i] = None;
            if self.handshake.confirmed {
                self.issue_local_cid();
            }
        }
        Ok(())
    }

    pub(super) fn path_interval(&self) -> u64 {
        self.pto_duration()
            .max(
                self.cfg()
                    .initial_rtt_ms
                    // Initial PTO estimate: initial RTT + 4 * (initial RTT / 2), in µs.
                    .saturating_mul(3000)
                    .saturating_add(self.recovery.peer_max_ack_delay_us),
            )
            .max(recovery::GRANULARITY_US)
    }

    pub(super) fn reset_path_recovery(&mut self, now: Instant) {
        // Preserve streams and packet number spaces, but requeue old-path data
        // and discard old-path RTT/congestion history.
        self.requeue_path_packets();
        self.timers.keepalive_pending = false;
        self.reset_congestion(now);
        for s in &mut self.spaces {
            s.loss_time = None;
            s.probes = 0;
            s.last_ack_eliciting_tx = now;
        }
        self.timers.last_ack_eliciting_tx = now;
        self.reset_idle(now);
    }

    /// Start with fresh RTT and congestion state on the current path.
    pub(super) fn reset_congestion(&mut self, now: Instant) {
        self.recovery.cc = Congestion::new(self.cfg().congestion_control);
        self.recovery.pacing_at = None;
        self.recovery.pacing_credit = PACING_BURST;
        self.recovery.rtt = Rtt::new(self.cfg().initial_rtt_ms * 1000);
        self.recovery.pto_count = 0;
        self.recovery.pto_anchor = now;
        self.recovery.ack_history.clear();
        self.recovery.ack_history_floor = None;
        self.recovery.first_rtt_sample_at = None;
        self.recovery.lost_run_start = None;
    }

    /// Learn path information only after AEAD authentication, duplicate checks,
    /// and successful frame processing. Probing frames alone never migrate a
    /// remote peer. Track the highest non-probing PN across all paths.
    pub(super) fn on_path_packet(
        &mut self,
        now: Instant,
        dcid: ConnectionId,
        pn: u64,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        if self.mp.current().stage == Stage::Abandoned {
            return Ok(());
        }
        let remote = !self.rx_on_active_path();
        // Server: the client is opening this path. It has no address to fall
        // back on, so there is nothing to migrate from: any packet will do.
        let opening = !self.mp.current().bound;
        let mut validated_rtt = None;
        let mut non_probing = false;
        let mut challenge = None;
        let mut r = Reader::new(payload);
        while !r.is_empty() {
            let f = frame::parse(&mut r)?.0;
            non_probing |= !f.is_probing();
            if let Frame::PathChallenge(d) = f {
                challenge = Some(d);
            }
        }
        let newest = non_probing && self.path.largest_non_probing.is_none_or(|old| pn > old);
        if remote {
            if self.path.candidate.is_none() {
                self.path.candidate = Some(CandidatePath::new(
                    self.path.rx_path,
                    false,
                    dcid,
                    !opening && dcid != self.path.active_rx_cid,
                    now,
                    self.path_interval(),
                ));
            }
            if let Some(p) = self.path.candidate.as_mut() {
                p.rx = p.rx.saturating_add(self.path.rx_datagram_len as u64);
                if challenge.is_some() {
                    p.response = challenge;
                }
                if newest || opening {
                    p.migrate = true;
                    p.incoming_cid = dcid;
                }
            }
            if opening {
                self.mp.current_mut().stage = Stage::Opening;
            }
        } else if newest {
            self.path.active_rx_cid = dcid;
            if let Some(p) = self.path.candidate.as_mut()
                && !p.local
            {
                p.migrate = false;
            }
        }
        if newest {
            self.path.largest_non_probing = Some(pn);
        }
        // RFC 9000 section 8.2.3: the unpredictable response validates the
        // path on which its challenge was sent, even if it arrives elsewhere.
        if let Some(p) = self.path.candidate.as_mut() {
            let mut r = Reader::new(payload);
            while !r.is_empty() {
                if let Frame::PathResponse(d) = frame::parse(&mut r)?.0 {
                    for (i, (token, padded)) in p.tokens.iter().flatten().enumerate() {
                        if crypto::ct_eq(&d, token) {
                            p.reachable = true;
                            p.mtu_validated |= *padded;
                            if i + 1 == p.attempts {
                                // `next_probe` is one interval after the last.
                                let left = p.next_probe.since(now);
                                validated_rtt = p.interval.checked_sub(left);
                            }
                        }
                    }
                }
            }
        }
        if let Some(p) = self.path.candidate
            && p.mtu_validated
            && p.migrate
        {
            if !p.local {
                // A distinct incoming CID signifies deliberate migration;
                // use the fresh peer CID reserved for this path, if any.
                if let Some(seq) = p.fresh_seq {
                    if !self.peer_cids.spare.is_some_and(|(s, _, _)| s == seq) {
                        self.abandon_candidate(now);
                        return Ok(());
                    }
                    self.switch_to_spare()?;
                }
                self.path.active = p.id;
                self.path.active_rx_cid = p.incoming_cid;
                self.path.response = p.response;
                self.handshake.address_validated = true;
                self.reset_path_recovery(now);
            } else if self.path.response.is_none() {
                self.path.response = p.response;
            }
            self.path.candidate = None;
            self.on_path_validated(validated_rtt);
        }
        // Until a path is validated, only `poll_path_probe` sends on it.
        if self.mp.current().stage == Stage::Opening
            && let Some(p) = self.path.candidate.as_mut()
            && let Some(d) = self.path.response.take()
        {
            p.response = Some(d);
        }
        Ok(())
    }

    pub(super) fn abandon_candidate(&mut self, now: Instant) {
        if self.mp.current().stage == Stage::Opening {
            return self.on_open_failed(now);
        }
        if let Some(p) = self.path.candidate.take() {
            // A CID used to probe a different remote address cannot be
            // reused for a subsequent candidate, even if validation failed.
            if let Some(seq) = p.fresh_seq
                && self.peer_cids.spare.is_some_and(|(s, _, _)| s == seq)
            {
                self.peer_cids.spare = None;
                if let Err(e) = self.queue_retire(seq) {
                    self.fail(now, e);
                }
            }
        }
    }

    /// Dedicated 1-RTT probe packet, without ACKs or application data. This
    /// keeps candidate probes out of the active path's RTT/loss machinery.
    /// The candidate is limited to an initial congestion window in total.
    pub(super) fn poll_path_probe(&mut self, now: Instant, out: &mut [u8]) -> Option<usize> {
        let mut p = self.path.candidate?;
        if self.state != State::Established
            || !self.handshake.confirmed
            || now >= p.expires
            || out.len() < MAX_DATAGRAM
        {
            return None;
        }
        let dcid = if p.needs_fresh_cid {
            let (seq, cid, _) = self.peer_cids.spare?;
            if p.fresh_seq.is_some_and(|old| old != seq) {
                self.abandon_candidate(now);
                return None;
            }
            cid
        } else {
            self.dcid
        };
        // The peer opened a path, but its connection ID for it is yet to come.
        if dcid.is_empty() && self.mp.current().stage == Stage::Opening {
            return None;
        }
        let pn = self.spaces[Application.index()].next_pn;
        let pnl = packet::pn_len(pn, self.spaces[Application.index()].largest_acked);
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
            Some(self.next_challenge()?)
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
        // Written out here, as `write_report` needs the connection.
        let mut report = [0; frame::OBSERVED_ADDRESS_LEN];
        let mut report_len = 0;
        if total == MAX_DATAGRAM {
            let mut w = Writer::new(&mut report);
            let _ = self.write_report(&mut w, p.id);
            report_len = w.len();
        }
        let response = p.response.take();
        self.seal_probe(out, &dcid, total, |w| {
            if let Some(d) = response {
                w.varint(frame::ty::PATH_RESPONSE)?;
                w.bytes(&d)?;
            }
            if let Some(d) = token {
                w.varint(frame::ty::PATH_CHALLENGE)?;
                w.bytes(&d)?;
            }
            w.bytes(&report[..report_len])
        })?;
        if let Some(token) = token {
            p.tokens[p.attempts] = Some((token, total >= MAX_DATAGRAM));
            p.attempts += 1;
            p.next_probe = now.add_us(p.interval);
            p.retry_armed = true;
        }
        if p.needs_fresh_cid {
            p.fresh_seq = self.peer_cids.spare.map(|(seq, _, _)| seq);
        }
        p.tx = p.tx.saturating_add(total as u64);
        self.path.candidate = Some(p);
        Some(total)
    }

    /// Unpredictable data for a PATH_CHALLENGE, never the same twice.
    pub(super) fn next_challenge(&mut self) -> Option<[u8; frame::PATH_DATA_LEN]> {
        let nonce = self.path.nonce.checked_add(1)?;
        let mut token = [0; frame::PATH_DATA_LEN];
        crypto::hkdf_expand_label(
            &self.path.secret,
            b"quic path challenge",
            &nonce.to_be_bytes(),
            &mut token,
        );
        self.path.nonce = nonce;
        Some(token)
    }

    /// Build a 1-RTT packet of `total` bytes to `dcid` with the frames that
    /// `write` adds, padded, which loss recovery does not track.
    pub(super) fn seal_probe(
        &mut self,
        out: &mut [u8],
        dcid: &ConnectionId,
        total: usize,
        write: impl FnOnce(&mut Writer) -> Result<(), BufferFull>,
    ) -> Option<usize> {
        let path_id = self.path_id();
        let space = &self.spaces[Application.index()];
        let pn = space.next_pn;
        let pnl = packet::pn_len(pn, space.largest_acked);
        let hdr_len = 1 + dcid.len() + pnl;
        let app = self.app.as_mut()?;
        if pn > crate::codec::VARINT_MAX
            || app.tx_phase_count >= AEAD_CONFIDENTIALITY_LIMIT - 1
            || total < hdr_len + packet::MAX_PN_LEN + TAG_LEN
            || out.len() < total
        {
            return None;
        }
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
            write(&mut w).ok()?;
            let remaining = w.remaining();
            w.skip(remaining).ok()?;
        }
        tag.copy_from_slice(&app.tx.seal_on_path(path_id, pn, header, payload));
        packet::protect_header(&mut out[..total], hdr_len - pnl, pnl, &app.tx_hp);
        self.spaces[Application.index()].next_pn += 1;
        if app.tx_phase_first_pn.is_none() {
            app.tx_phase_first_pn = Some(pn);
        }
        app.tx_phase_count += 1;
        self.stats.packets_sent += 1;
        Some(total)
    }
}
