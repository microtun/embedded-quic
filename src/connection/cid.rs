//! Peer connection ID management.

use super::*;

/// Connection IDs the peer issued to us, and their retirement.
pub(super) struct PeerCids {
    /// Stateless reset token for the active peer CID.
    pub(super) reset_token: Option<[u8; RESET_TOKEN_LEN]>,
    /// Spare peer connection ID (sequence, cid, reset token).
    pub(super) spare: Option<(u64, ConnectionId, [u8; RESET_TOKEN_LEN])>,
    /// Sequence number of the active peer CID.
    pub(super) seq: u64,
    pub(super) retire_queue: heapless::Deque<u64, RETIRE_LIMIT>,
    /// Retirements queued or in flight and not yet acknowledged. Bounded by
    /// `RETIRE_LIMIT`, so a requeue after loss always finds a free slot.
    pub(super) retire_outstanding: u8,
    /// Largest Retire Prior To received (RFC 9000 §19.15).
    pub(super) max_retire_prior_to: u64,
    pub(super) retired: crate::ranges::RangeSet<8>,
}

impl PeerCids {
    pub(super) const NEW: Self = Self {
        reset_token: None,
        spare: None,
        seq: 0,
        retire_queue: heapless::Deque::new(),
        retire_outstanding: 0,
        max_retire_prior_to: 0,
        retired: crate::ranges::RangeSet::new(),
    };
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
    /// NEW_CONNECTION_ID (RFC 9000 §5.1.1, §19.15). We advertise
    /// active_connection_id_limit = 2, so we hold the active CID plus at most
    /// one spare. Every CID the peer issued is either held or retired.
    pub(super) fn on_new_cid(
        &mut self,
        seq: u64,
        retire_prior_to: u64,
        cid: &[u8],
        token: [u8; RESET_TOKEN_LEN],
    ) -> Result<(), TransportError> {
        // An unused multipath path starts without a connection ID.
        if self.dcid.is_empty() && self.path_id() == 0 {
            return Err(TransportError::proto(
                "NEW_CONNECTION_ID with zero-length cid",
            ));
        }
        let cid = ConnectionId::new(cid).unwrap();
        // A retransmitted NEW_CONNECTION_ID must never resurrect a CID we
        // already used and retired (especially after moving to another path).
        if self.peer_cids.retired.contains(seq) {
            return Ok(());
        }
        if self.peer_cid_used_elsewhere(&cid, &token) {
            return Err(TransportError::proto("cid or reset token reuse"));
        }
        if self.dcid.is_empty() {
            self.peer_cids.max_retire_prior_to =
                self.peer_cids.max_retire_prior_to.max(retire_prior_to);
            if seq < self.peer_cids.max_retire_prior_to {
                return self.queue_retire(seq);
            }
            self.dcid = cid;
            self.peer_cids.seq = seq;
            self.peer_cids.reset_token = Some(token);
            return Ok(());
        }
        // Retransmission of a CID we hold: must be identical.
        let held = core::iter::once((self.peer_cids.seq, self.dcid, self.peer_cids.reset_token))
            .chain(self.peer_cids.spare.map(|(s, c, t)| (s, c, Some(t))));
        for (s, c, t) in held {
            if s == seq {
                if c != cid || t.is_some_and(|old| old != token) {
                    return Err(TransportError::proto("cid sequence reuse"));
                }
                if t.is_none() && s == self.peer_cids.seq {
                    self.peer_cids.reset_token = Some(token);
                }
                return Ok(());
            }
            if c == cid || t == Some(token) {
                return Err(TransportError::proto("cid or reset token reuse"));
            }
        }
        // Retire Prior To values that don't increase are ignored.
        self.peer_cids.max_retire_prior_to =
            self.peer_cids.max_retire_prior_to.max(retire_prior_to);
        let rpt = self.peer_cids.max_retire_prior_to;
        if self.path.candidate.is_some_and(|p| p.fresh_seq.is_some()) && self.peer_cids.seq < rpt {
            // A CID already used on the candidate must not become the active
            // CID on the old address. Retire that candidate CID first.
            if let Some(p) = self.path.candidate.take()
                && let Some(s) = p.fresh_seq
                && self.peer_cids.spare.is_some_and(|(seq, _, _)| seq == s)
            {
                self.queue_retire(s)?;
                self.peer_cids.spare = None;
            }
        }
        if let Some((s, _, _)) = self.peer_cids.spare
            && s < rpt
        {
            self.queue_retire(s)?;
            self.peer_cids.spare = None;
        }
        if seq < rpt {
            // Obsolete on arrival: retire it (a duplicate RETIRE for a CID
            // retired earlier is harmless).
            self.queue_retire(seq)?;
        } else if self.peer_cids.spare.is_some() {
            if self.peer_cids.seq >= rpt {
                return Err(TransportError::new(
                    code::CONNECTION_ID_LIMIT_ERROR,
                    "too many connection ids",
                ));
            }
            // The active CID is being retired: promote the spare and keep
            // the new CID as the next spare.
            self.switch_to_spare()?;
            self.peer_cids.spare = Some((seq, cid, token));
            return Ok(());
        } else {
            self.peer_cids.spare = Some((seq, cid, token));
        }
        if self.peer_cids.seq < rpt {
            self.switch_to_spare()?;
        }
        Ok(())
    }

    /// Retire the active CID and start using the spare.
    pub(super) fn switch_to_spare(&mut self) -> Result<(), TransportError> {
        let Some((s, c, t)) = self.peer_cids.spare.take() else {
            return Err(TransportError::proto("no connection id left"));
        };
        let old = self.peer_cids.seq;
        if let Err(e) = self.queue_retire(old) {
            self.peer_cids.spare = Some((s, c, t));
            return Err(e);
        }
        self.dcid = c;
        self.peer_cids.seq = s;
        self.peer_cids.reset_token = Some(t);
        Ok(())
    }

    /// Queue a new RETIRE_CONNECTION_ID. RFC 9000 §5.1.2: a CID must never be
    /// forgotten without retiring it; too many unacknowledged retirements is a
    /// CONNECTION_ID_LIMIT_ERROR.
    pub(super) fn queue_retire(&mut self, seq: u64) -> Result<(), TransportError> {
        if self.peer_cids.retired.contains(seq) {
            return Ok(());
        }
        if self.peer_cids.retire_outstanding as usize >= RETIRE_LIMIT {
            return Err(TransportError::new(
                code::CONNECTION_ID_LIMIT_ERROR,
                "too many unacknowledged retirements",
            ));
        }
        if !self.peer_cids.retired.insert(seq, seq + 1) {
            return Err(TransportError::new(
                code::CONNECTION_ID_LIMIT_ERROR,
                "retired connection id history exhausted",
            ));
        }
        self.peer_cids.retire_outstanding += 1;
        self.requeue_retire(seq);
        Ok(())
    }

    /// Put a retirement (new or lost in transit) back in the send queue.
    /// Never fails: queued entries never exceed `retire_outstanding`.
    pub(super) fn requeue_retire(&mut self, seq: u64) {
        let result = self.peer_cids.retire_queue.push_back(seq);
        debug_assert!(result.is_ok(), "retire queue overflow");
    }
}
