//! Application packet protection and key updates.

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
    pub(super) fn open_1rtt(
        &mut self,
        now: Instant,
        first: u8,
        pn: u64,
        header: &[u8],
        payload: &mut [u8],
        tag: &[u8],
    ) -> Result<(), PacketError> {
        // Retain old receive keys for three PTOs (RFC 9001 §6.5), of the
        // slowest path if there are several (RFC 10069 §2.5).
        let keep = self.max_pto_duration().saturating_mul(3);
        let path_id = self.path_id();
        let a = self.app.as_mut().unwrap();
        if a.prev_rx.is_some() && now >= a.prev_until {
            a.prev_rx = None;
        }
        let phase = first & packet::KEY_PHASE_BIT != 0;
        if phase == a.rx_phase {
            a.rx.open_on_path(path_id, pn, header, payload, tag)
                .map_err(|_| PacketError::Drop(DropReason::DecryptionFailed))?;
            if a.prev_rx_max_pn.is_some_and(|max| pn <= max) {
                return Err(TransportError::new(
                    code::KEY_UPDATE_ERROR,
                    "packet number crosses key generation",
                )
                .into());
            }
            a.rx_phase_first_pn = if a.rx_phase_max_pn.is_some() {
                a.rx_phase_first_pn.min(pn)
            } else {
                pn
            };
            a.rx_phase_max_pn = Some(a.rx_phase_max_pn.map_or(pn, |max| max.max(pn)));
            return Ok(());
        }
        if let Some(prev) = &a.prev_rx
            && pn < a.rx_phase_first_pn
        {
            prev.open_on_path(path_id, pn, header, payload, tag)
                .map_err(|_| PacketError::Drop(DropReason::DecryptionFailed))?;
            a.prev_rx_max_pn = Some(a.prev_rx_max_pn.map_or(pn, |max| max.max(pn)));
            return Ok(());
        }
        // New key phase: the peer initiated (or answered) a key update.
        a.next_rx
            .open_on_path(path_id, pn, header, payload, tag)
            .map_err(|_| PacketError::Drop(DropReason::DecryptionFailed))?;
        if a.rx_phase_max_pn.is_some_and(|max| pn <= max) {
            return Err(TransportError::new(
                code::KEY_UPDATE_ERROR,
                "packet number crosses key generation",
            )
            .into());
        }
        if a.tx_phase == a.rx_phase {
            // Peer-initiated: apply the optional consecutive-update check
            // (RFC 9001 §6.2) only after successful packet authentication.
            // We must also update our send keys.
            if !self.handshake.confirmed {
                return Err(TransportError::new(
                    code::KEY_UPDATE_ERROR,
                    "key update before confirmation",
                )
                .into());
            }
            if a.rx_update_unacked {
                return Err(TransportError::new(
                    code::KEY_UPDATE_ERROR,
                    "consecutive peer key updates without ACK",
                )
                .into());
            }
            a.rotate_tx();
            self.mp.on_rotate_tx();
            self.nat.on_rotate_tx();
            a.rx_update_unacked = true;
        }
        a.rotate_rx(now, pn, keep);
        self.mp.on_rotate_rx();
        self.nat.on_rotate_rx();
        self.stats.key_updates += 1;
        Ok(())
    }

    pub(super) fn maybe_initiate_key_update(&mut self) {
        if !self.handshake.confirmed || !self.key_update_spaced() {
            return;
        }
        if let Some(a) = self.app.as_mut()
            && a.tx_phase_count >= KEY_UPDATE_INTERVAL
            && a.tx_phase_acked
            && !a.rx_update_unacked
            && a.tx_phase == a.rx_phase
        {
            a.rotate_tx();
            self.mp.on_rotate_tx();
            self.nat.on_rotate_tx();
        }
    }

    /// With several paths, packets of the previous key phase can still be in
    /// transit on a slow one, and only the Key Phase bit tells the phases
    /// apart. So wait until our peer may be assumed to have dropped its old
    /// keys, as we do with ours (RFC 10069 §2.5).
    fn key_update_spaced(&self) -> bool {
        !self.mp.enabled || self.app.as_ref().is_none_or(|a| a.prev_rx.is_none())
    }

    /// Start a key update now (RFC 9001 §6). Fails if the handshake is not
    /// confirmed or a previous update is still in progress (including a
    /// peer-initiated update for which we have not yet emitted an ACK). With
    /// multipath it also fails for three times the largest PTO of all paths
    /// after the previous update (RFC 10069 §2.5).
    pub fn initiate_key_update(&mut self) -> Result<(), Error> {
        if !self.handshake.confirmed || !self.key_update_spaced() {
            return Err(Error::InvalidState);
        }
        let a = self.app.as_mut().ok_or(Error::InvalidState)?;
        if !a.tx_phase_acked || a.rx_update_unacked || a.tx_phase != a.rx_phase {
            return Err(Error::InvalidState);
        }
        a.rotate_tx();
        self.mp.on_rotate_tx();
        self.nat.on_rotate_tx();
        Ok(())
    }
}
