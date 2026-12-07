//! Application packet protection and key updates.

use super::*;

impl<'a, const S: usize, const B: usize, const P: usize, const D: usize>
    Connection<'a, S, B, P, D>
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
        // Retain old receive keys for three PTOs (RFC 9001 §6.5).
        let keep = self.pto_duration().saturating_mul(3);
        let a = self.app.as_mut().unwrap();
        if a.prev_rx.is_some() && now >= a.prev_until {
            a.prev_rx = None;
        }
        let phase = first & packet::KEY_PHASE_BIT != 0;
        if phase == a.rx_phase {
            a.rx.open(pn, header, payload, tag)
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
            prev.open(pn, header, payload, tag)
                .map_err(|_| PacketError::Drop(DropReason::DecryptionFailed))?;
            a.prev_rx_max_pn = Some(a.prev_rx_max_pn.map_or(pn, |max| max.max(pn)));
            return Ok(());
        }
        // New key phase: the peer initiated (or answered) a key update.
        a.next_rx
            .open(pn, header, payload, tag)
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
            a.rx_update_unacked = true;
        }
        a.rotate_rx(now, pn, keep);
        self.stats.key_updates += 1;
        Ok(())
    }

    pub(super) fn maybe_initiate_key_update(&mut self) {
        if !self.handshake.confirmed {
            return;
        }
        if let Some(a) = self.app.as_mut()
            && a.tx_phase_count >= KEY_UPDATE_INTERVAL
            && a.tx_phase_acked
            && !a.rx_update_unacked
            && a.tx_phase == a.rx_phase
        {
            a.rotate_tx();
        }
    }

    /// Start a key update now (RFC 9001 §6). Fails if the handshake is not
    /// confirmed or a previous update is still in progress (including a
    /// peer-initiated update for which we have not yet emitted an ACK).
    pub fn initiate_key_update(&mut self) -> Result<(), Error> {
        if !self.handshake.confirmed {
            return Err(Error::InvalidState);
        }
        let a = self.app.as_mut().ok_or(Error::InvalidState)?;
        if !a.tx_phase_acked || a.rx_update_unacked || a.tx_phase != a.rx_phase {
            return Err(Error::InvalidState);
        }
        a.rotate_tx();
        Ok(())
    }
}
