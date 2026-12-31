//! Unreliable datagrams (RFC 9221).

use super::*;
use crate::datagram::DatagramQueue;

/// Datagram queues and the peer's negotiated limit.
pub(super) struct Datagrams<const D: usize> {
    /// Waiting for `poll_transmit`.
    pub(super) send: DatagramQueue<D>,
    /// Waiting for `datagram_recv`.
    pub(super) recv: DatagramQueue<D>,
    /// The peer's max_datagram_frame_size; 0 if it does not accept DATAGRAM frames.
    pub(super) peer_max_frame: u64,
    /// A datagram arrived since the last [`Event::DatagramReceived`].
    pub(super) event: bool,
}

impl<const D: usize> Datagrams<D> {
    pub(super) const NEW: Self = Self {
        send: DatagramQueue::new(),
        recv: DatagramQueue::new(),
        peer_max_frame: 0,
        event: false,
    };

    pub(super) fn reset(&mut self) {
        self.send.clear();
        self.recv.clear();
        self.peer_max_frame = 0;
        self.event = false;
    }
}

/// Room for one frame in a 1-RTT packet of the fixed maximum size with the
/// longest possible header and no other frames.
const PACKET_FRAME_ROOM: usize =
    MAX_DATAGRAM - (1 + crate::types::MAX_CID_LEN + packet::MAX_PN_LEN) - TAG_LEN;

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
    /// Our max_datagram_frame_size transport parameter. Any frame up to this
    /// size, even one without a Length field, has a payload that fits the
    /// receive queue. 0 disables DATAGRAM frames.
    pub(super) const LOCAL_MAX_DATAGRAM_FRAME: u64 = if D == 0 {
        0
    } else {
        DatagramQueue::<D>::MAX_PAYLOAD as u64 + 1
    };

    /// The largest datagram payload [`datagram_send`](Self::datagram_send)
    /// accepts, or `None` if datagrams cannot be sent on this connection:
    /// before the handshake completes, when `D` is 0, or when the peer did not
    /// enable DATAGRAM frames (RFC 9221 §3).
    ///
    /// The limit is the smallest of the peer's `max_datagram_frame_size`, the
    /// local queue capacity, and what fits in one packet. This crate does not
    /// probe for a larger path MTU, so a datagram is at most about 1150 bytes.
    pub fn datagram_max_size(&self) -> Option<usize> {
        if D == 0 || !self.handshake.complete || self.datagrams.peer_max_frame == 0 {
            return None;
        }
        let frame = self.datagrams.peer_max_frame.min(PACKET_FRAME_ROOM as u64) as usize;
        if frame < frame::datagram_frame_len(0) {
            return None;
        }
        Some(frame::datagram_payload_limit(frame).min(DatagramQueue::<D>::MAX_PAYLOAD))
    }

    /// Queue an unreliable datagram for sending (RFC 9221).
    ///
    /// A datagram is sent whole in one packet, never fragmented or
    /// retransmitted, and is subject to congestion control but not to flow
    /// control. Queued datagrams go out ahead of stream data. Delivery and
    /// ordering are not guaranteed.
    ///
    /// Errors:
    /// * [`Error::InvalidState`] if [`datagram_max_size`](Self::datagram_max_size) is `None`.
    /// * [`Error::DatagramTooLarge`] if `data` is longer than `datagram_max_size`.
    /// * [`Error::WouldBlock`] if the send queue is full. Space frees as
    ///   [`poll_transmit`](Self::poll_transmit) sends queued datagrams.
    /// * [`Error::Closed`] once the connection is closing.
    pub fn datagram_send(&mut self, data: &[u8]) -> Result<(), Error> {
        if matches!(self.state, State::Closing | State::Draining | State::Closed) {
            return Err(Error::Closed);
        }
        let max = self.datagram_max_size().ok_or(Error::InvalidState)?;
        if data.len() > max {
            return Err(Error::DatagramTooLarge);
        }
        if !self.datagrams.send.push(data) {
            return Err(Error::WouldBlock);
        }
        Ok(())
    }

    /// Whether [`datagram_send`](Self::datagram_send) would accept a datagram
    /// of `len` bytes now.
    pub fn datagram_send_ready(&self, len: usize) -> bool {
        matches!(self.state, State::Established)
            && self.datagram_max_size().is_some_and(|max| len <= max)
            && self.datagrams.send.has_room(len)
    }

    /// Copy the oldest received datagram into `out` and return its length.
    ///
    /// Returns [`Error::WouldBlock`] if none is queued, or
    /// [`Error::BufferTooSmall`] (keeping the datagram queued) if `out` is
    /// shorter than [`datagram_recv_len`](Self::datagram_recv_len). Datagrams
    /// that arrive while the receive queue is full are discarded and counted
    /// in [`Stats::datagrams_dropped`]. Queued datagrams remain readable after
    /// the connection closes.
    pub fn datagram_recv(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        let len = self.datagrams.recv.front_len().ok_or(Error::WouldBlock)?;
        if out.len() < len {
            return Err(Error::BufferTooSmall);
        }
        self.datagrams.recv.pop_into(out).ok_or(Error::WouldBlock)
    }

    /// Length of the datagram [`datagram_recv`](Self::datagram_recv) would
    /// return next.
    pub fn datagram_recv_len(&self) -> Option<usize> {
        self.datagrams.recv.front_len()
    }

    /// Handle a received DATAGRAM frame.
    pub(super) fn on_datagram(&mut self, data: &[u8], frame_len: usize) -> Result<(), PacketError> {
        // RFC 9221 §3: DATAGRAM frames we did not advertise, or that exceed
        // what we advertised, are a PROTOCOL_VIOLATION.
        if Self::LOCAL_MAX_DATAGRAM_FRAME == 0 {
            return Err(TransportError::proto("DATAGRAM frames not negotiated").into());
        }
        if frame_len as u64 > Self::LOCAL_MAX_DATAGRAM_FRAME {
            return Err(TransportError::proto("DATAGRAM frame too large").into());
        }
        // A receiver may drop datagrams (RFC 9221 §5); the packet is still
        // acknowledged.
        if self.datagrams.recv.push(data) {
            self.datagrams.event = true;
            self.stats.datagrams_received += 1;
        } else {
            self.stats.datagrams_dropped += 1;
        }
        Ok(())
    }

    /// Write as many queued datagrams as fit whole in `w`, oldest first. A
    /// datagram that does not fit (for example beside an ACK frame) waits for
    /// the next packet; every datagram fits an otherwise empty packet.
    pub(super) fn write_datagram_frames(&mut self, w: &mut Writer) {
        while let Some(len) = self.datagrams.send.front_len() {
            if w.remaining() < frame::datagram_frame_len(len)
                || frame::write_datagram_header(w, len).is_err()
            {
                break;
            }
            let Ok(at) = w.skip(len) else { break };
            self.datagrams.send.pop_into(&mut w.buf_mut()[at..at + len]);
            self.stats.datagrams_sent += 1;
        }
    }

    pub(super) fn datagram_send_pending(&self) -> bool {
        !self.datagrams.send.is_empty()
    }

    /// Take the pending [`Event::DatagramReceived`], if any.
    pub(super) fn take_datagram_event(&mut self) -> bool {
        core::mem::take(&mut self.datagrams.event) && !self.datagrams.recv.is_empty()
    }

    pub(super) fn has_datagram_event(&self) -> bool {
        self.datagrams.event && !self.datagrams.recv.is_empty()
    }
}
