//! Stream lifecycle, flow control and application stream API.

use super::*;

/// Connection-level flow control (RFC 9000 §4.1).
pub(super) struct FlowControl {
    /// Peer's MAX_DATA for our sending.
    pub(super) peer_max: u64,
    pub(super) sent: u64,
    /// Our advertised MAX_DATA.
    pub(super) local_max: u64,
    /// Highest received offsets summed over all streams.
    pub(super) recvd: u64,
    /// Bytes the application read or we discarded.
    pub(super) consumed: u64,
    /// A MAX_DATA update must be sent.
    pub(super) update_pending: bool,
}

impl FlowControl {
    pub(super) const NEW: Self = Self {
        peer_max: 0,
        sent: 0,
        local_max: 0,
        recvd: 0,
        consumed: 0,
        update_pending: false,
    };
}

/// Stream-count limits, indexed by direction (0 = bidirectional, 1 = uni).
pub(super) struct StreamLimits {
    /// Index of the next stream we open.
    pub(super) next_local: [u64; 2],
    /// Peer's MAX_STREAMS for streams we open.
    pub(super) peer_max: [u64; 2],
    /// Peer-initiated streams opened so far.
    pub(super) remote_opened: [u64; 2],
    /// Our advertised MAX_STREAMS.
    pub(super) local_max: [u64; 2],
    /// A MAX_STREAMS update must be sent.
    pub(super) update_pending: [bool; 2],
}

impl StreamLimits {
    pub(super) const NEW: Self = Self {
        next_local: [0; 2],
        peer_max: [0; 2],
        remote_opened: [0; 2],
        local_max: [0; 2],
        update_pending: [false; 2],
    };
}

/// Bounded FIFO history of (stream ID, final size) for recently closed
/// streams, to validate delayed frames.
pub(super) struct ClosedStreams<const S: usize> {
    pub(super) final_sizes: [Option<(u64, u64)>; S],
    pub(super) next: usize,
}

impl<const S: usize> ClosedStreams<S> {
    pub(super) const NEW: Self = Self {
        final_sizes: [None; S],
        next: 0,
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
    pub(super) fn find_stream(&self, id: u64) -> Option<usize> {
        self.streams.iter().position(|s| s.active && s.id == id)
    }

    /// Locate (or open, for peer-initiated streams) the stream a frame refers to.
    /// `need_send`/`need_recv` express which side the frame concerns from our
    /// perspective. Returns `None` for streams that already closed.
    pub(super) fn stream_for_frame(
        &mut self,
        id: u64,
        need_send: bool,
        need_recv: bool,
    ) -> Result<Option<usize>, TransportError> {
        let sid = StreamId(id);
        let local = sid.is_server_initiated() != self.is_client;
        let uni = sid.is_uni();
        if uni && ((local && need_recv) || (!local && need_send)) {
            return Err(TransportError::new(
                code::STREAM_STATE_ERROR,
                "frame for wrong stream direction",
            ));
        }
        let t = uni as usize;
        if local {
            if sid.index() >= self.stream_limits.next_local[t] {
                return Err(TransportError::new(
                    code::STREAM_STATE_ERROR,
                    "frame for unopened local stream",
                ));
            }
            return Ok(self.find_stream(id));
        }
        if sid.index() < self.stream_limits.remote_opened[t] {
            return Ok(self.find_stream(id));
        }
        if sid.index() >= self.stream_limits.local_max[t] {
            return Err(TransportError::new(
                code::STREAM_LIMIT_ERROR,
                "peer exceeded stream limit",
            ));
        }
        let peer = self.tls.peer_params().unwrap_or(TransportParams::DEFAULT);
        let peer_max = if uni {
            0
        } else {
            peer.initial_max_stream_data_bidi_local
        };
        let mut found = None;
        for idx in self.stream_limits.remote_opened[t]..=sid.index() {
            let slot = self
                .streams
                .iter()
                .position(|s| !s.active)
                .ok_or(TransportError::internal("no free stream slot"))?;
            let sid = StreamId::new(idx, self.is_client, uni);
            let s = &mut self.streams[slot];
            s.init(sid.0, !uni, true, peer_max);
            s.events.set(StreamEvent::Opened, true);
            found = Some(slot);
        }
        self.stream_limits.remote_opened[t] = sid.index() + 1;
        Ok(found)
    }

    pub(super) fn on_stream(
        &mut self,
        id: u64,
        offset: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<Reassembly, TransportError> {
        let end = offset
            .checked_add(data.len() as u64)
            .filter(|end| *end <= crate::codec::VARINT_MAX)
            .ok_or(TransportError::new(
                code::FRAME_ENCODING_ERROR,
                "stream offset overflow",
            ))?;
        let Some(i) = self.stream_for_frame(id, false, true)? else {
            return self
                .check_closed_final_size(id, end, fin)
                .map(|()| Reassembly::Stored);
        };
        let s = &mut self.streams[i];
        if s.recv
            .fin_size
            .is_some_and(|size| end > size || (fin && end != size))
        {
            return Err(TransportError::new(
                code::FINAL_SIZE_ERROR,
                "final size changed",
            ));
        }
        if end > s.local_max {
            return Err(TransportError::new(
                code::FLOW_CONTROL_ERROR,
                "stream flow control exceeded",
            ));
        }
        if s.peer_reset.is_some() {
            return Ok(Reassembly::Stored);
        }
        let old_highest = s.recv.highest;
        match s.recv.insert(offset, data, fin) {
            Ok(()) => {}
            Err(RecvError::FinalSize) => {
                return Err(TransportError::new(
                    code::FINAL_SIZE_ERROR,
                    "final size changed",
                ));
            }
            Err(RecvError::FlowControl) => {
                return Err(TransportError::new(
                    code::FLOW_CONTROL_ERROR,
                    "stream flow control exceeded",
                ));
            }
            Err(RecvError::Fragmented) => return Ok(Reassembly::Fragmented),
        }
        let delta = s.recv.highest - old_highest;
        if s.recv.readable() > 0 || s.recv.is_finished() {
            s.events.set(StreamEvent::Readable, s.stop.is_none());
        }
        if s.stop.is_some() {
            // App isn't reading: release flow-control credit immediately.
            let read = s.recv.readable();
            let mut sink = [0u8; 64];
            let mut left = read;
            while left > 0 {
                let (n, _) = s.recv.read(&mut sink[..left.min(64)]);
                left -= n;
                self.flow.consumed += n as u64;
            }
            // When the final size is known, discarding the unread gaps must
            // also return their connection-level flow-control credit.
            self.flow.consumed += s.recv.discard_final();
        }
        self.flow.recvd += delta;
        if self.flow.recvd > self.flow.local_max {
            return Err(TransportError::new(
                code::FLOW_CONTROL_ERROR,
                "connection flow control exceeded",
            ));
        }
        self.update_max_data();
        self.maybe_free(i);
        Ok(Reassembly::Stored)
    }

    pub(super) fn on_reset_stream(
        &mut self,
        id: u64,
        code_: u64,
        final_size: u64,
    ) -> Result<(), TransportError> {
        let Some(i) = self.stream_for_frame(id, false, true)? else {
            return self.check_closed_final_size(id, final_size, true);
        };
        let s = &mut self.streams[i];
        if final_size < s.recv.highest || s.recv.fin_size.is_some_and(|f| f != final_size) {
            return Err(TransportError::new(
                code::FINAL_SIZE_ERROR,
                "reset final size mismatch",
            ));
        }
        if final_size > s.local_max {
            return Err(TransportError::new(
                code::FLOW_CONTROL_ERROR,
                "reset beyond flow control",
            ));
        }
        if s.peer_reset.is_some() {
            return Ok(());
        }
        let delta = final_size - s.recv.highest;
        let unread = final_size - s.recv.read_offset();
        s.peer_reset = Some(code_);
        s.recv.fin_size = Some(final_size);
        s.recv.highest = final_size;
        s.events.set(StreamEvent::Reset, s.stop.is_none());
        if s.stop.is_some() {
            s.peer_reset_read = true;
        }
        self.flow.recvd += delta;
        self.flow.consumed += unread;
        if self.flow.recvd > self.flow.local_max {
            return Err(TransportError::new(
                code::FLOW_CONTROL_ERROR,
                "connection flow control exceeded",
            ));
        }
        self.update_max_data();
        self.maybe_free(i);
        Ok(())
    }

    pub(super) fn check_closed_final_size(
        &self,
        id: u64,
        end: u64,
        fin: bool,
    ) -> Result<(), TransportError> {
        if self
            .closed
            .final_sizes
            .iter()
            .flatten()
            .any(|&(sid, size)| sid == id && (end > size || (fin && end != size)))
        {
            return Err(TransportError::new(
                code::FINAL_SIZE_ERROR,
                "closed stream final size changed",
            ));
        }
        Ok(())
    }

    pub(super) fn maybe_free(&mut self, i: usize) {
        let s = &self.streams[i];
        if !s.active || !s.send_done() || !s.recv_done() || s.has_pending_events() {
            return;
        }
        let sid = StreamId(s.id);
        if let Some(size) = s.recv.fin_size {
            self.closed.final_sizes[self.closed.next] = Some((s.id, size));
            self.closed.next = (self.closed.next + 1) % S;
        }
        // Retire old slot-index references before this slot can represent a new ID.
        let bit = !(1u32 << i);
        for p in &mut self.recovery.sent {
            p.max_stream_data &= bit;
            p.reset &= bit;
            p.stop &= bit;
        }
        self.streams[i].active = false;
        let remote = sid.is_server_initiated() == self.is_client;
        if remote {
            let t = sid.is_uni() as usize;
            self.stream_limits.local_max[t] += 1;
            self.stream_limits.update_pending[t] = true;
        }
    }

    pub(super) fn update_max_data(&mut self) {
        let window = (S * B) as u64;
        if self.flow.local_max - self.flow.consumed.min(self.flow.local_max) < window / 2 {
            self.flow.local_max = self.flow.consumed + window;
            self.flow.update_pending = true;
        }
    }

    // ---------------------------------------------------------------------
    // Timers

    pub(super) fn open(&mut self, uni: bool) -> Result<StreamId, Error> {
        if self.state != State::Established {
            return Err(Error::InvalidState);
        }
        let t = uni as usize;
        if self.stream_limits.next_local[t] >= self.stream_limits.peer_max[t] {
            return Err(Error::StreamLimit);
        }
        let active = self.streams.iter().filter(|s| s.active).count() as u64;
        let reserved = (self.stream_limits.local_max[0]
            - self.stream_limits.remote_opened[0].min(self.stream_limits.local_max[0]))
            + (self.stream_limits.local_max[1]
                - self.stream_limits.remote_opened[1].min(self.stream_limits.local_max[1]));
        if active + reserved >= S as u64 {
            return Err(Error::StreamLimit);
        }
        let slot = self
            .streams
            .iter()
            .position(|s| !s.active)
            .ok_or(Error::StreamLimit)?;
        let id = StreamId::new(self.stream_limits.next_local[t], !self.is_client, uni);
        let p = self.tls.peer_params().unwrap_or(TransportParams::DEFAULT);
        let peer_max = if uni {
            p.initial_max_stream_data_uni
        } else {
            p.initial_max_stream_data_bidi_remote
        };
        self.streams[slot].init(id.0, true, !uni, peer_max);
        self.stream_limits.next_local[t] += 1;
        Ok(id)
    }

    /// Open a bidirectional stream.
    pub fn open_bidi(&mut self) -> Result<StreamId, Error> {
        self.open(false)
    }
    /// Open a unidirectional (send-only) stream.
    pub fn open_uni(&mut self) -> Result<StreamId, Error> {
        self.open(true)
    }

    pub(super) fn stream_mut(&mut self, id: StreamId) -> Result<usize, Error> {
        if self.state == State::Closed
            || self.state == State::Draining
            || self.state == State::Closing
        {
            return Err(Error::Closed);
        }
        self.find_stream(id.0).ok_or(Error::UnknownStream)
    }

    /// Queue data for sending. Returns how many bytes were accepted (may be
    /// fewer than `data.len()` if the send buffer is full; a
    /// [`Event::StreamWritable`] follows when space frees up).
    pub fn stream_write(&mut self, id: StreamId, data: &[u8], fin: bool) -> Result<usize, Error> {
        let i = self.stream_mut(id)?;
        let s = &mut self.streams[i];
        if !s.has_send {
            return Err(Error::StreamClosed);
        }
        if let Some(c) = s.peer_stop {
            return Err(Error::StopSending(c));
        }
        if s.send.fin || s.reset.is_some() {
            return Err(Error::StreamClosed);
        }
        let n = s.send.write(data);
        if n < data.len() {
            s.want_writable = true;
        } else if fin {
            s.send.fin = true;
        }
        if n == 0 && !data.is_empty() {
            return Err(Error::WouldBlock);
        }
        Ok(n)
    }

    /// Mark the end of the stream's data.
    pub fn stream_finish(&mut self, id: StreamId) -> Result<(), Error> {
        self.stream_write(id, &[], true).map(|_| ())
    }

    /// Free send-buffer space on the stream.
    pub fn stream_send_capacity(&self, id: StreamId) -> Result<usize, Error> {
        let i = self.find_stream(id.0).ok_or(Error::UnknownStream)?;
        Ok(self.streams[i].send.free_space())
    }

    /// Read in-order data. Returns `(bytes, fin)`; `fin` is true once the
    /// whole stream has been read. Returns `WouldBlock` if nothing is available.
    pub fn stream_read(&mut self, id: StreamId, out: &mut [u8]) -> Result<(usize, bool), Error> {
        let i = self.stream_mut(id)?;
        let s = &mut self.streams[i];
        if !s.has_recv {
            return Err(Error::StreamClosed);
        }
        if let Some(c) = s.peer_reset {
            s.peer_reset_read = true;
            self.maybe_free(i);
            return Err(Error::StreamReset(c));
        }
        let (n, fin) = s.recv.read(out);
        if n == 0 && !fin {
            return Err(Error::WouldBlock);
        }
        if s.recv.fin_size.is_none() {
            let new_max = s.recv.read_offset() + B as u64;
            if new_max - s.local_max >= B as u64 / 2 {
                s.local_max = new_max;
                s.msd_pending = true;
            }
        }
        if fin {
            s.fin_read = true;
            s.events.set(StreamEvent::Readable, false);
        }
        self.flow.consumed += n as u64;
        self.update_max_data();
        if fin {
            self.maybe_free(i);
        }
        Ok((n, fin))
    }

    /// Abruptly end our sending side (RESET_STREAM).
    pub fn stream_reset(&mut self, id: StreamId, code_: u64) -> Result<(), Error> {
        if code_ > crate::codec::VARINT_MAX {
            return Err(Error::InvalidState);
        }
        let i = self.stream_mut(id)?;
        let s = &mut self.streams[i];
        if !s.has_send {
            return Err(Error::StreamClosed);
        }
        s.reset_send(code_);
        Ok(())
    }

    /// Ask the peer to stop sending (STOP_SENDING); further data is discarded.
    pub fn stream_stop_sending(&mut self, id: StreamId, code_: u64) -> Result<(), Error> {
        if code_ > crate::codec::VARINT_MAX {
            return Err(Error::InvalidState);
        }
        let i = self.stream_mut(id)?;
        let s = &mut self.streams[i];
        if !s.has_recv {
            return Err(Error::StreamClosed);
        }
        if s.recv.is_finished() && s.peer_reset.is_none() {
            s.fin_read = true;
            s.events.set(StreamEvent::Readable, false);
        }
        if s.stop.is_none() && s.peer_reset.is_none() && !s.recv.is_finished() {
            s.stop = Some(LocalStop {
                code: code_,
                delivery: Delivery::Pending,
            });
            s.events.set(StreamEvent::Readable, false);
            // Drop buffered data and return its credit.
            let mut tmp = [0u8; 64];
            loop {
                let (n, _) = s.recv.read(&mut tmp);
                if n == 0 {
                    break;
                }
                self.flow.consumed += n as u64;
            }
            self.flow.consumed += s.recv.discard_final();
            self.update_max_data();
        }
        self.maybe_free(i);
        Ok(())
    }
}
