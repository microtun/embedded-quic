//! Connection close, draining and event delivery.

use super::*;
use defmt_or_log::debug;

/// The CONNECTION_CLOSE frame we send while closing.
#[derive(Clone, Copy)]
pub(super) struct CloseFrame {
    pub(super) app: bool,
    pub(super) code: u64,
    pub(super) frame_type: u64,
    pub(super) reason: &'static str,
}

/// Closing and draining (RFC 9000 §10.2).
pub(super) struct CloseState {
    pub(super) frame: Option<CloseFrame>,
    /// A CONNECTION_CLOSE should be sent at the next opportunity.
    pub(super) send_pending: bool,
    /// End of the closing or draining period.
    pub(super) deadline: Instant,
    pub(super) reason: Option<CloseReason>,
    /// [`Event::Closed`] was delivered.
    pub(super) reported: bool,
}

impl CloseState {
    pub(super) const NEW: Self = Self {
        frame: None,
        send_pending: false,
        deadline: Instant(0),
        reason: None,
        reported: false,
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
    pub(super) fn fail(&mut self, now: Instant, e: TransportError) {
        debug!(
            "embedded-quic: closing on error {:#x} (frame {:#x}): {}",
            e.code, e.frame_type, e.reason
        );
        self.close.reason = Some(CloseReason::LocalError(e));
        self.start_closing(now, false, e.code, e.frame_type, e.reason);
    }

    pub(super) fn start_closing(
        &mut self,
        now: Instant,
        app: bool,
        code_: u64,
        ft: u64,
        reason: &'static str,
    ) {
        if matches!(
            self.state,
            State::Closing | State::Draining | State::Closed | State::Idle
        ) {
            return;
        }
        self.close.frame = Some(CloseFrame {
            app,
            code: code_,
            frame_type: ft,
            reason,
        });
        self.state = State::Closing;
        self.close.send_pending = true;
        // Keep closing/draining state for three PTOs (RFC 9000 §10.2).
        self.close.deadline = now.add_us(self.max_pto_duration().saturating_mul(3));
        // Bound occupancy of unauthenticated handshake slots, even on TLS errors.
        if let Some(deadline) = self.handshake.deadline {
            self.close.deadline = self.close.deadline.min(deadline);
        }
    }

    pub(super) fn enter_draining(&mut self, now: Instant, reason: CloseReason) {
        if self.close.reason.is_none() {
            debug!("embedded-quic: draining: {:?}", reason);
            self.close.reason = Some(reason);
        }
        self.state = State::Draining;
        // Keep closing/draining state for three PTOs (RFC 9000 §10.2).
        self.close.deadline = now.add_us(self.max_pto_duration().saturating_mul(3));
        if let Some(deadline) = self.handshake.deadline {
            self.close.deadline = self.close.deadline.min(deadline);
        }
        self.clear_secrets();
    }

    /// Close the connection with an application error code.
    /// `code_` is clamped to 2^62-1 (the largest QUIC varint).
    pub fn close(&mut self, now: Instant, code_: u64, reason: &'static str) {
        if self.state == State::Idle {
            return;
        }
        let code_ = code_.min(crate::codec::VARINT_MAX);
        if self.close.reason.is_none() {
            debug!("embedded-quic: application close, code {}", code_);
            self.close.reason = Some(CloseReason::Local { code: code_ });
        }
        self.start_closing(now, true, code_, 0, reason);
    }

    // ---------------------------------------------------------------------
    // Events

    /// Next pending application event.
    pub fn poll_event(&mut self) -> Option<Event> {
        if self.handshake.connected_event {
            self.handshake.connected_event = false;
            return Some(Event::Connected);
        }
        if self.handshake.confirmed_event && self.state != State::Handshake {
            self.handshake.confirmed_event = false;
            return Some(Event::HandshakeConfirmed);
        }
        for i in 0..S {
            let s = &mut self.streams[i];
            if !s.active {
                continue;
            }
            let id = StreamId(s.id);
            let ev = s.events.take_next().map(|ev| match ev {
                StreamEvent::Opened => Event::StreamOpened(id),
                StreamEvent::Reset => Event::StreamReset {
                    id,
                    code: s.peer_reset.unwrap_or(0),
                },
                StreamEvent::Stop => Event::StopSending {
                    id,
                    code: s.peer_stop.unwrap_or(0),
                },
                StreamEvent::Readable => Event::StreamReadable(id),
                StreamEvent::Writable => Event::StreamWritable(id),
                StreamEvent::Finished => Event::StreamFinished(id),
            });
            if let Some(ev) = ev {
                self.maybe_free(i);
                return Some(ev);
            }
        }
        if self.take_datagram_event() {
            return Some(Event::DatagramReceived);
        }
        if let Some(ev) = self
            .take_path_event()
            .or_else(|| self.take_observed_event())
            .or_else(|| self.take_nat_event())
        {
            return Some(ev);
        }
        if let Some(r) = self.pending_close_event() {
            self.close.reported = true;
            return Some(Event::Closed(r));
        }
        None
    }

    fn pending_close_event(&self) -> Option<CloseReason> {
        if matches!(self.state, State::Closed | State::Draining | State::Closing)
            && !self.close.reported
            && let Some(r) = self.close.reason
            && (self.state == State::Closed || !matches!(r, CloseReason::Local { .. }))
        {
            Some(r)
        } else {
            None
        }
    }

    /// Whether [`poll_event`](Self::poll_event) would return an event,
    /// without consuming it.
    pub(crate) fn has_pending_event(&self) -> bool {
        self.handshake.connected_event
            || (self.handshake.confirmed_event && self.state != State::Handshake)
            || (0..S).any(|i| self.streams[i].active && self.streams[i].has_pending_events())
            || self.has_datagram_event()
            || self.has_path_event()
            || self.has_observed_event()
            || self.has_nat_event()
            || self.pending_close_event().is_some()
    }
}
