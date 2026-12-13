//! Server side of one benchmark run, as a sans-I/O state machine.
//!
//! This is the server half of the host tool's `Session`, without `std`: the
//! driver feeds it stream events and the current time, and prints what it
//! reports. It never touches the network itself.

use embedded_quic::{CloseReason, Connection, Error as QuicError, StreamId};

use crate::protocol::{
    ACK, CHUNK, CONTROL, MAX_CONTROL_LEN, MAX_STREAMS, Mismatch, Pattern, ProtocolError, READY,
    REPORT_HEADER_LEN, REQUEST_LEN, Report, Request,
};

/// Why a run failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(target_os = "none", derive(defmt::Format))]
pub enum PerfError {
    Quic(QuicError),
    Protocol(&'static str),
    Payload(Mismatch),
    CountMismatch {
        stream: u8,
        queued: u64,
        received: u64,
    },
    /// The client asked for more parallel streams than this build supports
    /// (`EQP_MAX_STREAMS`).
    TooManyStreams {
        requested: u8,
        supported: u8,
    },
    UnexpectedStream(u64),
    Aborted {
        stream: u64,
        code: u64,
    },
    Closed(CloseReason),
    Watchdog,
    Network,
}

impl PerfError {
    /// Application error code and reason phrase for CONNECTION_CLOSE. The
    /// host tool prints the code; the phrase shows up in packet captures.
    pub fn close_code(&self) -> (u64, &'static str) {
        match self {
            Self::TooManyStreams { .. } => (2, "too many streams for this build"),
            Self::Payload(_) => (3, "payload mismatch"),
            Self::CountMismatch { .. } => (4, "byte count mismatch"),
            Self::Watchdog => (5, "watchdog expired"),
            Self::Protocol(reason) => (1, reason),
            _ => (1, "benchmark failed"),
        }
    }
}

impl From<QuicError> for PerfError {
    fn from(e: QuicError) -> Self {
        Self::Quic(e)
    }
}

impl From<ProtocolError> for PerfError {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e.0)
    }
}

impl From<Mismatch> for PerfError {
    fn from(e: Mismatch) -> Self {
        Self::Payload(e)
    }
}

/// Something worth printing that happened during a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    /// The client's request arrived and `READY` was sent.
    Started(Request),
    /// As sender: the deadline passed and every data stream was finished.
    Queued(Report),
    /// The receiver's report: computed here (receiver) or checked here (sender).
    Received(Report),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Waiting for the request.
    Negotiating,
    /// Data is flowing; the control stream waits for the final message.
    Transferring,
    /// The report and `ACK` have been exchanged.
    Done,
}

/// How long the data phase took, by the clock and in busy CPU time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub wall_us: u64,
    pub busy_us: Option<u64>,
}

/// One progress line: application bytes moved in `[from_us, to_us)`, both
/// measured from the first byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interval {
    pub from_us: u64,
    pub to_us: u64,
    pub bytes: u64,
    pub lost: u64,
}

/// Counts application bytes from the first one onwards.
struct Meter {
    start: Option<u64>,
    busy_start: Option<u64>,
    last: u64,
    bytes: u64,
    last_bytes: u64,
    last_lost: u64,
}

impl Meter {
    const NEW: Self = Self {
        start: None,
        busy_start: None,
        last: 0,
        bytes: 0,
        last_bytes: 0,
        last_lost: 0,
    };

    fn begin(&mut self, now: u64, lost: u64, busy: Option<u64>) {
        if self.start.is_none() {
            self.start = Some(now);
            self.busy_start = busy;
            self.last = now;
            self.last_lost = lost;
        }
    }

    fn micros(&self, now: u64) -> u64 {
        self.start.map_or(1, |s| now.saturating_sub(s).max(1))
    }

    fn window(&self, now: u64, busy: Option<u64>) -> Window {
        Window {
            wall_us: self.start.map_or(0, |s| now.saturating_sub(s)),
            busy_us: self
                .busy_start
                .zip(busy)
                .map(|(start, end)| end.saturating_sub(start)),
        }
    }
}

/// Benchmark state for one connection, server side.
pub struct Session<'t> {
    request: Option<Request>,
    phase: Phase,
    control_rx: [u8; MAX_CONTROL_LEN],
    control_len: usize,
    control_fin: bool,
    /// Data streams this endpoint opened, as sender.
    streams: [StreamId; MAX_STREAMS as usize],
    opened: usize,
    next_stream: usize,
    /// Which data streams the peer has finished, as receiver.
    received_fin: [bool; MAX_STREAMS as usize],
    /// Bytes queued (as sender) or received (as receiver) on each data stream.
    offsets: [u64; MAX_STREAMS as usize],
    meter: Meter,
    /// When the sender stops offering data.
    deadline: Option<u64>,
    sender_result: Option<Report>,
    receiver_result: Option<Report>,
    window: Option<Window>,
    pattern: Pattern<'t>,
    /// The most parallel streams this build has room for.
    max_parallel: u8,
    /// Busy CPU microseconds so far, where the platform measures it.
    busy: fn() -> Option<u64>,
    read_buf: [u8; CHUNK],
}

impl<'t> Session<'t> {
    pub fn new(pattern: Pattern<'t>, max_parallel: u8, busy: fn() -> Option<u64>) -> Self {
        Self {
            request: None,
            phase: Phase::Negotiating,
            control_rx: [0; MAX_CONTROL_LEN],
            control_len: 0,
            control_fin: false,
            streams: [StreamId(0); MAX_STREAMS as usize],
            opened: 0,
            next_stream: 0,
            received_fin: [false; MAX_STREAMS as usize],
            offsets: [0; MAX_STREAMS as usize],
            meter: Meter::NEW,
            deadline: None,
            sender_result: None,
            receiver_result: None,
            window: None,
            pattern,
            max_parallel,
            busy,
            read_buf: [0; CHUNK],
        }
    }

    /// Returns to the initial state, keeping the pattern, so one value can
    /// serve connection after connection without being rebuilt.
    pub fn reset(&mut self) {
        self.request = None;
        self.phase = Phase::Negotiating;
        self.control_len = 0;
        self.control_fin = false;
        self.opened = 0;
        self.next_stream = 0;
        self.received_fin = [false; MAX_STREAMS as usize];
        self.offsets = [0; MAX_STREAMS as usize];
        self.meter = Meter::NEW;
        self.deadline = None;
        self.sender_result = None;
        self.receiver_result = None;
        self.window = None;
    }

    pub fn request(&self) -> Option<Request> {
        self.request
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// The server sends in reverse mode and receives otherwise.
    pub fn is_sender(&self) -> bool {
        self.request.is_some_and(|r| r.reverse)
    }

    /// When the sender stops offering data, while that is still ahead.
    pub fn send_deadline(&self) -> Option<u64> {
        self.deadline.filter(|_| self.sender_result.is_none())
    }

    /// The receiver's report, once exchanged.
    pub fn result(&self) -> Option<(Report, Window)> {
        self.receiver_result.zip(self.window)
    }

    /// Whether interval lines are still being reported.
    pub fn reporting(&self) -> bool {
        self.sender_result.is_none() && self.receiver_result.is_none()
    }

    /// The watchdog deadline: the requested duration plus slack, from `started`.
    pub fn watchdog(&self, started: u64) -> u64 {
        let seconds = self.request.map_or(0, |r| r.seconds);
        started + u64::from(seconds) * 1_000_000 + crate::protocol::WATCHDOG_SLACK_US
    }

    pub fn on_readable<const S: usize, const B: usize, const P: usize, const D: usize>(
        &mut self,
        c: &mut Connection<'_, S, B, P, D>,
        id: StreamId,
        now: u64,
    ) -> Result<Option<Notice>, PerfError> {
        if id == CONTROL {
            loop {
                match c.stream_read(id, &mut self.read_buf) {
                    Ok((len, fin)) => {
                        let end = self.control_len + len;
                        if end > MAX_CONTROL_LEN {
                            return Err(PerfError::Protocol("control message too large"));
                        }
                        self.control_rx[self.control_len..end]
                            .copy_from_slice(&self.read_buf[..len]);
                        self.control_len = end;
                        if fin {
                            self.control_fin = true;
                            break;
                        }
                    }
                    Err(QuicError::WouldBlock) => break,
                    Err(e) => return Err(e.into()),
                }
            }
            return self.advance_control(c, now);
        }

        let request = self
            .request
            .ok_or(PerfError::Protocol("data before request"))?;
        // Client-initiated unidirectional streams, forward mode only.
        if self.is_sender()
            || !id.is_uni()
            || id.is_server_initiated()
            || id.index() >= u64::from(request.streams)
        {
            return Err(PerfError::UnexpectedStream(id.0));
        }
        let index = id.index() as usize;
        if self.received_fin[index] {
            return Err(PerfError::Protocol("duplicate stream FIN"));
        }
        loop {
            match c.stream_read(id, &mut self.read_buf) {
                Ok((len, fin)) => {
                    let data = &self.read_buf[..len];
                    self.pattern.check(index, self.offsets[index], data)?;
                    self.offsets[index] += len as u64;
                    if len > 0 {
                        self.meter.begin(now, c.stats().packets_lost, (self.busy)());
                        self.meter.bytes += len as u64;
                    }
                    if fin {
                        self.received_fin[index] = true;
                        break;
                    }
                }
                Err(QuicError::WouldBlock) => break,
                Err(e) => return Err(e.into()),
            }
        }

        let streams = usize::from(request.streams);
        if !self.received_fin[..streams].iter().all(|&fin| fin) {
            return Ok(None);
        }
        if self.receiver_result.is_some() {
            return Err(PerfError::Protocol("duplicate receiver result"));
        }
        self.window = Some(self.meter.window(now, (self.busy)()));
        let report = Report::new(self.meter.micros(now), &self.offsets[..streams]);
        if report.bytes() == 0 {
            return Err(PerfError::Protocol("no application payload received"));
        }
        self.receiver_result = Some(report);
        let (msg, len) = report.encode();
        write_control(c, &msg[..len], true)?;
        Ok(Some(Notice::Received(report)))
    }

    /// Acts on whatever has arrived on the control stream so far.
    fn advance_control<const S: usize, const B: usize, const P: usize, const D: usize>(
        &mut self,
        c: &mut Connection<'_, S, B, P, D>,
        now: u64,
    ) -> Result<Option<Notice>, PerfError> {
        let mut notice = None;
        if self.phase == Phase::Negotiating {
            if self.control_len < REQUEST_LEN {
                if self.control_fin {
                    return Err(PerfError::Protocol("truncated request"));
                }
                return Ok(None);
            }
            if self.control_len != REQUEST_LEN || self.control_fin {
                return Err(PerfError::Protocol("unexpected request trailer"));
            }
            let request = Request::decode(&self.control_rx[..REQUEST_LEN])?;
            if request.streams > self.max_parallel {
                return Err(PerfError::TooManyStreams {
                    requested: request.streams,
                    supported: self.max_parallel,
                });
            }
            self.request = Some(request);
            self.control_len = 0;
            write_control(c, READY, false)?;
            self.phase = Phase::Transferring;
            notice = Some(Notice::Started(request));
        }

        if self.phase == Phase::Done {
            if self.control_len != 0 {
                return Err(PerfError::Protocol("unexpected trailing control data"));
            }
            return Ok(notice);
        }

        // The sender waits for the report, the receiver for ACK. Both end with FIN.
        let request = self.request.ok_or(PerfError::Protocol("missing request"))?;
        let expected = if self.is_sender() {
            REPORT_HEADER_LEN + 8 * usize::from(request.streams)
        } else {
            ACK.len()
        };
        if self.control_len > expected {
            return Err(PerfError::Protocol("oversized control message"));
        }
        if !self.control_fin {
            return Ok(notice);
        }
        if self.control_len != expected {
            return Err(PerfError::Protocol("truncated final control message"));
        }
        let rx = &self.control_rx[..self.control_len];
        if self.is_sender() {
            let report = Report::decode(rx, request.streams)?;
            self.window = Some(self.meter.window(now, (self.busy)()));
            let queued = self.sender_result.ok_or(PerfError::Protocol(
                "receiver report arrived before sender FIN",
            ))?;
            for (i, (&queued, &received)) in
                queued.streams().iter().zip(report.streams()).enumerate()
            {
                if queued != received {
                    return Err(PerfError::CountMismatch {
                        stream: i as u8,
                        queued,
                        received,
                    });
                }
            }
            self.receiver_result = Some(report);
            write_control(c, ACK, true)?;
            notice = Some(Notice::Received(report));
        } else if self.receiver_result.is_none() || rx != ACK {
            return Err(PerfError::Protocol("unexpected ACK"));
        }
        self.control_len = 0;
        self.phase = Phase::Done;
        Ok(notice)
    }

    /// As sender, offers data on every stream without waiting for capacity,
    /// and finishes the streams at the deadline. Returns whether anything was
    /// written.
    pub fn produce<const S: usize, const B: usize, const P: usize, const D: usize>(
        &mut self,
        c: &mut Connection<'_, S, B, P, D>,
        now: u64,
    ) -> Result<(bool, Option<Notice>), PerfError> {
        if self.phase != Phase::Transferring || !self.is_sender() || self.sender_result.is_some() {
            return Ok((false, None));
        }
        let request = self.request.ok_or(PerfError::Protocol("missing request"))?;
        let count = usize::from(request.streams);
        let deadline = match self.deadline {
            Some(deadline) => deadline,
            None => {
                for slot in &mut self.streams[..count] {
                    *slot = c.open_uni()?;
                }
                self.opened = count;
                self.meter.begin(now, c.stats().packets_lost, (self.busy)());
                *self
                    .deadline
                    .insert(now + u64::from(request.seconds) * 1_000_000)
            }
        };

        if now >= deadline {
            for &id in &self.streams[..self.opened] {
                c.stream_finish(id)?;
            }
            let queued = Report::new(self.meter.micros(now), &self.offsets[..count]);
            if queued.bytes() == 0 {
                return Err(PerfError::Protocol("no application payload queued"));
            }
            self.sender_result = Some(queued);
            return Ok((true, Some(Notice::Queued(queued))));
        }

        // Start from a different stream each time, so the order data is
        // offered in doesn't favour stream 0 in the fairness result.
        let mut progress = false;
        self.next_stream = (self.next_stream + 1) % count;
        for index in (0..count).map(|i| (self.next_stream + i) % count) {
            let id = self.streams[index];
            loop {
                let len = c.stream_send_capacity(id)?.min(CHUNK);
                if len == 0 {
                    break;
                }
                let offset = &mut self.offsets[index];
                match c.stream_write(id, self.pattern.slice(index, *offset, len), false) {
                    Ok(0) | Err(QuicError::WouldBlock) => break,
                    Ok(written) => {
                        *offset += written as u64;
                        self.meter.bytes += written as u64;
                        progress = true;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok((progress, None))
    }

    /// A progress line, if at least `interval_us` has passed since the last.
    /// Goodput on the receiver, the queued rate on the sender.
    pub fn interval(&mut self, now: u64, interval_us: u64, lost: u64) -> Option<Interval> {
        let start = self.meter.start?;
        let m = &mut self.meter;
        if now.saturating_sub(m.last) < interval_us {
            return None;
        }
        let line = Interval {
            from_us: m.last - start,
            to_us: now - start,
            bytes: m.bytes - m.last_bytes,
            lost: lost.saturating_sub(m.last_lost),
        };
        m.last = now;
        m.last_bytes = m.bytes;
        m.last_lost = lost;
        Some(line)
    }

    /// When the next progress line is due.
    pub fn next_interval(&self, interval_us: u64) -> Option<u64> {
        self.meter
            .start
            .filter(|_| self.reporting())
            .map(|_| self.meter.last + interval_us)
    }
}

fn write_control<const S: usize, const B: usize, const P: usize, const D: usize>(
    c: &mut Connection<'_, S, B, P, D>,
    msg: &[u8],
    fin: bool,
) -> Result<(), PerfError> {
    if c.stream_write(CONTROL, msg, fin)? != msg.len() {
        return Err(PerfError::Protocol("short control write"));
    }
    Ok(())
}
