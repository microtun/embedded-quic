//! Loss recovery and congestion control state (RFC 9002).

use crate::types::Instant;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
#[cfg(not(feature = "alloc"))]
use heapless::Vec;

/// Timer granularity (kGranularity, RFC 9002 §6.1.2).
pub const GRANULARITY_US: u64 = 1_000;
/// Recommended packet reordering threshold (RFC 9002 §6.1.1).
pub const PACKET_THRESHOLD: u64 = 3;
/// Local send datagram size; uses the QUIC minimum rather than probing larger MTUs.
pub const MAX_DATAGRAM: usize = crate::packet::MIN_INITIAL_SIZE;
/// Initial RTT before samples are available (RFC 9002 §6.2.2).
pub(crate) const INITIAL_RTT_MS: u64 = 333;
/// Recommended initial NewReno window (RFC 9002 §7.2):
/// min(10 * max_datagram_size, max(2 * max_datagram_size, 14720 bytes)).
pub const INITIAL_WINDOW: u64 = {
    let a = 10 * MAX_DATAGRAM as u64;
    let b = 2 * MAX_DATAGRAM as u64;
    let c = if 14_720 > b { 14_720 } else { b };
    if a < c { a } else { c }
};
/// Minimum congestion window (RFC 9002 §7.2).
pub const MIN_WINDOW: u64 = 2 * MAX_DATAGRAM as u64;
/// Persistent congestion duration in PTO periods (RFC 9002 §7.6.1).
pub const PERSISTENT_CONGESTION_THRESHOLD: u64 = 3;

pub struct Rtt {
    pub latest: u64,
    pub smoothed: u64,
    pub var: u64,
    pub min: u64,
    pub has_sample: bool,
}

impl Rtt {
    pub const fn new(initial_us: u64) -> Self {
        Self {
            latest: 0,
            smoothed: initial_us,
            var: initial_us / 2,
            min: 0,
            has_sample: false,
        }
    }

    /// RFC 9002 §5.3. `ack_delay` already scaled and capped by the caller when appropriate.
    pub fn update(
        &mut self,
        latest: u64,
        ack_delay: u64,
        handshake_confirmed: bool,
        max_ack_delay: u64,
    ) {
        self.latest = latest;
        if !self.has_sample {
            self.has_sample = true;
            self.min = latest;
            self.smoothed = latest;
            self.var = latest / 2;
            return;
        }
        self.min = self.min.min(latest);
        let mut delay = ack_delay;
        if handshake_confirmed {
            delay = delay.min(max_ack_delay);
        }
        let adjusted = if latest >= self.min.saturating_add(delay) {
            latest - delay
        } else {
            latest
        };
        let diff = self.smoothed.abs_diff(adjusted);
        // RFC 9002 §5.3: RTTVAR uses weight 1/4, smoothed RTT uses 1/8.
        self.var = (3 * self.var + diff) / 4;
        self.smoothed = (7 * self.smoothed + adjusted) / 8;
    }

    /// Base PTO duration without max_ack_delay or backoff.
    pub fn pto_base(&self) -> u64 {
        // RFC 9002 §6.2.1: allow four RTT deviations, at least one timer tick.
        self.smoothed + (4 * self.var).max(GRANULARITY_US)
    }

    pub fn loss_delay(&self) -> u64 {
        // kTimeThreshold = 9/8 RTT (RFC 9002 §6.1.2).
        ((self.latest.max(self.smoothed) * 9) / 8).max(GRANULARITY_US)
    }
}

/// NewReno (RFC 9002 §7).
pub struct NewReno {
    pub window: u64,
    pub in_flight: u64,
    pub ssthresh: u64,
    pub recovery_start: Option<Instant>,
    acked_bytes: u64,
}

impl NewReno {
    /// Idle congestion state, before a connection is started.
    pub const IDLE: Self = Self {
        window: 0,
        in_flight: 0,
        ssthresh: 0,
        recovery_start: None,
        acked_bytes: 0,
    };

    pub const fn new() -> Self {
        Self {
            window: INITIAL_WINDOW,
            in_flight: 0,
            ssthresh: u64::MAX,
            recovery_start: None,
            acked_bytes: 0,
        }
    }

    pub fn available(&self) -> u64 {
        self.window.saturating_sub(self.in_flight)
    }

    pub fn on_sent(&mut self, bytes: u64) {
        self.in_flight += bytes;
    }

    /// Remove from in-flight without congestion signal (discarded keys, Retry).
    pub fn remove(&mut self, bytes: u64) {
        self.in_flight = self.in_flight.saturating_sub(bytes);
    }

    pub fn on_ack(&mut self, bytes: u64, time_sent: Instant) {
        self.remove(bytes);
        if self.recovery_start.is_some_and(|r| time_sent <= r) {
            return;
        }
        if self.window < self.ssthresh {
            self.window += bytes;
        } else {
            self.acked_bytes += bytes;
            if self.acked_bytes >= self.window {
                self.acked_bytes -= self.window;
                self.window += MAX_DATAGRAM as u64;
            }
        }
    }

    pub fn on_congestion_event(&mut self, now: Instant, time_sent: Instant) {
        if self.recovery_start.is_some_and(|r| time_sent <= r) {
            return;
        }
        self.recovery_start = Some(now);
        // NewReno halves the window on congestion (RFC 9002 §7.3.2).
        self.ssthresh = (self.window / 2).max(MIN_WINDOW);
        self.window = self.ssthresh;
        self.acked_bytes = 0;
    }

    pub fn on_persistent_congestion(&mut self) {
        self.window = MIN_WINDOW;
        self.recovery_start = None;
        self.acked_bytes = 0;
    }
}

/// Retransmittable payload recorded for a sent packet.
#[derive(Clone, Copy, Debug, Default)]
pub struct DataRange {
    /// 1 = crypto (packet's level), 2 = stream.
    pub kind: u8,
    pub fin: bool,
    pub len: u16,
    pub offset: u64,
    pub stream_id: u64,
}

pub mod ctrl {
    pub const HANDSHAKE_DONE: u16 = 1 << 0;
    pub const MAX_DATA: u16 = 1 << 1;
    pub const MAX_STREAMS_BIDI: u16 = 1 << 2;
    pub const MAX_STREAMS_UNI: u16 = 1 << 3;
    pub const RETIRE_CID: u16 = 1 << 4;
    pub const NEW_CID: u16 = 1 << 5;
}

/// Local tracking capacity: retransmittable byte ranges recorded per packet.
pub const RANGES_PER_PACKET: usize = 3;

#[derive(Clone, Debug)]
pub struct SentPacket {
    pub used: bool,
    pub level: u8,
    pub ack_eliciting: bool,
    pub size: u16,
    pub pn: u64,
    pub time: Instant,
    pub ctrl: u16,
    pub retire_seq: u64,
    pub new_cid_seq: u64,
    /// Bitmasks over stream slots.
    pub max_stream_data: u32,
    pub reset: u32,
    pub stop: u32,
    #[cfg(not(feature = "alloc"))]
    pub ranges: Vec<DataRange, RANGES_PER_PACKET, u8>,
    #[cfg(feature = "alloc")]
    pub ranges: Vec<DataRange>,
}

impl SentPacket {
    pub const EMPTY: Self = Self {
        used: false,
        level: 0,
        ack_eliciting: false,
        size: 0,
        pn: 0,
        time: Instant(0),
        ctrl: 0,
        retire_seq: 0,
        new_cid_seq: 0,
        max_stream_data: 0,
        reset: 0,
        stop: 0,
        ranges: Vec::new(),
    };
}
