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

/// Time to replenish a sent packet's share of the congestion window.
pub(crate) fn pacing_delay(bytes: usize, rtt_us: u64, cwnd: u64) -> u64 {
    ((bytes as u128 * rtt_us.max(1) as u128).div_ceil(cwnd.max(1) as u128))
        .clamp(1, u64::MAX as u128) as u64
}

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
        let adjusted = if latest.saturating_sub(self.min) >= delay {
            latest - delay
        } else {
            latest
        };
        let diff = self.smoothed.abs_diff(adjusted);
        // RFC 9002 §5.3: RTTVAR uses weight 1/4, smoothed RTT uses 1/8.
        self.var = ((3 * self.var as u128 + diff as u128) / 4) as u64;
        self.smoothed = ((7 * self.smoothed as u128 + adjusted as u128) / 8) as u64;
    }

    /// Base PTO duration without max_ack_delay or backoff.
    pub fn pto_base(&self) -> u64 {
        // RFC 9002 §6.2.1: allow four RTT deviations, at least one timer tick.
        self.smoothed
            .saturating_add(self.var.saturating_mul(4).max(GRANULARITY_US))
    }

    pub fn loss_delay(&self) -> u64 {
        // kTimeThreshold = 9/8 RTT (RFC 9002 §6.1.2).
        let rtt = self.latest.max(self.smoothed);
        rtt.saturating_add(rtt / 8).max(GRANULARITY_US)
    }
}

/// NewReno (RFC 9002 §7).
pub struct NewReno {
    pub window: u64,
    pub in_flight: u64,
    pub ssthresh: u64,
    pub recovery_start: Option<Instant>,
    /// The sender is not using its congestion window: it ran out of data, or
    /// was held back by flow control or a local limit, rather than by the
    /// window or pacing. While set, ACKs do not grow the window (RFC 9002 §7.8).
    pub app_limited: bool,
    acked_bytes: u64,
}

impl NewReno {
    /// Idle congestion state, before a connection is started.
    pub const IDLE: Self = Self {
        window: 0,
        in_flight: 0,
        ssthresh: 0,
        recovery_start: None,
        app_limited: false,
        acked_bytes: 0,
    };

    pub const fn new() -> Self {
        Self {
            window: INITIAL_WINDOW,
            in_flight: 0,
            ssthresh: u64::MAX,
            recovery_start: None,
            app_limited: false,
            acked_bytes: 0,
        }
    }

    pub fn available(&self) -> u64 {
        self.window.saturating_sub(self.in_flight)
    }

    pub fn on_sent(&mut self, bytes: u64) {
        self.in_flight = self.in_flight.saturating_add(bytes);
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
        // RFC 9002 §7.8: an underutilized window has not been shown to be
        // sustainable, so neither slow start nor congestion avoidance grows it.
        if self.app_limited {
            return;
        }
        if self.window < self.ssthresh {
            self.window = self.window.saturating_add(bytes);
        } else {
            self.acked_bytes = self.acked_bytes.saturating_add(bytes);
            if self.acked_bytes >= self.window {
                self.acked_bytes -= self.window;
                self.window = self.window.saturating_add(MAX_DATAGRAM as u64);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extreme_rtt_and_pacing_arithmetic_saturates() {
        let mut r = Rtt::new(u64::MAX);
        r.update(u64::MAX, 0, true, 0);
        r.update(u64::MAX, 0, true, 0);
        assert_eq!(r.smoothed, u64::MAX);
        assert_eq!(r.pto_base(), u64::MAX);
        assert_eq!(r.loss_delay(), u64::MAX);
        assert_eq!(Instant::from_millis(u64::MAX), Instant(u64::MAX));
        assert_eq!(pacing_delay(MAX_DATAGRAM, u64::MAX, 1), u64::MAX);
        assert_eq!(pacing_delay(1200, 10_000, 12_000), 1000);
    }

    #[test]
    fn app_limited_acks_do_not_grow_window() {
        for ssthresh in [u64::MAX, INITIAL_WINDOW] {
            let mut cc = NewReno::new();
            cc.ssthresh = ssthresh;
            cc.app_limited = true;
            for _ in 0..100 {
                cc.on_sent(MAX_DATAGRAM as u64);
                cc.on_ack(MAX_DATAGRAM as u64, Instant(0));
            }
            assert_eq!(cc.window, INITIAL_WINDOW);
            assert_eq!(cc.in_flight, 0);

            cc.app_limited = false;
            for _ in 0..100 {
                cc.on_sent(MAX_DATAGRAM as u64);
                cc.on_ack(MAX_DATAGRAM as u64, Instant(0));
            }
            assert!(cc.window > INITIAL_WINDOW);
        }
    }
}
