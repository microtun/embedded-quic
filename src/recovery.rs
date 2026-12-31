//! Loss recovery and congestion control state (RFC 9002).

use crate::collections::{BoundedVec, ConstDefault, FixedArray};
use crate::types::Instant;
use heapless::Vec as InlineVec;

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

/// Congestion control algorithm, chosen per endpoint with
/// [`Config::congestion_control`](crate::Config::congestion_control).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum CongestionControl {
    /// NewReno (RFC 9002 §7). Halves the window on loss and then grows it
    /// by one datagram per round trip.
    #[default]
    NewReno,
    /// CUBIC (RFC 9438). Reduces the window by 30% on loss and regrows it
    /// along a cubic curve in time, which recovers faster on paths with a
    /// large bandwidth-delay product.
    Cubic,
}

/// Window controller shared by NewReno and CUBIC. Slow start, recovery
/// periods, persistent congestion and the app-limited rule (RFC 9002 §7) are
/// common; only congestion avoidance and the loss response differ.
pub struct Congestion {
    pub window: u64,
    pub in_flight: u64,
    pub ssthresh: u64,
    pub recovery_start: Option<Instant>,
    /// The sender is not using its congestion window: it ran out of data, or
    /// was held back by flow control or a local limit, rather than by the
    /// window or pacing. While set, ACKs do not grow the window (RFC 9002 §7.8).
    /// Private so every change goes through `set_app_limited`, which keeps
    /// CUBIC's clock paused for the whole period.
    app_limited: bool,
    acked_bytes: u64,
    /// CUBIC state; `None` runs NewReno.
    cubic: Option<Cubic>,
}

impl Congestion {
    /// Idle congestion state, before a connection is started.
    pub const IDLE: Self = Self {
        window: 0,
        in_flight: 0,
        ssthresh: 0,
        recovery_start: None,
        app_limited: false,
        acked_bytes: 0,
        cubic: None,
    };

    pub const fn new(algorithm: CongestionControl) -> Self {
        let cubic = match algorithm {
            CongestionControl::NewReno => None,
            CongestionControl::Cubic => Some(Cubic::NEW),
        };
        Self {
            window: INITIAL_WINDOW,
            in_flight: 0,
            ssthresh: u64::MAX,
            recovery_start: None,
            app_limited: false,
            acked_bytes: 0,
            cubic,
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

    /// Whether the window is in a recovery period for a packet sent at
    /// `time_sent`; ACKs of such packets do not grow it (RFC 9002 §7.3.2).
    pub fn in_recovery(&self, time_sent: Instant) -> bool {
        self.recovery_start.is_some_and(|r| time_sent <= r)
    }

    /// Acknowledge `bytes` sent at `time_sent`: remove them from flight and
    /// grow the window unless they were sent before the recovery period.
    #[cfg(test)]
    pub fn on_ack(&mut self, bytes: u64, time_sent: Instant, now: Instant, smoothed_rtt_us: u64) {
        self.remove(bytes);
        if !self.in_recovery(time_sent) {
            self.grow(bytes, now, smoothed_rtt_us);
        }
    }

    #[cfg(test)]
    pub fn app_limited(&self) -> bool {
        self.app_limited
    }

    /// Window growth for `bytes` newly acknowledged outside recovery, after
    /// they have been removed from flight with [`remove`](Self::remove).
    /// `smoothed_rtt_us` sets how far ahead CUBIC aims its window (RFC 9438
    /// §4.2); NewReno ignores it and `now`. Callers run this after the ACK's
    /// RTT sample and loss detection (RFC 9002 Appendix A.7).
    pub fn grow(&mut self, bytes: u64, now: Instant, smoothed_rtt_us: u64) {
        // RFC 9002 §7.8: an underutilized window has not been shown to be
        // sustainable, so neither slow start nor congestion avoidance grows it.
        if self.app_limited {
            return;
        }
        if self.window < self.ssthresh {
            self.window = self.window.saturating_add(bytes);
            return;
        }
        if let Some(c) = &mut self.cubic {
            self.window = c.on_ack(self.window, bytes, now, smoothed_rtt_us);
            return;
        }
        self.acked_bytes = self.acked_bytes.saturating_add(bytes);
        if self.acked_bytes >= self.window {
            self.acked_bytes -= self.window;
            self.window = self.window.saturating_add(MAX_DATAGRAM as u64);
        }
    }

    /// Enter or leave an application-limited period. CUBIC's clock is paused
    /// across the whole period, whether or not any ACK arrives during it
    /// (RFC 9438 §4.2, §5.8).
    pub fn set_app_limited(&mut self, limited: bool, now: Instant) {
        if self.app_limited == limited {
            return;
        }
        self.app_limited = limited;
        if let Some(c) = &mut self.cubic {
            if limited {
                c.app_limited_since = Some(now);
            } else if let Some(since) = c.app_limited_since.take()
                && let Some(epoch) = c.epoch
            {
                c.epoch = Some(epoch.add_us(now.since(since)));
            }
        }
    }

    pub fn on_congestion_event(&mut self, now: Instant, time_sent: Instant) {
        if self.recovery_start.is_some_and(|r| time_sent <= r) {
            return;
        }
        self.recovery_start = Some(now);
        self.acked_bytes = 0;
        if let Some(c) = &mut self.cubic {
            self.ssthresh = c.on_congestion_event(self.window).max(MIN_WINDOW);
            self.window = self.ssthresh;
            return;
        }
        // NewReno halves the window on congestion (RFC 9002 §7.3.2).
        self.ssthresh = (self.window / 2).max(MIN_WINDOW);
        self.window = self.ssthresh;
    }

    pub fn on_persistent_congestion(&mut self) {
        self.window = MIN_WINDOW;
        self.recovery_start = None;
        self.acked_bytes = 0;
        // RFC 9438 §4.8: after a timeout the next congestion avoidance stage
        // starts a fresh curve at the window it begins with (W_max = cwnd, K = 0).
        if let Some(c) = &mut self.cubic {
            c.w_max = 0;
            c.epoch = None;
            c.app_limited_since = None;
            c.curve_memo = [None; 2];
        }
    }
}

/// CUBIC multiplicative decrease, beta_cubic = 0.7 (RFC 9438 §4.6).
const CUBIC_BETA: (u64, u64) = (7, 10);
/// W_max after fast convergence, (1 + beta_cubic) / 2 (RFC 9438 §4.7).
const CUBIC_FAST_CONVERGENCE: (u64, u64) = (17, 20);
/// Reno-friendly additive increase, 3 * (1 - beta) / (1 + beta) (RFC 9438 §4.3).
const CUBIC_ALPHA: (u64, u64) = (9, 17);
/// Cubic scaling constant C = 0.4 segments per second cubed (RFC 9438 §5.1).
const CUBIC_C: (u64, u64) = (4, 10);
/// Fixed-point fraction bits of `Cubic::w_est`.
const W_EST_SHIFT: u32 = 16;
/// Bound on |t - K| in microseconds (about 51 days), so that its cube fits
/// an i128.
const CUBIC_MAX_T_US: u64 = 1 << 42;

fn mul_div(x: u64, (num, den): (u64, u64)) -> u64 {
    (x as u128 * num as u128 / den as u128).min(u64::MAX as u128) as u64
}

/// floor(cbrt(x)), capped at `CUBIC_MAX_T_US`.
fn cbrt(x: u128) -> u64 {
    let (mut lo, mut hi) = (0u64, CUBIC_MAX_T_US);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        let m = mid as u128;
        if m * m * m <= x {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

/// CUBIC congestion avoidance state (RFC 9438), in bytes and microseconds.
/// Integer arithmetic only: `no_std` has no cube root or floating point
/// helpers, and many targets have no FPU.
#[derive(Clone, Copy, Debug)]
struct Cubic {
    /// Window just before the last reduction, after fast convergence (W_max).
    w_max: u64,
    /// Window just before the last reduction (cwnd_prior).
    cwnd_prior: u64,
    /// Time for the curve to climb back to `w_max` (K).
    k_us: u64,
    /// Start of the current congestion avoidance stage (t_epoch); set by
    /// its first ACK.
    epoch: Option<Instant>,
    /// Reno-equivalent window (W_est), `W_EST_SHIFT` fraction bits.
    w_est: u64,
    /// Remainder of the per-ACK window increase, in bytes * cwnd.
    increase_rem: u64,
    /// Start of the current application-limited period. The curve is
    /// shifted later by its length when the period ends, so it does not jump
    /// on resume (RFC 9438 §4.2, §5.8).
    app_limited_since: Option<Instant>,
    /// Recent (t, W_cubic(t)) results. Every packet in one ACK frame asks for
    /// the same two points, so this saves two 128-bit cubes per packet.
    /// Cleared whenever K or W_max changes.
    curve_memo: [Option<(u64, u64)>; 2],
}

impl Cubic {
    const NEW: Self = Self {
        w_max: 0,
        cwnd_prior: 0,
        k_us: 0,
        epoch: None,
        w_est: 0,
        increase_rem: 0,
        app_limited_since: None,
        curve_memo: [None; 2],
    };

    /// Returns the reduced window, before the `MIN_WINDOW` floor.
    fn on_congestion_event(&mut self, cwnd: u64) -> u64 {
        // Fast convergence (RFC 9438 §4.7): yield bandwidth to new flows when
        // the window did not reach the previous maximum.
        self.w_max = if cwnd < self.w_max {
            mul_div(cwnd, CUBIC_FAST_CONVERGENCE)
        } else {
            cwnd
        };
        self.cwnd_prior = cwnd;
        self.epoch = None;
        self.app_limited_since = None;
        self.curve_memo = [None; 2];
        mul_div(cwnd, CUBIC_BETA)
    }

    /// W_cubic(t) (RFC 9438 §4.2), in bytes, for `t_us` since the epoch.
    fn w_cubic(&self, t_us: u64) -> u64 {
        let max = CUBIC_MAX_T_US as i128;
        let d = (t_us as i128 - self.k_us as i128).clamp(-max, max);
        // C * d^3 with d in microseconds: scale to seconds^3 in two steps
        // so the products stay inside an i128.
        let cube = d * d * d / 1_000_000_000_000;
        let delta =
            cube * (CUBIC_C.0 as i128 * MAX_DATAGRAM as i128) / (CUBIC_C.1 as i128 * 1_000_000);
        (self.w_max as i128 + delta).clamp(0, u64::MAX as i128) as u64
    }

    /// W_cubic(t), reusing a recent result for the same `t_us`.
    fn curve(&mut self, t_us: u64) -> u64 {
        if let Some((_, w)) = self.curve_memo.iter().flatten().find(|(t, _)| *t == t_us) {
            debug_assert_eq!(*w, self.w_cubic(t_us));
            return *w;
        }
        let w = self.w_cubic(t_us);
        self.curve_memo = [Some((t_us, w)), self.curve_memo[0]];
        w
    }

    fn start_epoch(&mut self, cwnd: u64, now: Instant) {
        self.epoch = Some(now);
        self.app_limited_since = None;
        self.increase_rem = 0;
        self.curve_memo = [None; 2];
        self.w_est = cwnd.saturating_mul(1 << W_EST_SHIFT);
        if self.w_max <= cwnd {
            // Exiting slow start, or after persistent congestion: start on the
            // plateau of a fresh curve (RFC 9438 §4.8, §4.10).
            self.w_max = cwnd;
            self.k_us = 0;
        } else {
            // K = cbrt((W_max - cwnd_epoch) / C) (RFC 9438 §4.2), in us.
            let deficit = (self.w_max - cwnd) as u128;
            let scale = (CUBIC_C.1 as u128 * 1_000_000_000_000_000_000)
                / (CUBIC_C.0 as u128 * MAX_DATAGRAM as u128);
            self.k_us = cbrt(deficit.saturating_mul(scale));
        }
    }

    /// Congestion avoidance (RFC 9438 §4.2-§4.5). Returns the new window.
    fn on_ack(&mut self, cwnd: u64, acked: u64, now: Instant, rtt_us: u64) -> u64 {
        let epoch = match self.epoch {
            Some(epoch) => epoch,
            None => {
                self.start_epoch(cwnd, now);
                now
            }
        };
        let t = now.since(epoch);
        let cwnd = cwnd.max(1);

        // Reno-friendly region (RFC 9438 §4.3): track the window Reno with
        // the same loss response would have, and never fall below it.
        let alpha = if self.w_est >> W_EST_SHIFT >= self.cwnd_prior {
            (1, 1)
        } else {
            CUBIC_ALPHA
        };
        // W_est += alpha * segments_acked / cwnd, in segments.
        let est_increase = ((alpha.0 as u128 * MAX_DATAGRAM as u128 * acked as u128)
            << W_EST_SHIFT)
            / (alpha.1 as u128 * cwnd as u128);
        self.w_est = self
            .w_est
            .saturating_add(est_increase.min(u64::MAX as u128) as u64);
        let w_est = self.w_est >> W_EST_SHIFT;
        if self.curve(t) < w_est {
            self.increase_rem = 0;
            return cwnd.max(w_est);
        }

        // Concave and convex regions (RFC 9438 §4.4, §4.5): close the gap to
        // the curve one RTT ahead, by at most half the window per RTT.
        let target = self
            .curve(t.saturating_add(rtt_us))
            .clamp(cwnd, cwnd.saturating_add(cwnd / 2));
        let num = (target - cwnd) as u128 * acked as u128 + self.increase_rem as u128;
        self.increase_rem = (num % cwnd as u128) as u64;
        cwnd.saturating_add((num / cwnd as u128).min(u64::MAX as u128) as u64)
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
    pub const MAX_PATH_ID: u16 = 1 << 6;
    pub const OBSERVED_ADDRESS: u16 = 1 << 7;
    pub const ALTERNATIVE_ADDRESS: u16 = 1 << 8;
    pub const MAX_PUNCH_GRANTS: u16 = 1 << 9;
}

/// Local tracking capacity: retransmittable byte ranges recorded per packet.
pub const RANGES_PER_PACKET: usize = 3;

/// QUIC packet number spaces, in increasing encryption-level order (RFC 9000 §12.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub(crate) enum PacketSpace {
    Initial,
    Handshake,
    Application,
}

impl PacketSpace {
    pub(crate) const ALL: [Self; 3] = [Self::Initial, Self::Handshake, Self::Application];
    pub(crate) const INITIAL_AND_HANDSHAKE: [Self; 2] = [Self::Initial, Self::Handshake];

    pub(crate) const fn index(self) -> usize {
        self as usize
    }
}

#[derive(Debug)]
pub(crate) struct SentPacket {
    pub used: bool,
    pub space: PacketSpace,
    /// Path slot the packet was sent on; 0 unless multipath is in use.
    pub path: u8,
    pub ack_eliciting: bool,
    pub size: u16,
    pub pn: u64,
    pub time: Instant,
    pub ctrl: u16,
    /// Path slots whose PATH_ABANDON or path status the packet carries.
    pub abandon: u8,
    pub status: u8,
    /// Path slots that `retire_seq` and `new_cid_seq` belong to.
    pub retire_slot: u8,
    pub new_cid_slot: u8,
    /// Row of `Observer` that the OBSERVED_ADDRESS is from.
    pub observed_row: u8,
    /// Bitmasks over NAT traversal attempts: those whose PUNCH_GRANT (from a
    /// server) or PUNCH_REQUEST (from a client), and whose PUNCH_DONE the
    /// packet carries.
    pub punch: u16,
    pub punch_done: u16,
    pub retire_seq: u64,
    pub new_cid_seq: u64,
    /// Bitmasks over stream slots.
    pub max_stream_data: u32,
    pub reset: u32,
    pub stop: u32,
    /// Inline even with `alloc`: a record is built for every packet sent,
    /// so heap-backed ranges would cost an allocation per packet.
    pub ranges: InlineVec<DataRange, RANGES_PER_PACKET, u8>,
}

impl SentPacket {
    pub const EMPTY: Self = Self {
        used: false,
        space: PacketSpace::Initial,
        path: 0,
        ack_eliciting: false,
        size: 0,
        pn: 0,
        time: Instant(0),
        ctrl: 0,
        abandon: 0,
        status: 0,
        retire_slot: 0,
        new_cid_slot: 0,
        observed_row: 0,
        punch: 0,
        punch_done: 0,
        retire_seq: 0,
        new_cid_seq: 0,
        max_stream_data: 0,
        reset: 0,
        stop: 0,
        ranges: InlineVec::new(),
    };

    /// The same packet for loss recovery and congestion control, but with
    /// nothing left to retransmit.
    pub fn without_payload(&self) -> Self {
        Self {
            used: self.used,
            space: self.space,
            path: self.path,
            ack_eliciting: self.ack_eliciting,
            size: self.size,
            pn: self.pn,
            time: self.time,
            ..Self::EMPTY
        }
    }
}

impl ConstDefault for SentPacket {
    const DEFAULT: Self = Self::EMPTY;
}

/// One `u32` per sent-packet slot, used while processing an ACK: a stack
/// array without `alloc`, and storage reused from [`RecoveryState`] with it,
/// so that large `P` costs no stack.
#[cfg(not(feature = "alloc"))]
pub(crate) type AckScratch<const P: usize> = [u32; P];
#[cfg(feature = "alloc")]
pub(crate) type AckScratch<const P: usize> = FixedArray<u32, P>;

/// Per-connection recovery state. Reset in place to avoid copying packet storage.
pub(crate) struct RecoveryState<const P: usize> {
    pub(crate) rtt: Rtt,
    /// Path slot that the ACK behind `rtt.min` arrived on.
    pub(crate) min_rtt_slot: u8,
    pub(crate) cc: Congestion,
    pub(crate) pto_count: u32,
    pub(crate) pacing_at: Option<Instant>,
    pub(crate) pacing_credit: u8,
    pub(crate) pto_anchor: Instant,
    pub(crate) sent: FixedArray<SentPacket, P>,
    pub(crate) peer_max_ack_delay_us: u64,
    pub(crate) peer_ack_delay_exponent: u64,
    pub(crate) ack_history: BoundedVec<Instant, P>,
    /// Reused per-ACK scratch (`alloc` only; see [`AckScratch`]).
    #[cfg(feature = "alloc")]
    ack_scratch: FixedArray<u32, P>,
    pub(crate) ack_history_floor: Option<Instant>,
    pub(crate) first_rtt_sample_at: Option<Instant>,
    /// Send time of the earliest ack-eliciting packet in the current run of
    /// losses not yet shown to be broken by an acknowledgment, carried across
    /// loss detection calls so a run declared in pieces can still establish
    /// persistent congestion (RFC 9002 §7.6.2). Always re-proved before use.
    pub(crate) lost_run_start: Option<Instant>,
}

impl<const P: usize> RecoveryState<P> {
    pub(crate) const fn new(pacing_credit: u8) -> Self {
        Self {
            rtt: Rtt::new(0),
            min_rtt_slot: 0,
            cc: Congestion::IDLE,
            pto_count: 0,
            pacing_at: None,
            pacing_credit,
            pto_anchor: Instant(0),
            sent: FixedArray::new(),
            peer_max_ack_delay_us: 0,
            peer_ack_delay_exponent: 0,
            ack_history: BoundedVec::new(),
            #[cfg(feature = "alloc")]
            ack_scratch: FixedArray::new(),
            ack_history_floor: None,
            first_rtt_sample_at: None,
            lost_run_start: None,
        }
    }

    /// Allocate the sent-packet table and ACK scratch (`alloc` only).
    pub(crate) fn allocate(&mut self) -> Result<(), ()> {
        self.sent.allocate()?;
        #[cfg(feature = "alloc")]
        self.ack_scratch.allocate()?;
        Ok(())
    }

    /// Room for one entry per sent-packet slot, for use while processing an
    /// ACK. Hand it back with [`put_ack_scratch`](Self::put_ack_scratch).
    pub(crate) fn take_ack_scratch(&mut self) -> AckScratch<P> {
        #[cfg(not(feature = "alloc"))]
        return [0; P];
        #[cfg(feature = "alloc")]
        core::mem::replace(&mut self.ack_scratch, FixedArray::new())
    }

    pub(crate) fn put_ack_scratch(&mut self, scratch: AckScratch<P>) {
        #[cfg(feature = "alloc")]
        {
            self.ack_scratch = scratch;
        }
        #[cfg(not(feature = "alloc"))]
        let _ = scratch;
    }

    pub(crate) fn reset(
        &mut self,
        initial_rtt_us: u64,
        now: Instant,
        pacing_credit: u8,
        max_ack_delay_us: u64,
        ack_delay_exponent: u64,
        congestion_control: CongestionControl,
    ) {
        self.rtt = Rtt::new(initial_rtt_us);
        self.min_rtt_slot = 0;
        self.cc = Congestion::new(congestion_control);
        self.pto_count = 0;
        self.pacing_at = None;
        self.pacing_credit = pacing_credit;
        self.pto_anchor = now;
        for p in self.sent.iter_mut() {
            *p = SentPacket::EMPTY;
        }
        self.peer_max_ack_delay_us = max_ack_delay_us;
        self.peer_ack_delay_exponent = ack_delay_exponent;
        self.ack_history.clear();
        self.ack_history_floor = None;
        self.first_rtt_sample_at = None;
        self.lost_run_start = None;
    }

    // ACKed send times (including untracked send times treated conservatively
    // as potentially ACKed). A floor marks history that can no longer be proved.
    pub(crate) fn record_ack_time(&mut self, time: Instant) {
        if self.ack_history.len() < P {
            if self.ack_history.push(time).is_ok() {
                return;
            }
            // Allocator exhausted (`alloc` only). Forget `time` conservatively:
            // raising the floor to it blocks exactly the persistent-congestion
            // windows that would have contained this ACK.
            self.ack_history_floor = Some(self.ack_history_floor.map_or(time, |f| f.max(time)));
            return;
        }
        let i = self
            .ack_history
            .iter()
            .enumerate()
            .min_by_key(|(_, t)| **t)
            .unwrap()
            .0;
        let oldest = self.ack_history[i];
        let evicted = oldest.min(time);
        if time > oldest {
            self.ack_history[i] = time;
        }
        self.ack_history_floor = Some(self.ack_history_floor.map_or(evicted, |f| f.max(evicted)));
    }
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
            let mut cc = Congestion::new(CongestionControl::NewReno);
            cc.ssthresh = ssthresh;
            cc.set_app_limited(true, Instant(0));
            for _ in 0..100 {
                cc.on_sent(MAX_DATAGRAM as u64);
                cc.on_ack(MAX_DATAGRAM as u64, Instant(0), Instant(0), 0);
            }
            assert_eq!(cc.window, INITIAL_WINDOW);
            assert_eq!(cc.in_flight, 0);

            cc.set_app_limited(false, Instant(0));
            for _ in 0..100 {
                cc.on_sent(MAX_DATAGRAM as u64);
                cc.on_ack(MAX_DATAGRAM as u64, Instant(0), Instant(0), 0);
            }
            assert!(cc.window > INITIAL_WINDOW);
        }
    }
    #[test]
    fn newreno_is_the_default() {
        assert_eq!(CongestionControl::default(), CongestionControl::NewReno);
        let mut cc = Congestion::new(CongestionControl::NewReno);
        cc.window = 100_000;
        cc.on_congestion_event(Instant(1), Instant(0));
        assert_eq!(cc.window, 50_000);
    }

    mod cubic {
        use super::*;

        const MSS: u64 = MAX_DATAGRAM as u64;

        /// Acknowledge one full window per round trip, one datagram at a
        /// time, until `until`. Every ACK is for a packet sent after
        /// `recovery_start`.
        fn run(cc: &mut Congestion, now: &mut Instant, rtt_us: u64, until: Instant) {
            while *now < until {
                let acks = (cc.window / MSS).max(1);
                let step = rtt_us / acks;
                for _ in 0..acks {
                    cc.on_sent(MSS);
                    let sent = *now;
                    *now = now.add_us(step.max(1));
                    cc.on_ack(MSS, sent, *now, rtt_us);
                }
            }
        }

        /// A CUBIC controller just past a loss at `window` bytes, as of `now`.
        fn after_loss(window: u64, now: Instant) -> Congestion {
            let mut cc = Congestion::new(CongestionControl::Cubic);
            cc.window = window;
            cc.on_congestion_event(now, now);
            cc
        }

        #[test]
        fn cbrt_is_exact_floor() {
            for x in [0u128, 1, 7, 8, 9, 26, 27, 1_000_000, 999_999, 1 << 90] {
                let r = cbrt(x) as u128;
                assert!(r * r * r <= x && (r + 1) * (r + 1) * (r + 1) > x, "{x}");
            }
            assert_eq!(cbrt(u128::MAX), CUBIC_MAX_T_US);
        }

        #[test]
        fn loss_reduces_window_by_beta() {
            let cc = after_loss(100 * MSS, Instant(0));
            assert_eq!(cc.window, 70 * MSS);
            assert_eq!(cc.ssthresh, 70 * MSS);
            let c = cc.cubic.unwrap();
            assert_eq!(c.w_max, 100 * MSS);
            assert_eq!(c.cwnd_prior, 100 * MSS);
            // Never below the minimum window.
            assert_eq!(after_loss(MIN_WINDOW, Instant(0)).window, MIN_WINDOW);
        }

        #[test]
        fn curve_starts_at_reduced_window_and_reaches_w_max_at_k() {
            let mut c = Cubic::NEW;
            c.w_max = 100 * MSS;
            c.start_epoch(70 * MSS, Instant(0));
            // K = cbrt(30 segments / 0.4) = cbrt(75) s ~= 4.217 s.
            assert!((4_217_000..4_218_000).contains(&c.k_us), "{}", c.k_us);
            assert!(c.w_cubic(0).abs_diff(70 * MSS) <= 1);
            assert_eq!(c.w_cubic(c.k_us), 100 * MSS);
            // One second past K: W_max + 0.4 segments.
            assert_eq!(c.w_cubic(c.k_us + 1_000_000), 100 * MSS + 2 * MSS / 5);
        }

        #[test]
        fn window_regrows_concave_then_convex() {
            let rtt = 100_000;
            let mut now = Instant(1_000_000);
            let mut cc = after_loss(100 * MSS, now);
            // ACKs of packets sent before the loss do not grow the window.
            cc.on_sent(MSS);
            cc.on_ack(MSS, now, now.add_us(1), rtt);
            assert_eq!(cc.window, 70 * MSS);

            let k = 4_217_000;
            let start = now;
            run(&mut cc, &mut now, rtt, start.add_us(k / 2));
            let halfway = cc.window;
            // Concave: most of the gap closes in the first half of K.
            assert!(halfway > 85 * MSS && halfway < 100 * MSS, "{halfway}");

            run(&mut cc, &mut now, rtt, start.add_us(k));
            let plateau = cc.window;
            assert!(plateau.abs_diff(100 * MSS) <= 3 * MSS, "{plateau}");
            assert!(plateau - halfway < halfway - 70 * MSS);

            // Convex: growth past W_max accelerates.
            run(&mut cc, &mut now, rtt, start.add_us(k + 2_000_000));
            let a = cc.window;
            run(&mut cc, &mut now, rtt, start.add_us(k + 4_000_000));
            let b = cc.window;
            assert!(a > plateau && b - a > a - plateau, "{plateau} {a} {b}");
        }

        #[test]
        fn regrowth_is_faster_than_newreno_on_long_paths() {
            let rtt = 200_000;
            let mut now = Instant(0);
            let mut cubic = after_loss(400 * MSS, now);
            let mut reno = Congestion::new(CongestionControl::NewReno);
            reno.window = 400 * MSS;
            reno.on_congestion_event(now, now);
            let mut reno_now = now;
            let until = now.add_us(10_000_000);
            run(&mut cubic, &mut now, rtt, until);
            run(&mut reno, &mut reno_now, rtt, until);
            // NewReno climbs 1 datagram per RTT: about 250 datagrams.
            assert!(reno.window < 260 * MSS, "{}", reno.window);
            assert!(cubic.window > 390 * MSS, "{}", cubic.window);
        }

        #[test]
        fn fast_convergence_lowers_w_max() {
            let mut cc = after_loss(100 * MSS, Instant(0));
            // Lose again before regaining W_max.
            cc.window = 80 * MSS;
            cc.on_congestion_event(Instant(10), Instant(5));
            let c = cc.cubic.unwrap();
            assert_eq!(c.w_max, 68 * MSS);
            assert_eq!(c.cwnd_prior, 80 * MSS);
            assert_eq!(cc.window, 56 * MSS);
        }

        #[test]
        fn small_windows_grow_at_least_like_reno() {
            // On a short path the cubic curve is nearly flat, so the
            // Reno-friendly estimate sets the pace.
            let rtt = 1_000;
            let mut now = Instant(0);
            let mut cc = after_loss(20 * MSS, now);
            let start = cc.window;
            // alpha = 9/17 datagrams per RTT until W_est regains cwnd_prior
            // (6 datagrams, about 11 RTTs)...
            run(&mut cc, &mut now, rtt, Instant(10 * rtt));
            let c = cc.cubic.unwrap();
            assert!(c.w_cubic(now.since(c.epoch.unwrap())) < c.w_est >> W_EST_SHIFT);
            assert!(cc.window >= c.w_est >> W_EST_SHIFT);
            let grown = (cc.window - start) / MSS;
            assert!((4..=6).contains(&grown), "{grown}");
            // ...then one datagram per RTT, like Reno.
            run(&mut cc, &mut now, rtt, Instant(100 * rtt));
            let grown = (cc.window - start) / MSS;
            assert!((90..=100).contains(&grown), "{grown}");
        }

        #[test]
        fn app_limited_pause_shifts_curve() {
            let rtt = 100_000;
            let mut now = Instant(0);
            let mut cc = after_loss(100 * MSS, now);
            run(&mut cc, &mut now, rtt, Instant(1_000_000));
            let before = cc.window;
            let epoch = cc.cubic.unwrap().epoch.unwrap();

            // Ten idle seconds with a trickle of app-limited ACKs.
            cc.set_app_limited(true, now);
            for _ in 0..10 {
                cc.on_sent(MSS);
                let sent = now;
                now = now.add_us(1_000_000);
                cc.on_ack(MSS, sent, now, rtt);
            }
            assert_eq!(cc.window, before);

            cc.set_app_limited(false, now);
            cc.on_sent(MSS);
            cc.on_ack(MSS, now, now.add_us(1), rtt);
            let c = cc.cubic.unwrap();
            assert!(c.epoch.unwrap().since(epoch) >= 9_000_000);
            // The window resumes from the curve where it left off rather
            // than jumping to where ten more seconds would put it.
            assert!(cc.window - before < MSS, "{} {}", before, cc.window);
        }

        #[test]
        fn repeated_idle_periods_are_all_excluded() {
            let rtt = 100_000;
            let mut now = Instant(0);
            let mut cc = after_loss(100 * MSS, now);
            run(&mut cc, &mut now, rtt, Instant(1_000_000));
            let epoch = cc.cubic.unwrap().epoch.unwrap();
            let mut idle = 0;
            for pause in [2_000_000u64, 500_000, 7_000_000] {
                cc.set_app_limited(true, now);
                now = now.add_us(pause);
                idle += pause;
                cc.set_app_limited(false, now);
                // Busy stretches in between still count.
                let until = now.add_us(300_000);
                run(&mut cc, &mut now, rtt, until);
            }
            assert_eq!(cc.cubic.unwrap().epoch.unwrap().since(epoch), idle);
        }

        #[test]
        fn losses_within_one_recovery_period_reduce_once() {
            let mut cc = after_loss(100 * MSS, Instant(1000));
            for sent in [0, 500, 1000] {
                cc.on_congestion_event(Instant(2000 + sent), Instant(sent));
            }
            assert_eq!(cc.window, 70 * MSS);
            assert_eq!(cc.cubic.unwrap().w_max, 100 * MSS);
            // A loss of a packet sent after recovery began is a new event.
            cc.on_congestion_event(Instant(5000), Instant(1001));
            assert_eq!(cc.window, 49 * MSS);
        }

        #[test]
        fn persistent_congestion_restarts_from_minimum_window() {
            let rtt = 50_000;
            let mut now = Instant(0);
            let mut cc = after_loss(100 * MSS, now);
            run(&mut cc, &mut now, rtt, Instant(1_000_000));
            cc.on_persistent_congestion();
            assert_eq!(cc.window, MIN_WINDOW);
            assert_eq!(cc.ssthresh, 70 * MSS);
            // Slow start back up to ssthresh, then a fresh curve with K = 0.
            while cc.window < cc.ssthresh {
                cc.on_sent(MSS);
                cc.on_ack(MSS, now, now.add_us(1), rtt);
                now = now.add_us(1);
            }
            let w = cc.window;
            cc.on_sent(MSS);
            cc.on_ack(MSS, now, now.add_us(1), rtt);
            let c = cc.cubic.unwrap();
            assert_eq!(c.k_us, 0);
            assert_eq!(c.w_max, w);
        }

        #[test]
        fn extreme_values_saturate() {
            let mut cc = after_loss(u64::MAX, Instant(0));
            assert_eq!(cc.window, mul_div(u64::MAX, CUBIC_BETA));
            cc.on_sent(u64::MAX);
            cc.on_ack(u64::MAX, Instant(1), Instant(u64::MAX), u64::MAX);
            cc.on_ack(MSS, Instant(1), Instant(u64::MAX), u64::MAX);
            assert!(cc.window >= mul_div(u64::MAX, CUBIC_BETA));

            let mut c = Cubic::NEW;
            c.w_max = u64::MAX;
            c.start_epoch(0, Instant(0));
            assert!(c.k_us > 0);
            assert_eq!(c.w_cubic(u64::MAX), u64::MAX);
            // Zero up to cube root rounding, out of u64::MAX.
            assert!(c.w_cubic(0) < u64::MAX >> 32);
        }
    }
}
