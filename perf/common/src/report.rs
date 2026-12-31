//! Result lines in the host tool's format, printed with defmt.

use crate::protocol::{Report, jain_index_ppm};
use crate::session::{Interval, Window};
use defmt::{Format, Formatter, info, write};
use embedded_quic::Stats;

/// A value in thousandths, printed with three decimals.
pub struct Milli(pub u64);

impl Format for Milli {
    fn format(&self, f: Formatter) {
        let v = self.0;
        write!(
            f,
            "{}.{}{}{}",
            v / 1000,
            (v / 100 % 10) as u8,
            (v / 10 % 10) as u8,
            (v % 10) as u8
        );
    }
}

/// Mbit/s, which is the same as bits per microsecond.
pub fn mbits(bytes: u64, micros: u64) -> Milli {
    Milli(bytes.saturating_mul(8_000) / micros.max(1))
}

pub fn secs(micros: u64) -> Milli {
    Milli(micros / 1000)
}

pub fn millis(micros: u64) -> Milli {
    Milli(micros)
}

/// `bytes` over `micros`, formatted for a result line.
pub fn rate(label: &str, bytes: u64, micros: u64) {
    info!(
        "{=str}: {=u64} bytes / {} s = {} Mbit/s",
        label,
        bytes,
        secs(micros),
        mbits(bytes, micros)
    );
}

/// The total, then with more than one stream each stream's share of the
/// same interval and Jain's fairness index over them.
pub fn receiver(report: &Report) {
    rate("receiver", report.bytes(), report.micros);
    if report.count < 2 {
        return;
    }
    for (i, &bytes) in report.streams().iter().enumerate() {
        info!(
            "    stream {}: {=u64} bytes / {} s = {} Mbit/s",
            i,
            bytes,
            secs(report.micros),
            mbits(bytes, report.micros)
        );
    }
    // Four decimals, like the host tool.
    let index = (jain_index_ppm(report.streams()) + 50) / 100;
    info!(
        "    fairness: {}.{}{}{}{} (Jain's index; 1 = equal shares, 1/{} = one stream got everything)",
        index / 10_000,
        (index / 1000 % 10) as u8,
        (index / 100 % 10) as u8,
        (index / 10 % 10) as u8,
        (index % 10) as u8,
        report.count
    );
}

pub fn interval(label: &str, line: &Interval, stats: &Stats) {
    info!(
        "[{=str}] {}-{} s {=u64} B {} Mbit/s  rtt={} ms cwnd={} B lost+{}",
        label,
        secs(line.from_us),
        secs(line.to_us),
        line.bytes,
        mbits(line.bytes, line.to_us - line.from_us),
        millis(stats.smoothed_rtt_us),
        stats.cwnd,
        line.lost
    );
}

/// What moving the data cost this board: protocol overhead on the wire,
/// packet loss, and CPU time.
pub fn efficiency(
    app_bytes: u64,
    sender: bool,
    udp_sent: u64,
    udp_received: u64,
    stats: &Stats,
    window: &Window,
) {
    let (direction, udp_bytes) = if sender {
        ("sent", udp_sent)
    } else {
        ("received", udp_received)
    };
    if app_bytes == 0 && udp_bytes > 0 {
        info!("  efficiency: 0 app bytes in {} UDP payload bytes {=str} = 0.000 % (overhead undefined)", udp_bytes, direction);
    } else if let Some(pct) = app_bytes.saturating_mul(100_000).checked_div(udp_bytes) {
        info!(
            "  efficiency: {} app bytes in {} UDP payload bytes {=str} = {} % ({} % overhead)",
            app_bytes,
            udp_bytes,
            direction,
            Milli(pct),
            Milli((udp_bytes.saturating_mul(100_000) / app_bytes.max(1)).saturating_sub(100_000))
        );
    }
    if stats.packets_sent > 0 {
        info!(
            "        loss: {} of {} packets sent ({} %)",
            stats.packets_lost,
            stats.packets_sent,
            Milli(stats.packets_lost * 100_000 / stats.packets_sent)
        );
    }
    match window.busy_us {
        Some(busy) if busy > 0 && window.wall_us > 0 => info!(
            "         cpu: {} s busy over {} s ({} % of the core) = {} Mbit per CPU-second",
            secs(busy),
            secs(window.wall_us),
            busy * 100 / window.wall_us,
            mbits(app_bytes, busy)
        ),
        _ => info!("         cpu: not measured"),
    }
}

pub fn datagrams(sent: u64, received: u64, stats: &Stats) {
    let lost = sent.saturating_sub(received);
    info!(
        "   datagrams: {} / {} received; {} lost ({} %)",
        received, sent, lost, Milli(lost.saturating_mul(100_000) / sent.max(1))
    );
    info!(
        "local dgrams: sent={} received={} queue_drops={}",
        stats.datagrams_sent, stats.datagrams_received, stats.datagrams_dropped
    );
}

pub fn quic_stats(stats: &Stats) {
    info!(
        "  QUIC local: srtt={} ms min_rtt={} ms cwnd={} B in_flight={} B sent={} received={} lost={} drops={} key_updates={} recovery_exhaustions={}",
        millis(stats.smoothed_rtt_us),
        millis(stats.min_rtt_us),
        stats.cwnd,
        stats.bytes_in_flight,
        stats.packets_sent,
        stats.packets_received,
        stats.packets_lost,
        stats.dropped.total(),
        stats.key_updates,
        stats.recovery_capacity_exhaustions
    );
}

/// Lowercase hex of up to 32 bytes, for printing a pin.
pub struct Hex<'a>(pub &'a [u8]);

impl Format for Hex<'_> {
    fn format(&self, f: Formatter) {
        let mut buf = [0u8; 64];
        let digits = b"0123456789abcdef";
        let n = self.0.len().min(32);
        for (i, b) in self.0[..n].iter().enumerate() {
            buf[2 * i] = digits[usize::from(b >> 4)];
            buf[2 * i + 1] = digits[usize::from(b & 15)];
        }
        // Only ASCII hex digits were written.
        let s = core::str::from_utf8(&buf[..2 * n]).unwrap_or("");
        write!(f, "{=str}", s);
    }
}
