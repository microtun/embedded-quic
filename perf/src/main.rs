//! Host-side reliable stream and unreliable datagram QUIC goodput benchmark.
//!
//! Protocol, all on one connection:
//! 1. The client opens bidirectional stream 0 (the control stream) and sends
//!    a [`Request`]. The server replies `READY`.
//! 2. The sender (the client, or the server with `--reverse`) writes to
//!    `streams` unidirectional streams for `seconds`, then finishes them.
//!    Every byte is a function of its stream and offset ([`Pattern`]), and
//!    the receiver checks each one.
//! 3. Once every data stream has finished, the receiver sends a [`Report`]
//!    with per-stream byte counts and FIN. The sender checks each count and
//!    replies `ACK` and FIN.
//! 4. The client closes the connection.
//!    Datagram mode uses the same control stream with a distinct request,
//!    sequence-indexed messages and a reliable end marker (see perf/README.md).

use std::{
    fmt,
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use embedded_quic::{
    CloseReason, Config, CongestionControl, Connection, Error, Event, Identity,
    Instant as QuicInstant, PathId, PeerAuth, Stats, StreamId,
};
use hex::FromHex;
use rand::{TryRng, rngs::SysRng};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

#[path = "../common/src/datagram.rs"]
mod datagram;

const ALPN: &[&[u8]] = &[b"embedded-quic-perf/1"];
const MAX_STREAMS: u8 = 8;
const MAX_SECONDS: u32 = 3600;
/// How long past the requested duration a test may run before it is aborted.
const WATCHDOG_SLACK: Duration = Duration::from_secs(60);

// One control stream, up to 8 outgoing and 8 reserved incoming stream slots.
const SLOTS: usize = 18;
const WINDOW: usize = 256 * 1024;
const PACKETS: usize = 1024;
// Each queue can hold a full UDP receive batch of application datagrams.
const DATAGRAM_BUFFER: usize = 128 * 1024;
type Conn<'a> = Connection<'a, SLOTS, WINDOW, PACKETS, DATAGRAM_BUFFER>;

/// Largest application write and stream read.
const CHUNK: usize = 64 * 1024;
/// Datagrams received or sent per loop iteration, so a busy socket cannot
/// starve application reads or timers.
const UDP_BATCH: usize = 64;
const MAX_RECV_DATAGRAM: usize = 64 * 1024;
const MAX_SEND_DATAGRAM: usize = 1500;
/// Waits shorter than this are spun through rather than slept. tokio's timers
/// tick in whole milliseconds, but QUIC pacing deadlines are microseconds apart.
const MIN_SLEEP: Duration = Duration::from_millis(1);

const CONTROL: StreamId = StreamId(0);
const REQUEST_MAGIC: &[u8] = b"EQP1";
const REQUEST_LEN: usize = 12;
const READY: &[u8] = b"RDY1";
const REPORT_MAGIC: &[u8] = b"RES1";
/// Magic, microseconds, stream count; then one byte count per stream.
const REPORT_HEADER_LEN: usize = 13;
const ACK: &[u8] = b"ACK1";
/// The whole control transcript fits in this, which is below the stream
/// window, so control writes are never short.
const MAX_CONTROL_LEN: usize = 128;
const _: () =
    assert!(READY.len() + REPORT_HEADER_LEN + 8 * MAX_STREAMS as usize <= MAX_CONTROL_LEN);

/// Period of the payload pattern. Prime, so it never lines up with chunk,
/// packet or buffer sizes.
const PATTERN_PERIOD: usize = 65_521;
/// Offset between the patterns of consecutive streams, so data delivered on
/// the wrong stream fails the check.
const PATTERN_STREAM_SKEW: usize = 4_099;
const _: () = assert!(PATTERN_STREAM_SKEW * (MAX_STREAMS as usize) < PATTERN_PERIOD);

#[derive(Parser)]
#[command(version, about = "QUIC stream and datagram goodput benchmark")]
struct Cli {
    /// Local congestion controller (choose independently on each endpoint).
    #[arg(long, global = true, value_enum, default_value = "new-reno")]
    congestion: Cc,
    /// Receiver/sender reporting interval in milliseconds.
    #[arg(long, global = true, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(1..=60000))]
    interval_ms: u64,
    /// Requested OS UDP send and receive socket buffer sizes, in bytes.
    #[arg(long, global = true, default_value_t = 4 * 1024 * 1024)]
    socket_buffer: usize,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Cc {
    NewReno,
    Cubic,
}

#[derive(Subcommand)]
enum Command {
    /// Listen for one client, run one benchmark, then exit.
    Server {
        #[arg(short, long, default_value = "0.0.0.0:5201")]
        bind: SocketAddr,
    },
    /// Connect to a server (IP:port; IPv6 addresses use brackets).
    Client {
        server: SocketAddr,
        /// SHA-256 SPKI pin printed by the server (64 hex characters).
        #[arg(long, required_unless_present = "insecure", value_parser = |s: &str| <[u8; 32]>::from_hex(s))]
        pin: Option<[u8; 32]>,
        /// Explicitly disable server identity verification (lab use only).
        #[arg(long, conflicts_with = "pin")]
        insecure: bool,
        /// Time spent offering data to QUIC, in seconds.
        #[arg(short = 't', long, default_value_t = 10, value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_SECONDS)))]
        time: u32,
        /// Number of concurrent unidirectional data streams on one connection.
        #[arg(short = 'P', long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=i64::from(MAX_STREAMS)))]
        parallel: u8,
        /// Download from server instead of uploading.
        #[arg(short = 'R', long)]
        reverse: bool,
        /// Benchmark unreliable QUIC DATAGRAM frames instead of streams.
        #[arg(short = 'u', long)]
        datagram: bool,
        /// Datagram size in bytes, including the 8-byte sequence header (default 1100).
        #[arg(long, requires = "datagram", value_parser = clap::value_parser!(u16).range(i64::from(datagram::MIN_SIZE)..=i64::from(datagram::MAX_SIZE)))]
        datagram_size: Option<u16>,
    },
}

/// The test the client asks the server to run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Request {
    seconds: u32,
    streams: u8,
    reverse: bool,
    datagram_size: Option<u16>,
}

impl Request {
    /// Stream requests retain the v1 layout; EQD1 instead carries a datagram size.
    fn encode(self) -> [u8; REQUEST_LEN] {
        let mut b = [0; REQUEST_LEN];
        if let Some(size) = self.datagram_size {
            b[..4].copy_from_slice(datagram::REQUEST_MAGIC);
            b[6..8].copy_from_slice(&size.to_be_bytes());
        } else {
            b[..4].copy_from_slice(REQUEST_MAGIC);
        }
        b[4] = self.reverse.into();
        b[5] = self.streams;
        b[8..].copy_from_slice(&self.seconds.to_be_bytes());
        b
    }

    fn decode(b: &[u8]) -> Result<Self> {
        ensure!(
            b.len() == REQUEST_LEN
                && (b.starts_with(REQUEST_MAGIC) || b.starts_with(datagram::REQUEST_MAGIC)),
            "invalid request magic/length"
        );
        let size = u16::from_be_bytes([b[6], b[7]]);
        let datagram_size = b.starts_with(datagram::REQUEST_MAGIC).then_some(size);
        let valid_mode = match datagram_size {
            Some(size) => datagram::valid_size(size) && b[5] == 1,
            None => size == 0,
        };
        ensure!(
            b[4] <= 1 && valid_mode,
            "invalid request flags or datagram size"
        );
        let request = Self {
            reverse: b[4] == 1,
            datagram_size,
            streams: b[5],
            seconds: u32::from_be_bytes(b[8..].try_into()?),
        };
        ensure!(
            (1..=MAX_STREAMS).contains(&request.streams),
            "invalid stream count"
        );
        ensure!(
            (1..=MAX_SECONDS).contains(&request.seconds),
            "invalid duration"
        );
        Ok(request)
    }
}

impl fmt::Display for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let direction = if self.reverse {
            "reverse (server -> client)"
        } else {
            "forward (client -> server)"
        };
        if let Some(size) = self.datagram_size {
            write!(f, "{direction} | datagrams ({size} B) | {} s", self.seconds)
        } else {
            write!(
                f,
                "{direction} | {} stream(s) | {} s",
                self.streams, self.seconds
            )
        }
    }
}

/// Bytes moved on each data stream, and how long it took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Report {
    micros: u64,
    count: u8,
    streams: [u64; MAX_STREAMS as usize],
}

impl Report {
    fn new(micros: u64, streams: &[u64]) -> Self {
        let mut report = Self {
            micros,
            count: streams.len() as u8,
            streams: [0; MAX_STREAMS as usize],
        };
        report.streams[..streams.len()].copy_from_slice(streams);
        report
    }

    fn streams(&self) -> &[u64] {
        &self.streams[..usize::from(self.count)]
    }

    fn bytes(&self) -> u64 {
        self.streams().iter().sum()
    }

    fn secs(&self) -> f64 {
        self.micros as f64 / 1e6
    }

    /// Magic, microseconds, stream count, then each stream's byte count.
    fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(REPORT_HEADER_LEN + 8 * self.streams().len());
        b.extend_from_slice(REPORT_MAGIC);
        b.extend_from_slice(&self.micros.to_be_bytes());
        b.push(self.count);
        for bytes in self.streams() {
            b.extend_from_slice(&bytes.to_be_bytes());
        }
        b
    }

    fn decode(b: &[u8], streams: u8) -> Result<Self> {
        ensure!(
            b.len() == REPORT_HEADER_LEN + 8 * usize::from(streams)
                && b.starts_with(REPORT_MAGIC)
                && b[12] == streams,
            "invalid receiver report"
        );
        let mut report = Self::new(u64::from_be_bytes(b[4..12].try_into()?), &[]);
        report.count = streams;
        for (count, bytes) in report
            .streams
            .iter_mut()
            .zip(b[REPORT_HEADER_LEN..].as_chunks::<8>().0)
        {
            *count = u64::from_be_bytes(*bytes);
        }
        ensure!(report.micros > 0, "invalid receiver duration");
        Ok(report)
    }

    /// Prints the total, then with more than one stream each stream's share
    /// of the same interval and Jain's fairness index over them.
    fn print(&self, label: &str) {
        println!("{label:>12}: {}", Rate(self.bytes(), self.secs()));
        if self.count < 2 {
            return;
        }
        for (i, &bytes) in self.streams().iter().enumerate() {
            println!(
                "{:>12}: {}",
                format!("stream {i}"),
                Rate(bytes, self.secs())
            );
        }
        println!(
            "{:>12}: {:.4} (Jain's index; 1 = equal shares, 1/{} = one stream got everything)",
            "fairness",
            jain_index(self.streams()),
            self.count
        );
    }
}

/// `bytes` over `secs`, formatted for a result line.
struct Rate(u64, f64);

impl fmt::Display for Rate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(bytes, secs) = *self;
        let mbits = bytes as f64 * 8.0 / secs / 1e6;
        write!(
            f,
            "{bytes:>12} bytes / {secs:>8.3} s = {mbits:>10.3} Mbit/s"
        )
    }
}

/// Jain's fairness index, (Σx)² / (n·Σx²): 1 when all shares are equal,
/// 1/n when one stream has everything.
fn jain_index(shares: &[u64]) -> f64 {
    let sum: f64 = shares.iter().map(|&x| x as f64).sum();
    let squares: f64 = shares.iter().map(|&x| (x as f64).powi(2)).sum();
    if squares == 0.0 {
        return 0.0;
    }
    sum * sum / (shares.len() as f64 * squares)
}

/// The payload: byte `o` of stream `s` is
/// `table[(o + s * PATTERN_STREAM_SKEW) % PATTERN_PERIOD]`, where `table` is
/// fixed pseudo-random bytes. The table is padded by one chunk past the
/// period, so any chunk is one contiguous slice to write or compare.
///
/// The check catches lost, duplicated, reordered, shifted or corrupted data,
/// and data delivered on the wrong stream. It cannot see a shift by an exact
/// multiple of the period.
struct Pattern(Vec<u8>);

impl Pattern {
    fn new() -> Self {
        // xorshift64; any fixed seed works, as long as both sides agree.
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut table = (0..PATTERN_PERIOD)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 56) as u8
            })
            .collect::<Vec<_>>();
        // A chunk can be longer than the period, so the padding wraps.
        for i in 0..CHUNK {
            table.push(table[i % PATTERN_PERIOD]);
        }
        Self(table)
    }

    /// The `len` (at most [`CHUNK`]) bytes of stream `stream` from `offset`.
    fn slice(&self, stream: usize, offset: u64, len: usize) -> &[u8] {
        let start = ((offset % PATTERN_PERIOD as u64) as usize + stream * PATTERN_STREAM_SKEW)
            % PATTERN_PERIOD;
        &self.0[start..start + len]
    }

    fn check(&self, stream: usize, offset: u64, data: &[u8]) -> Result<()> {
        let expected = self.slice(stream, offset, data.len());
        if data != expected {
            let at = data
                .iter()
                .zip(expected)
                .position(|(a, b)| a != b)
                .unwrap_or_default();
            bail!(
                "payload mismatch on stream {stream} at offset {}: got {:#04x}, expected {:#04x}",
                offset + at as u64,
                data[at],
                expected[at]
            );
        }
        Ok(())
    }
}

/// How long the data phase took, by the clock and in process CPU time.
#[derive(Clone, Copy, Debug)]
struct Window {
    wall: Duration,
    cpu: Option<Duration>,
}

/// User plus system CPU time of this process so far.
#[cfg(unix)]
fn cpu_time() -> Option<Duration> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: getrusage only writes to the struct it is given.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: zero-initialised and filled in by a successful getrusage.
    let usage = unsafe { usage.assume_init() };
    let duration = |t: libc::timeval| {
        Duration::from_secs(t.tv_sec as u64) + Duration::from_micros(t.tv_usec as u64)
    };
    Some(duration(usage.ru_utime) + duration(usage.ru_stime))
}

#[cfg(not(unix))]
fn cpu_time() -> Option<Duration> {
    None
}

/// Prints how much it cost to move `app_bytes`: protocol overhead on the
/// wire, packet loss, and CPU time.
fn print_efficiency(app_bytes: u64, sender: bool, udp: UdpCounts, stats: Stats, window: Window) {
    let (direction, udp_bytes) = if sender {
        ("sent", udp.bytes_sent)
    } else {
        ("received", udp.bytes_received)
    };
    if app_bytes == 0 && udp_bytes > 0 {
        println!(
            "{:>12}: 0 app bytes in {udp_bytes} UDP payload bytes {direction} = 0.00 % (overhead undefined)",
            "efficiency"
        );
    } else if udp_bytes > 0 {
        println!(
            "{:>12}: {app_bytes} app bytes in {udp_bytes} UDP payload bytes {direction} = {:.2} % ({:.2} % overhead)",
            "efficiency",
            100.0 * app_bytes as f64 / udp_bytes as f64,
            100.0 * (udp_bytes as f64 / app_bytes as f64 - 1.0)
        );
    }
    if stats.packets_sent > 0 {
        println!(
            "{:>12}: {} of {} packets sent ({:.3} %)",
            "loss",
            stats.packets_lost,
            stats.packets_sent,
            100.0 * stats.packets_lost as f64 / stats.packets_sent as f64
        );
    }
    let wall = window.wall.as_secs_f64();
    match window.cpu.map(|cpu| cpu.as_secs_f64()) {
        Some(cpu) if cpu > 0.0 && wall > 0.0 => println!(
            "{:>12}: {cpu:.3} s user+sys over {wall:.3} s ({:.0} % of one core) = {:.1} Mbit per CPU-second",
            "cpu",
            100.0 * cpu / wall,
            app_bytes as f64 * 8.0 / cpu / 1e6
        ),
        _ => println!("{:>12}: not available on this platform", "cpu"),
    }
}

/// Counts application bytes from the first one onwards and prints the rate
/// for each interval: goodput on the receiver, the queued rate on the sender.
#[derive(Default)]
struct Meter {
    start: Option<Instant>,
    /// Process CPU time at `start`, where the platform reports it.
    cpu_start: Option<Duration>,
    /// End of the last printed interval.
    last: Option<Instant>,
    bytes: u64,
    last_bytes: u64,
    last_lost: u64,
}

impl Meter {
    fn begin(&mut self, now: Instant, stats: Stats) {
        if self.start.is_none() {
            self.start = Some(now);
            self.cpu_start = cpu_time();
            self.last = Some(now);
            self.last_lost = stats.packets_lost;
        }
    }

    fn add(&mut self, bytes: usize, now: Instant, stats: Stats) {
        if bytes > 0 {
            self.begin(now, stats);
            self.bytes += bytes as u64;
        }
    }

    /// Prints a line if at least `interval` has passed since the last one.
    fn interval(&mut self, now: Instant, interval: Duration, label: &str, stats: Stats) {
        let (Some(start), Some(last)) = (self.start, self.last) else {
            return;
        };
        let elapsed = now - last;
        if elapsed < interval {
            return;
        }
        let bytes = self.bytes - self.last_bytes;
        let mbits = bytes as f64 * 8.0 / elapsed.as_secs_f64() / 1e6;
        println!(
            "[{label:>8}] {:>7.3}-{:>7.3} s {bytes:>11} B {mbits:>10.3} Mbit/s  rtt={:>7.3} ms cwnd={:>9} B lost+{}",
            (last - start).as_secs_f64(),
            (now - start).as_secs_f64(),
            stats.smoothed_rtt_us as f64 / 1000.0,
            stats.cwnd,
            stats.packets_lost.saturating_sub(self.last_lost)
        );
        self.last = Some(now);
        self.last_bytes = self.bytes;
        self.last_lost = stats.packets_lost;
    }

    /// Wall and CPU time since the first byte.
    fn window(&self, now: Instant) -> Window {
        Window {
            wall: self.start.map_or(Duration::ZERO, |start| now - start),
            cpu: self
                .cpu_start
                .zip(cpu_time())
                .map(|(start, end)| end.saturating_sub(start)),
        }
    }

    /// Microseconds since the first byte, at least 1.
    fn micros(&self, now: Instant) -> u64 {
        self.start
            .map_or(1, |start| (now - start).as_micros().max(1) as u64)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// The server waits for the request, the client for `READY`.
    Negotiating,
    /// Data is flowing; the control stream waits for the final message.
    Transferring,
    /// The report and `ACK` have been exchanged.
    Done,
}

/// Benchmark state for one endpoint.
struct Session {
    client: bool,
    /// Known up front on the client, received over the control stream on the server.
    request: Option<Request>,
    phase: Phase,
    control_rx: Vec<u8>,
    control_fin: bool,
    /// The peer has acknowledged everything we sent on the control stream.
    control_fin_acked: bool,
    /// Data streams this endpoint opened, as sender.
    streams: Vec<StreamId>,
    /// The stream the sender offers data on first in the next round.
    next_stream: usize,
    /// Which data streams the peer has finished, as receiver.
    received_fin: [bool; MAX_STREAMS as usize],
    /// Bytes queued (as sender) or received (as receiver) on each data stream.
    offsets: [u64; MAX_STREAMS as usize],
    meter: Meter,
    /// When the sender stops offering data.
    deadline: Option<Instant>,
    /// What this endpoint queued, as sender.
    sender_result: Option<Report>,
    /// What the receiver reported.
    receiver_result: Option<Report>,
    /// The data phase as this endpoint saw it: from its first byte to the
    /// last FIN (receiver) or to the receiver's report (sender).
    window: Option<Window>,
    pattern: Pattern,
    read_buf: Vec<u8>,
    datagram_rx: datagram::Received,
    datagram_end: Option<datagram::End>,
    datagram_end_sent: bool,
    datagram_go: bool,
    datagram_drain: Option<Instant>,
}

impl Session {
    fn new(client: bool, request: Option<Request>) -> Self {
        Self {
            client,
            request,
            phase: Phase::Negotiating,
            control_rx: Vec::new(),
            control_fin: false,
            control_fin_acked: false,
            streams: Vec::new(),
            next_stream: 0,
            received_fin: [false; MAX_STREAMS as usize],
            offsets: [0; MAX_STREAMS as usize],
            meter: Meter::default(),
            deadline: None,
            sender_result: None,
            receiver_result: None,
            window: None,
            pattern: Pattern::new(),
            read_buf: vec![0; CHUNK],
            datagram_rx: datagram::Received::default(),
            datagram_end: None,
            datagram_end_sent: false,
            datagram_go: false,
            datagram_drain: None,
        }
    }

    fn is_sender(&self) -> bool {
        self.request.is_some_and(|r| self.client != r.reverse)
    }

    fn on_readable(&mut self, c: &mut Conn<'_>, id: StreamId) -> Result<()> {
        if id == CONTROL {
            let rx = &mut self.control_rx;
            let fin = read_stream(c, id, &mut self.read_buf, |chunk, _| {
                ensure!(
                    rx.len() + chunk.len() <= MAX_CONTROL_LEN,
                    "control message too large"
                );
                rx.extend_from_slice(chunk);
                Ok(())
            })?;
            self.control_fin |= fin;
            return self.advance_control(c);
        }

        let request = self.request.context("data before request")?;
        // Server-initiated uni streams in reverse, client-initiated otherwise.
        ensure!(
            request.datagram_size.is_none()
                && !self.is_sender()
                && id.is_uni()
                && id.is_server_initiated() == self.client
                && id.index() < u64::from(request.streams),
            "unexpected data stream {id:?}"
        );
        let index = id.index() as usize;
        ensure!(!self.received_fin[index], "duplicate stream FIN");
        let (meter, pattern, offset) = (&mut self.meter, &self.pattern, &mut self.offsets[index]);
        self.received_fin[index] = read_stream(c, id, &mut self.read_buf, |chunk, c| {
            pattern.check(index, *offset, chunk)?;
            *offset += chunk.len() as u64;
            meter.add(chunk.len(), Instant::now(), c.stats());
            Ok(())
        })?;

        let streams = usize::from(request.streams);
        if self.received_fin[..streams].iter().all(|&fin| fin) {
            ensure!(self.receiver_result.is_none(), "duplicate receiver result");
            let now = Instant::now();
            self.window = Some(self.meter.window(now));
            let report = Report::new(self.meter.micros(now), &self.offsets[..streams]);
            ensure!(report.bytes() > 0, "no application payload received");
            self.receiver_result = Some(report);
            write_control(c, &report.encode(), true)?;
            report.print("receiver");
        }
        Ok(())
    }

    /// Acts on whatever has arrived on the control stream so far.
    fn advance_control(&mut self, c: &mut Conn<'_>) -> Result<()> {
        if self.phase == Phase::Negotiating {
            let (expected, what) = if self.client {
                (READY.len(), "READY")
            } else {
                (REQUEST_LEN, "request")
            };
            if self.control_rx.len() < expected {
                ensure!(!self.control_fin, "truncated {what}");
                return Ok(());
            }
            if self.client {
                ensure!(self.control_rx.starts_with(READY), "missing READY");
                self.control_rx.drain(..READY.len());
            } else {
                ensure!(
                    self.control_rx.len() == REQUEST_LEN && !self.control_fin,
                    "unexpected request trailer"
                );
                let request = Request::decode(&self.control_rx)?;
                check_datagram_size(c, request)?;
                self.request = Some(request);
                self.control_rx.clear();
                write_control(c, READY, false)?;
            }
            self.phase = Phase::Transferring;
            let request = self.request.context("missing request")?;
            let role = if self.is_sender() {
                "sender"
            } else {
                "receiver"
            };
            println!("{request} | local {role}");
            if self.client && request.datagram_size.is_some() && request.reverse {
                write_control(c, datagram::GO, false)?;
            }
        }

        if self.phase == Phase::Done {
            ensure!(
                self.control_rx.is_empty(),
                "unexpected trailing control data"
            );
            return Ok(());
        }

        // The sender waits for the report, the receiver for ACK. Both end with FIN.
        let request = self.request.context("missing request")?;
        if request.datagram_size.is_some() && !self.client && self.is_sender() && !self.datagram_go
        {
            ensure!(
                !self.control_fin && self.control_rx.len() <= datagram::GO.len(),
                "invalid datagram GO"
            );
            if self.control_rx.len() == datagram::GO.len() {
                ensure!(self.control_rx == datagram::GO, "missing datagram GO");
                self.control_rx.clear();
                self.datagram_go = true;
            }
            return Ok(());
        }
        if let Some(size) = request
            .datagram_size
            .filter(|_| !self.is_sender() && self.datagram_end.is_none())
        {
            ensure!(
                !self.control_fin,
                "unexpected FIN before datagram end marker"
            );
            ensure!(
                self.control_rx.len() <= datagram::END_LEN,
                "oversized datagram end marker"
            );
            if self.control_rx.len() == datagram::END_LEN {
                let end = datagram::End::decode(&self.control_rx).map_err(anyhow::Error::msg)?;
                self.datagram_rx.validate(end).map_err(anyhow::Error::msg)?;
                let bytes = end.bytes(size).map_err(anyhow::Error::msg)?;
                self.sender_result = Some(Report::new(end.micros, &[bytes]));
                self.datagram_end = Some(end);
                self.datagram_drain =
                    Some(Instant::now() + Duration::from_micros(datagram::DRAIN_US));
                self.control_rx.clear();
            }
            return Ok(());
        }
        let expected = if self.is_sender() {
            REPORT_HEADER_LEN + 8 * usize::from(request.streams)
        } else {
            ACK.len()
        };
        ensure!(
            self.control_rx.len() <= expected,
            "oversized control message"
        );
        if !self.control_fin {
            return Ok(());
        }
        ensure!(
            self.control_rx.len() == expected,
            "truncated final control message"
        );
        if self.is_sender() {
            let report = Report::decode(&self.control_rx, request.streams)?;
            self.window = Some(self.meter.window(Instant::now()));
            let queued = self
                .sender_result
                .context("receiver report arrived before sender FIN")?;
            if let Some(size) = request.datagram_size {
                ensure!(self.datagram_end_sent, "report before datagram end marker");
                datagram::validate_report(
                    self.datagram_end.context("missing datagram end")?,
                    size,
                    report.micros,
                    report.bytes(),
                )
                .map_err(anyhow::Error::msg)?;
            } else {
                for (i, (sent, received)) in
                    queued.streams().iter().zip(report.streams()).enumerate()
                {
                    ensure!(
                        sent == received,
                        "byte count mismatch on stream {i}: queued {sent}, received {received}"
                    );
                }
            }
            self.receiver_result = Some(report);
            write_control(c, ACK, true)?;
            report.print("receiver");
        } else {
            ensure!(
                self.receiver_result.is_some() && self.control_rx == ACK,
                "unexpected ACK"
            );
        }
        self.control_rx.clear();
        self.phase = Phase::Done;
        Ok(())
    }

    /// Drain whole messages, verifying their sequence-indexed payload.
    fn on_datagrams(&mut self, c: &mut Conn<'_>) -> Result<()> {
        let size = self
            .request
            .and_then(|r| r.datagram_size)
            .context("unexpected datagram")?;
        ensure!(!self.is_sender(), "datagram received by sender");
        while c.datagram_recv_len().is_some() {
            let len = c.datagram_recv(&mut self.read_buf).map_err(quic_err)?;
            if self.receiver_result.is_some() {
                // Reordered messages beyond the drain window are not counted.
                continue;
            }
            let data = &self.read_buf[..len];
            let sequence = datagram::decode_header(data, size).map_err(anyhow::Error::msg)?;
            let offset = datagram::offset(sequence, size).map_err(anyhow::Error::msg)?;
            self.pattern
                .check(0, offset, &data[datagram::HEADER_LEN..])?;
            self.datagram_rx.record(sequence);
            if let Some(end) = self.datagram_end {
                self.datagram_rx.validate(end).map_err(anyhow::Error::msg)?;
            }
            let payload = datagram::payload_size(size);
            self.offsets[0] += payload as u64;
            self.meter.add(payload, Instant::now(), c.stats());
        }
        Ok(())
    }

    fn produce_datagrams(&mut self, c: &mut Conn<'_>, request: Request, size: u16) -> Result<bool> {
        let now = Instant::now();
        let payload = datagram::payload_size(size);
        if !self.is_sender() {
            if let (Some(end), Some(drain)) = (self.datagram_end, self.datagram_drain)
                && (self.datagram_rx.complete(end) || now >= drain)
            {
                self.datagram_rx.validate(end).map_err(anyhow::Error::msg)?;
                self.window = Some(self.meter.window(now));
                let report = Report::new(end.micros, &self.offsets[..1]);
                self.receiver_result = Some(report);
                self.datagram_drain = None;
                write_control(c, &report.encode(), true)?;
                report.print("receiver");
                return Ok(true);
            }
            return Ok(false);
        }

        if self.datagram_end_sent || (!self.client && !self.datagram_go) {
            return Ok(false);
        }
        let deadline = match self.deadline {
            Some(deadline) => deadline,
            None => {
                self.meter.begin(now, c.stats());
                *self
                    .deadline
                    .insert(now + Duration::from_secs(request.seconds.into()))
            }
        };
        if now >= deadline {
            if self.datagram_end.is_none() {
                let count = self.offsets[0] / payload as u64;
                ensure!(count > 0, "no application payload queued");
                let end = datagram::End {
                    micros: self.meter.micros(now),
                    count,
                };
                self.datagram_end = Some(end);
                let queued = Report::new(end.micros, &self.offsets[..1]);
                queued.print("queued");
                self.sender_result = Some(queued);
            }
            let end = self.datagram_end.context("missing datagram end")?;
            // Do not let the end marker overtake locally queued messages.
            if c.stats().datagrams_sent == end.count {
                write_control(c, &end.encode(), false)?;
                self.datagram_end_sent = true;
                return Ok(true);
            }
            return Ok(false);
        }
        let mut progress = false;
        // Bounded loop: leave time for UDP receive, pacing, and control.
        for _ in 0..UDP_BATCH {
            if Instant::now() >= deadline
                || self.offsets[0] / payload as u64 - c.stats().datagrams_sent
                    >= datagram::MAX_PENDING
                || !c.datagram_send_ready(usize::from(size))
            {
                break;
            }
            let offset = self.offsets[0];
            let sequence = offset / payload as u64;
            let buf = &mut self.read_buf[..usize::from(size)];
            buf[..datagram::HEADER_LEN].copy_from_slice(&sequence.to_be_bytes());
            buf[datagram::HEADER_LEN..].copy_from_slice(self.pattern.slice(0, offset, payload));
            match c.datagram_send(buf) {
                Ok(()) => {
                    self.offsets[0] += payload as u64;
                    self.meter.add(payload, Instant::now(), c.stats());
                    progress = true;
                }
                Err(Error::WouldBlock) => break,
                Err(e) => return Err(quic_err(e)),
            }
        }
        Ok(progress)
    }

    /// Offers data on every stream without waiting for capacity, and finishes
    /// the streams at the deadline. Returns whether anything was written.
    fn produce(&mut self, c: &mut Conn<'_>) -> Result<bool> {
        if self.phase != Phase::Transferring {
            return Ok(false);
        }
        let request = self.request.context("missing request")?;
        if let Some(size) = request.datagram_size {
            return self.produce_datagrams(c, request, size);
        }
        if !self.is_sender() || self.sender_result.is_some() {
            return Ok(false);
        }
        let now = Instant::now();
        let deadline = match self.deadline {
            Some(deadline) => deadline,
            None => {
                self.streams = (0..request.streams)
                    .map(|_| c.open_uni().map_err(quic_err))
                    .collect::<Result<_>>()?;
                self.meter.begin(now, c.stats());
                *self
                    .deadline
                    .insert(now + Duration::from_secs(request.seconds.into()))
            }
        };

        if now >= deadline {
            for &id in &self.streams {
                c.stream_finish(id).map_err(quic_err)?;
            }
            let queued = Report::new(
                self.meter.micros(now),
                &self.offsets[..usize::from(request.streams)],
            );
            ensure!(queued.bytes() > 0, "no application payload queued");
            println!("{:>12}: {}", "queued", Rate(queued.bytes(), queued.secs()));
            self.sender_result = Some(queued);
            return Ok(true);
        }

        // Start from a different stream each time, so the order data is
        // offered in doesn't favour stream 0 in the fairness result.
        let mut progress = false;
        let count = self.streams.len();
        self.next_stream = (self.next_stream + 1) % count;
        for index in (0..count).map(|i| (self.next_stream + i) % count) {
            if Instant::now() >= deadline {
                break;
            }
            let id = self.streams[index];
            let len = c.stream_send_capacity(id).map_err(quic_err)?.min(CHUNK);
            if len == 0 {
                continue;
            }
            let offset = &mut self.offsets[index];
            match c.stream_write(id, self.pattern.slice(index, *offset, len), false) {
                Ok(0) | Err(Error::WouldBlock) => {}
                Ok(written) => {
                    *offset += written as u64;
                    self.meter.add(written, Instant::now(), c.stats());
                    progress = true;
                }
                Err(e) => return Err(quic_err(e)),
            }
        }
        Ok(progress)
    }
}

/// `embedded_quic::Error` is `no_std` and only implements `Debug`.
fn quic_err(e: Error) -> anyhow::Error {
    anyhow!("QUIC: {e:?}")
}

fn check_datagram_size(c: &Conn<'_>, request: Request) -> Result<()> {
    if let Some(size) = request.datagram_size {
        let max = c
            .datagram_max_size()
            .context("peer does not support QUIC datagrams")?;
        ensure!(
            usize::from(size) <= max,
            "datagram size {size} exceeds negotiated maximum {max}"
        );
    }
    Ok(())
}

fn quic_now(origin: Instant) -> QuicInstant {
    QuicInstant::from_micros(origin.elapsed().as_micros() as u64)
}

fn write_control(c: &mut Conn<'_>, msg: &[u8], fin: bool) -> Result<()> {
    let written = c.stream_write(CONTROL, msg, fin).map_err(quic_err)?;
    ensure!(written == msg.len(), "short control write");
    Ok(())
}

/// Reads `id` until it would block, passing each chunk to `on_data`.
/// Returns whether the stream finished.
fn read_stream(
    c: &mut Conn<'_>,
    id: StreamId,
    buf: &mut [u8],
    mut on_data: impl FnMut(&[u8], &Conn<'_>) -> Result<()>,
) -> Result<bool> {
    loop {
        match c.stream_read(id, buf) {
            Ok((len, fin)) => {
                on_data(&buf[..len], c)?;
                if fin {
                    return Ok(true);
                }
            }
            Err(Error::WouldBlock) => return Ok(false),
            Err(e) => return Err(quic_err(e)),
        }
    }
}

/// Moves datagrams between a connected, non-blocking UDP socket and the connection.
struct UdpIo<'s> {
    socket: &'s UdpSocket,
    origin: Instant,
    rx: Vec<u8>,
    tx: [u8; MAX_SEND_DATAGRAM],
    /// A datagram the socket refused. `poll_transmit` has already committed
    /// its packet state, so it must be resent rather than dropped.
    pending: Option<usize>,
    counts: UdpCounts,
}

/// UDP payload bytes moved over the whole connection, handshake included.
/// IP and UDP headers are not counted.
#[derive(Clone, Copy, Debug, Default)]
struct UdpCounts {
    bytes_sent: u64,
    bytes_received: u64,
}

impl UdpIo<'_> {
    fn receive(&mut self, c: &mut Conn<'_>, closing: bool) -> Result<bool> {
        let mut progress = false;
        for _ in 0..UDP_BATCH {
            match self.socket.try_recv(&mut self.rx) {
                Ok(len) => {
                    self.counts.bytes_received += len as u64;
                    c.handle_datagram(quic_now(self.origin), PathId::INITIAL, &mut self.rx[..len]);
                    progress = true;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                // Once we have closed, the peer may already be gone.
                Err(e) if closing && e.kind() == ErrorKind::ConnectionRefused => break,
                Err(e) => return Err(e).context("UDP receive"),
            }
        }
        Ok(progress)
    }

    fn transmit(&mut self, c: &mut Conn<'_>) -> Result<bool> {
        let mut progress = false;
        for _ in 0..UDP_BATCH {
            let Some(len) = self
                .pending
                .take()
                .or_else(|| Some(c.poll_transmit(quic_now(self.origin), &mut self.tx)?.1))
            else {
                break;
            };
            match self.socket.try_send(&self.tx[..len]) {
                Ok(sent) => {
                    ensure!(sent == len, "partial UDP send");
                    self.counts.bytes_sent += len as u64;
                    progress = true;
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    self.pending = Some(len);
                    break;
                }
                Err(e) => return Err(e).context("UDP send"),
            }
        }
        Ok(progress)
    }
}

async fn run(
    c: &mut Conn<'_>,
    socket: &UdpSocket,
    origin: Instant,
    mut session: Session,
    cli: &Cli,
) -> Result<()> {
    let started = Instant::now();
    let interval = Duration::from_millis(cli.interval_ms);
    let mut io = UdpIo {
        socket,
        origin,
        rx: vec![0; MAX_RECV_DATAGRAM],
        tx: [0; MAX_SEND_DATAGRAM],
        pending: None,
        counts: UdpCounts::default(),
    };
    let mut closing = false;

    let completed = 'event_loop: loop {
        if c.is_closed() {
            break closing && session.phase == Phase::Done;
        }
        let seconds = session.request.map_or(0, |r| r.seconds);
        ensure!(
            started.elapsed() < Duration::from_secs(seconds.into()) + WATCHDOG_SLACK,
            "benchmark watchdog expired"
        );

        let mut progress = io.receive(c, closing)?;

        let now = quic_now(origin);
        if c.poll_timeout().is_some_and(|t| t <= now) {
            c.handle_timeout(now);
            progress = true;
        }

        while let Some(event) = c.poll_event() {
            progress = true;
            match event {
                Event::Connected => {
                    println!(
                        "Handshake established after {:.3} ms",
                        origin.elapsed().as_secs_f64() * 1000.0
                    );
                    if let Some(pin) = c.peer_spki_sha256() {
                        println!("Peer SPKI SHA-256: {}", hex::encode(pin));
                    }
                    if session.client {
                        let request = session.request.context("missing request")?;
                        check_datagram_size(c, request)?;
                        let id = c.open_bidi().map_err(quic_err)?;
                        ensure!(id == CONTROL, "unexpected control stream id");
                        write_control(c, &request.encode(), false)?;
                    }
                }
                Event::StreamReadable(id) if !closing => session.on_readable(c, id)?,
                Event::DatagramReceived if !closing => session.on_datagrams(c)?,
                Event::StreamFinished(CONTROL) => session.control_fin_acked = true,
                Event::StreamReset { id, code } | Event::StopSending { id, code } => {
                    bail!("stream {id:?} aborted ({code})")
                }
                Event::Closed(CloseReason::Local { code: 0 }) if closing => {}
                Event::Closed(CloseReason::Peer { app: true, code: 0 })
                    if session.phase == Phase::Done =>
                {
                    break 'event_loop true;
                }
                Event::Closed(reason) => {
                    bail!("connection closed before successful completion: {reason:?}")
                }
                _ => {}
            }
        }

        if !closing && c.is_established() {
            progress |= session.produce(c)?;
            if session.sender_result.is_none() && session.receiver_result.is_none() {
                let label = if session.is_sender() {
                    "queued"
                } else {
                    "received"
                };
                session
                    .meter
                    .interval(Instant::now(), interval, label, c.stats());
            }
            // The client ends the test. As sender it first waits for its ACK
            // to be acknowledged, so the server is done before the close.
            if session.client
                && session.phase == Phase::Done
                && (!session.is_sender() || session.control_fin_acked)
            {
                c.close(quic_now(origin), 0, "benchmark complete");
                closing = true;
                progress = true;
            }
        }

        progress |= io.transmit(c)?;

        if !progress {
            // Wake for the next QUIC timer, the send deadline or the next
            // report line, whichever comes first.
            let now = Instant::now();
            let reporting = session.sender_result.is_none() && session.receiver_result.is_none();
            let mut wake = match session.meter.last {
                Some(last) if reporting => last + interval,
                _ => now + interval,
            };
            if let Some(timeout) = c.poll_timeout() {
                wake = wake.min(now + Duration::from_micros(timeout.since(quic_now(origin))));
            }
            if let Some(deadline) = session.deadline.filter(|_| session.sender_result.is_none()) {
                wake = wake.min(deadline);
            }
            if let Some(drain) = session.datagram_drain {
                wake = wake.min(drain);
            }
            if wake.saturating_duration_since(now) < MIN_SLEEP {
                std::hint::spin_loop();
                continue;
            }
            tokio::select! {
                ready = io.socket.readable() => ready?,
                ready = io.socket.writable(), if io.pending.is_some() => ready?,
                () = tokio::time::sleep_until(wake.into()) => {}
            }
        }
    };

    ensure!(
        completed,
        "connection ended without completed test: {:?}",
        c.close_reason()
    );
    let stats = c.stats();
    let report = session
        .receiver_result
        .context("completed test without a receiver report")?;
    let window = session
        .window
        .context("completed test without a data window")?;
    if let (Some(size), Some(end)) = (
        session.request.and_then(|r| r.datagram_size),
        session.datagram_end,
    ) {
        let received = report.bytes() / datagram::payload_size(size) as u64;
        let lost = end.count - received;
        println!(
            "{:>12}: {received} / {} received; {lost} lost ({:.3} %)",
            "datagrams",
            end.count,
            100.0 * lost as f64 / end.count as f64
        );
        println!(
            "{:>12}: sent={} received={} queue_drops={}",
            "local dgrams", stats.datagrams_sent, stats.datagrams_received, stats.datagrams_dropped
        );
    }
    print_efficiency(
        report.bytes(),
        session.is_sender(),
        io.counts,
        stats,
        window,
    );
    println!(
        "QUIC local: srtt={:.3} ms min_rtt={:.3} ms cwnd={} B in_flight={} B sent={} received={} lost={} drops={} key_updates={} recovery_exhaustions={}",
        stats.smoothed_rtt_us as f64 / 1000.0,
        stats.min_rtt_us as f64 / 1000.0,
        stats.cwnd,
        stats.bytes_in_flight,
        stats.packets_sent,
        stats.packets_received,
        stats.packets_lost,
        stats.dropped.total(),
        stats.key_updates,
        stats.recovery_capacity_exhaustions
    );
    Ok(())
}

fn bind_socket(addr: SocketAddr, buffer_size: usize) -> Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_recv_buffer_size(buffer_size)?;
    socket.set_send_buffer_size(buffer_size)?;
    println!(
        "UDP buffers: receive={} B send={} B (OS-reported)",
        socket.recv_buffer_size()?,
        socket.send_buffer_size()?
    );
    socket.bind(&addr.into())?;
    socket.set_nonblocking(true)?;
    Ok(UdpSocket::from_std(socket.into())?)
}

fn config<'a>(client: bool, congestion: Cc) -> Config<'a> {
    let mut cfg = Config::new(ALPN);
    // Only the client opens the control stream.
    cfg.max_remote_bidi_streams = if client { 0 } else { 1 };
    cfg.max_remote_uni_streams = MAX_STREAMS.into();
    cfg.allow_active_migration = false;
    cfg.congestion_control = match congestion {
        Cc::NewReno => CongestionControl::NewReno,
        Cc::Cubic => CongestionControl::Cubic,
    };
    cfg
}

async fn server(cli: &Cli, bind: SocketAddr) -> Result<()> {
    let socket = bind_socket(bind, cli.socket_buffer)?;
    server_on_socket(cli, socket).await
}

async fn server_on_socket(cli: &Cli, socket: UdpSocket) -> Result<()> {
    // Retry the (negligible) chance of a scalar outside 1..n.
    let identity = loop {
        let mut secret = [0; 48];
        SysRng.try_fill_bytes(&mut secret).context("OS RNG")?;
        if let Some(identity) = Identity::from_p384_secret(&secret) {
            break identity;
        }
    };
    let mut cfg = config(false, cli.congestion);
    cfg.identity = Some(&identity);
    println!("Listening on {} (one session)", socket.local_addr()?);
    println!("Server pin: {}", hex::encode(identity.spki_sha256()));

    // Stay unconnected until a valid Initial has been accepted, then lock the
    // socket to that peer. No Retry, Endpoint or concurrent clients here.
    let mut c = Conn::new_boxed();
    let mut buf = vec![0; MAX_RECV_DATAGRAM];
    let origin = loop {
        let (len, peer) = socket.recv_from(&mut buf).await?;
        let origin = Instant::now();
        let rng = |b: &mut [u8]| SysRng.try_fill_bytes(b);
        match c.accept(&cfg, quic_now(origin), &mut buf[..len], None, rng) {
            Ok(()) => {
                socket.connect(peer).await?;
                println!("Client: {peer}");
                break origin;
            }
            Err(Error::InvalidState) => continue,
            Err(e) => return Err(quic_err(e)),
        }
    };
    run(&mut c, &socket, origin, Session::new(false, None), cli).await
}

async fn client(
    cli: &Cli,
    server: SocketAddr,
    pin: Option<[u8; 32]>,
    request: Request,
) -> Result<()> {
    let pins = pin.map(|pin| [pin]);
    let mut cfg = config(true, cli.congestion);
    cfg.peer_auth = match &pins {
        Some(pins) => PeerAuth::Pinned(pins),
        None => {
            eprintln!("WARNING: accepting any server identity (lab only)");
            PeerAuth::InsecureAcceptAnyServer
        }
    };
    let unspecified: IpAddr = if server.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    let socket = bind_socket(SocketAddr::new(unspecified, 0), cli.socket_buffer)?;
    socket.connect(server).await?;
    println!("Connecting to {server} from {}", socket.local_addr()?);

    let origin = Instant::now();
    let mut c = Conn::new_boxed();
    c.connect(&cfg, quic_now(origin), |b: &mut [u8]| {
        SysRng.try_fill_bytes(b)
    })
    .map_err(quic_err)?;
    run(
        &mut c,
        &socket,
        origin,
        Session::new(true, Some(request)),
        cli,
    )
    .await
}

// One thread owns the socket and the sans-I/O connection.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    println!(
        "embedded-quic perf | {:?} | S={SLOTS} B={WINDOW} P={PACKETS} D={DATAGRAM_BUFFER}",
        cli.congestion
    );
    match cli.command {
        Command::Server { bind } => server(&cli, bind).await,
        // clap requires --insecure whenever --pin is missing.
        Command::Client {
            server,
            pin,
            insecure: _,
            time,
            parallel,
            reverse,
            datagram,
            datagram_size,
        } => {
            ensure!(
                !datagram || parallel == 1,
                "datagram mode does not support parallel streams"
            );
            let request = Request {
                seconds: time,
                streams: parallel,
                reverse,
                datagram_size: datagram
                    .then_some(datagram_size.unwrap_or(crate::datagram::DEFAULT_SIZE)),
            };
            client(&cli, server, pin, request).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod vectors {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/protocol_v1.rs"
        ));
    }

    #[test]
    fn datagram_request_matches_shared_vector() {
        let request = Request {
            seconds: 30,
            streams: 1,
            reverse: true,
            datagram_size: Some(1100),
        };
        assert_eq!(request.encode(), vectors::DATAGRAM_REQUEST);
        assert_eq!(
            Request::decode(&vectors::DATAGRAM_REQUEST).unwrap(),
            request
        );
        let mut bad = request.encode();
        bad[5] = 2;
        assert!(Request::decode(&bad).is_err());
        bad = request.encode();
        bad[6..8].copy_from_slice(&8u16.to_be_bytes());
        assert!(Request::decode(&bad).is_err());
        bad[6..8].copy_from_slice(&1151u16.to_be_bytes());
        assert!(Request::decode(&bad).is_err());
    }

    #[test]
    fn protocol_v1_matches_shared_vectors() {
        assert_eq!(ALPN, &[vectors::ALPN]);
        assert_eq!(READY, vectors::READY);
        assert_eq!(ACK, vectors::ACK);
        let request = Request {
            seconds: 30,
            streams: 4,
            reverse: true,
            datagram_size: None,
        };
        assert_eq!(request.encode(), vectors::REQUEST);
        assert_eq!(Request::decode(&vectors::REQUEST).unwrap(), request);
        let report = Report::new(1_000_000, &[1024, 2048]);
        assert_eq!(report.encode().as_slice(), &vectors::REPORT[..]);
        assert_eq!(Report::decode(&vectors::REPORT, 2).unwrap(), report);
        let pattern = Pattern::new();
        for (stream, offset, bytes) in vectors::PAYLOAD {
            assert_eq!(pattern.slice(stream, offset, bytes.len()), &bytes[..]);
        }
    }

    fn loopback(request: Request) {
        // The production event loop spins through sub-ms pacing waits, so use
        // separate runtimes/threads just as separate host processes would.
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let addr = socket.local_addr().unwrap();
        let server_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let cli = Cli::parse_from(["perf", "server"]);
                let socket = UdpSocket::from_std(socket).unwrap();
                server_on_socket(&cli, socket).await.unwrap();
            });
        });
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let cli = Cli::parse_from(["perf", "server"]);
            client(&cli, addr, None, request).await.unwrap();
        });
        server_thread.join().unwrap();
    }

    #[test]
    fn datagram_loopback_forward() {
        loopback(Request {
            seconds: 1,
            streams: 1,
            reverse: false,
            datagram_size: Some(datagram::DEFAULT_SIZE),
        });
    }

    #[test]
    fn datagram_loopback_reverse() {
        loopback(Request {
            seconds: 1,
            streams: 1,
            reverse: true,
            datagram_size: Some(256),
        });
    }

    #[test]
    fn stream_loopback_regression() {
        loopback(Request {
            seconds: 1,
            streams: 2,
            reverse: false,
            datagram_size: None,
        });
    }

    #[test]
    fn datagram_cli_options() {
        assert!(
            Cli::try_parse_from([
                "perf",
                "client",
                "127.0.0.1:5201",
                "--insecure",
                "-u",
                "--datagram-size",
                "1150"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "perf",
                "client",
                "127.0.0.1:5201",
                "--insecure",
                "--datagram-size",
                "100"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "perf",
                "client",
                "127.0.0.1:5201",
                "--insecure",
                "-u",
                "--datagram-size",
                "8"
            ])
            .is_err()
        );
    }

    /// Byte `offset` of `stream`, computed directly rather than by slicing.
    fn byte(pattern: &Pattern, stream: usize, offset: u64) -> u8 {
        pattern.0[(offset as usize + stream * PATTERN_STREAM_SKEW) % PATTERN_PERIOD]
    }

    #[test]
    fn pattern_slices_are_continuous_across_the_period() {
        let p = Pattern::new();
        for stream in 0..usize::from(MAX_STREAMS) {
            let offset = PATTERN_PERIOD as u64 * 3 - 100;
            let slice = p.slice(stream, offset, CHUNK);
            for (i, &b) in slice.iter().enumerate() {
                assert_eq!(b, byte(&p, stream, offset + i as u64));
            }
        }
    }

    #[test]
    fn pattern_check_catches_shifts_and_wrong_streams() {
        let p = Pattern::new();
        let data = p.slice(1, 10_000, 1200).to_vec();
        p.check(1, 10_000, &data).unwrap();
        for shift in [1, 1200, 4096, 65_536] {
            assert!(p.check(1, 10_000 + shift, &data).is_err(), "shift {shift}");
        }
        assert!(p.check(0, 10_000, &data).is_err());
        assert!(p.check(2, 10_000, &data).is_err());
        let mut corrupt = data.clone();
        corrupt[700] ^= 1;
        let err = p.check(1, 10_000, &corrupt).unwrap_err().to_string();
        assert!(err.contains("offset 10700"), "{err}");
    }

    #[test]
    fn report_round_trips() {
        let report = Report::new(1_234_567, &[1, 2, u64::MAX / 8]);
        let encoded = report.encode();
        assert_eq!(encoded.len(), REPORT_HEADER_LEN + 3 * 8);
        assert_eq!(Report::decode(&encoded, 3).unwrap(), report);
        assert!(Report::decode(&encoded, 2).is_err());
        assert!(Report::decode(&encoded[..encoded.len() - 1], 3).is_err());
    }

    #[test]
    fn jain_index_bounds() {
        assert!((jain_index(&[5, 5, 5, 5]) - 1.0).abs() < 1e-12);
        assert!((jain_index(&[8, 0, 0, 0]) - 0.25).abs() < 1e-12);
        assert!((jain_index(&[3, 1]) - 0.8).abs() < 1e-12);
    }
}
