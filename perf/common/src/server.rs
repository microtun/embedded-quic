//! The benchmark server: accepts one client at a time and drives the
//! sans-I/O connection and session over an embassy-net UDP socket.

use core::task::{Context, Poll, Waker};

use defmt::{error, info, warn};
use embassy_futures::select::{Either, select};
use embassy_futures::yield_now;
use embassy_net::IpEndpoint;
use embassy_net::udp::{RecvError, UdpSocket};
use embassy_time::{Instant, Timer};
use embedded_quic::{
    CloseReason, Config, Connection, Error as QuicError, Event, Instant as QuicInstant, PathId,
};

use crate::config::DATAGRAM;
use crate::report;
use crate::session::{Notice, PerfError, Phase, Session};

/// Datagrams received or sent per loop iteration, so a busy socket cannot
/// starve stream reads, timers or the network task.
const UDP_BATCH: usize = 16;
/// How long a closing connection may take to drain before it is dropped.
const DRAIN_US: u64 = 3_000_000;

/// What the server needs from the board it runs on.
pub trait Board {
    /// Fills `bytes` from the hardware entropy source.
    fn fill_random(&mut self, bytes: &mut [u8]);
    /// Logs how much of its memory the firmware is using.
    fn report_memory(&self);
}

fn now_us() -> u64 {
    Instant::now().as_micros()
}

fn quic(us: u64) -> QuicInstant {
    QuicInstant::from_micros(us)
}

/// UDP payload bytes moved over the whole connection, handshake included.
#[derive(Default)]
struct UdpCounts {
    sent: u64,
    received: u64,
}

pub struct Server<B, const SLOTS: usize, const WINDOW: usize, const PACKETS: usize, const D: usize> {
    pub board: B,
    pub socket: UdpSocket<'static>,
    pub conn: &'static mut Connection<'static, SLOTS, WINDOW, PACKETS, D>,
    pub config: &'static Config<'static>,
    pub session: Session<'static>,
    /// Time between progress lines.
    pub interval_us: u64,
    pub rx: [u8; DATAGRAM],
    pub tx: [u8; DATAGRAM],
}

impl<B: Board, const SLOTS: usize, const WINDOW: usize, const PACKETS: usize, const D: usize>
    Server<B, SLOTS, WINDOW, PACKETS, D>
{
    /// Serves clients forever. Embassy tasks can't be generic, so each
    /// firmware wraps this in a task of its own. It borrows the server because
    /// a future that took it by value would reserve room for it twice.
    pub async fn run(&mut self) -> ! {
        loop {
            self.serve_one().await;
        }
    }

    /// Waits for a client, runs its benchmark and lets the connection close.
    async fn serve_one(&mut self) {
        let mut counts = UdpCounts::default();
        let (peer, started) = self.accept(&mut counts).await;
        self.session.reset();
        let result = self.drive(peer, started, &mut counts).await;
        let stats = self.conn.stats();
        match result {
            Ok(()) => self.summary(&counts),
            Err(e) => {
                error!("test with {} failed: {}", peer, e);
                // Close only if nothing has ended the connection yet: one the
                // peer closed is draining and must not send again.
                if self.conn.close_reason().is_none() {
                    let (code, reason) = e.close_code();
                    self.conn.close(quic(now_us()), code, reason);
                }
                report::quic_stats(&stats);
            }
        }
        self.drain(peer).await;
        self.board.report_memory();
        info!("ready for the next client");
    }

    /// Feeds datagrams to `accept` until one starts a connection.
    async fn accept(&mut self, counts: &mut UdpCounts) -> (IpEndpoint, u64) {
        loop {
            let (len, meta) = match self.socket.recv_from(&mut self.rx).await {
                Ok(r) => r,
                Err(RecvError::Truncated) => continue,
            };
            let started = now_us();
            let board = &mut self.board;
            // The server's whole first flight, signature included, is
            // computed in here; no other Embassy task runs meanwhile.
            match self.conn.accept(
                self.config,
                quic(started),
                &mut self.rx[..len],
                None,
                |b: &mut [u8]| board.fill_random(b),
            ) {
                Ok(()) => {
                    counts.received += len as u64;
                    info!(
                        "client {}: first flight built in {} ms",
                        meta.endpoint,
                        report::millis(now_us() - started)
                    );
                    return (meta.endpoint, started);
                }
                // Not a client Initial: a straggler from an earlier test.
                Err(QuicError::InvalidState) => {}
                // With alloc, accept can fail before starting a handshake
                // if the shared heap cannot supply the connection buffers.
                Err(QuicError::WouldBlock) => {
                    warn!("connection buffers unavailable; check heap headroom");
                    self.board.report_memory();
                }
                Err(e) => warn!("rejected datagram from {}: {}", meta.endpoint, e),
            }
        }
    }

    /// The event loop for one test. Returns once the client has closed the
    /// connection after a complete exchange.
    async fn drive(
        &mut self,
        peer: IpEndpoint,
        started: u64,
        counts: &mut UdpCounts,
    ) -> Result<(), PerfError> {
        // A datagram `poll_transmit` produced that the socket had no room
        // for. Its packet state is committed, so it must be sent, not dropped.
        let mut pending: Option<usize> = None;
        let mut ignored_others = false;
        loop {
            if self.conn.is_closed() {
                return Err(PerfError::Closed(
                    self.conn.close_reason().unwrap_or(CloseReason::IdleTimeout),
                ));
            }
            let watchdog = self.session.watchdog(started);
            if now_us() > watchdog {
                return Err(PerfError::Watchdog);
            }
            let mut progress = false;

            for _ in 0..UDP_BATCH {
                match try_recv(&self.socket, &mut self.rx) {
                    Some(Ok((len, meta))) if meta.endpoint == peer => {
                        counts.received += len as u64;
                        self.conn.handle_datagram(
                            quic(now_us()),
                            PathId::INITIAL,
                            &mut self.rx[..len],
                        );
                        if self.session.request().is_some_and(|r| r.datagram_size.is_some() && !r.reverse)
                            && self.conn.datagram_recv_len().is_some()
                        {
                            self.session.on_datagrams(self.conn, now_us())?;
                        }
                        progress = true;
                    }
                    Some(Ok((_, meta))) => {
                        if !ignored_others {
                            warn!("busy with {}; ignoring {}", peer, meta.endpoint);
                            ignored_others = true;
                        }
                    }
                    Some(Err(RecvError::Truncated)) => {}
                    None => break,
                }
            }

            let now = now_us();
            if self
                .conn
                .poll_timeout()
                .is_some_and(|t| t.as_micros() <= now)
            {
                self.conn.handle_timeout(quic(now));
                progress = true;
            }

            while let Some(event) = self.conn.poll_event() {
                progress = true;
                match event {
                    Event::Connected => {
                        info!(
                            "handshake established after {} ms",
                            report::millis(now_us() - started)
                        );
                        self.board.report_memory();
                    }
                    Event::StreamReadable(id) => {
                        let notice = self.session.on_readable(self.conn, id, now_us())?;
                        self.notice(notice);
                    }
                    Event::DatagramReceived => self.session.on_datagrams(self.conn, now_us())?,
                    Event::StreamReset { id, code } | Event::StopSending { id, code } => {
                        return Err(PerfError::Aborted { stream: id.0, code });
                    }
                    Event::Closed(CloseReason::Peer { app: true, code: 0 })
                        if self.session.phase() == Phase::Done =>
                    {
                        return Ok(());
                    }
                    Event::Closed(reason) => return Err(PerfError::Closed(reason)),
                    _ => {}
                }
            }

            if self.conn.is_established() {
                let (wrote, notice) = self.session.produce(self.conn, now_us())?;
                progress |= wrote;
                self.notice(notice);
                if self.session.reporting() {
                    let stats = self.conn.stats();
                    if let Some(line) =
                        self.session
                            .interval(now_us(), self.interval_us, stats.packets_lost)
                    {
                        let label = if self.session.is_sender() {
                            "  queued"
                        } else {
                            "received"
                        };
                        report::interval(label, &line, &stats);
                    }
                }
            }

            for _ in 0..UDP_BATCH {
                let len = match pending.take() {
                    Some(len) => len,
                    None => match self.conn.poll_transmit(quic(now_us()), &mut self.tx) {
                        Some((_, len)) => len,
                        None => break,
                    },
                };
                match try_send(&self.socket, &self.tx[..len], peer) {
                    Some(Ok(())) => {
                        counts.sent += len as u64;
                        progress = true;
                    }
                    Some(Err(_)) => return Err(PerfError::Network),
                    None => {
                        pending = Some(len);
                        break;
                    }
                }
            }

            if progress {
                // Let the network task move what was queued.
                yield_now().await;
                continue;
            }

            // Sleep until a datagram arrives, the socket has room for the
            // pending one, or the next QUIC timer, send deadline, report
            // line or watchdog is due.
            let now = now_us();
            let mut wake = now + self.interval_us;
            for t in [
                self.conn.poll_timeout().map(|t| t.as_micros()),
                self.session.send_deadline(),
                self.session.drain_deadline(),
                self.session.next_interval(self.interval_us),
                Some(watchdog),
            ]
            .into_iter()
            .flatten()
            {
                wake = wake.min(t);
            }
            let timer = Timer::at(Instant::from_micros(wake));
            match pending {
                Some(len) => {
                    let send = self.socket.send_to(&self.tx[..len], peer);
                    match select(select(self.socket.wait_recv_ready(), timer), send).await {
                        Either::Second(Ok(())) => {
                            counts.sent += len as u64;
                            pending = None;
                        }
                        Either::Second(Err(_)) => return Err(PerfError::Network),
                        Either::First(_) => {}
                    }
                }
                None => {
                    select(self.socket.wait_recv_ready(), timer).await;
                }
            }
        }
    }

    fn notice(&self, notice: Option<Notice>) {
        match notice {
            Some(Notice::Started(r)) if r.datagram_size.is_some() => info!(
                "{=str} | datagrams ({} B) | {} s | local {=str}",
                if r.reverse { "reverse (server -> client)" } else { "forward (client -> server)" },
                r.datagram_size.unwrap_or_default(),
                r.seconds,
                if r.reverse { "sender" } else { "receiver" }
            ),
            Some(Notice::Started(r)) => info!(
                "{=str} | {} stream(s) | {} s | local {=str}",
                if r.reverse {
                    "reverse (server -> client)"
                } else {
                    "forward (client -> server)"
                },
                r.streams,
                r.seconds,
                if r.reverse { "sender" } else { "receiver" }
            ),
            Some(Notice::Queued(q)) => report::rate("queued", q.bytes(), q.micros),
            Some(Notice::Received(r)) => report::receiver(&r),
            None => {}
        }
    }

    fn summary(&self, counts: &UdpCounts) {
        let stats = self.conn.stats();
        if let Some((sent, received)) = self.session.datagram_counts() {
            report::datagrams(sent, received, &stats);
        }
        if let Some((result, window)) = self.session.result() {
            report::efficiency(
                result.bytes(),
                self.session.is_sender(),
                counts.sent,
                counts.received,
                &stats,
                &window,
            );
        }
        report::quic_stats(&stats);
    }

    /// Keeps a closing or draining connection serviced until it is closed,
    /// so it can answer the peer, then lets it go.
    async fn drain(&mut self, peer: IpEndpoint) {
        let until = now_us() + DRAIN_US;
        while !self.conn.is_closed() && now_us() < until {
            while let Some(Ok((len, meta))) = try_recv(&self.socket, &mut self.rx) {
                if meta.endpoint == peer {
                    self.conn
                        .handle_datagram(quic(now_us()), PathId::INITIAL, &mut self.rx[..len]);
                }
            }
            let now = now_us();
            if self
                .conn
                .poll_timeout()
                .is_some_and(|t| t.as_micros() <= now)
            {
                self.conn.handle_timeout(quic(now));
            }
            while self.conn.poll_event().is_some() {}
            while let Some((_, len)) = self.conn.poll_transmit(quic(now_us()), &mut self.tx) {
                // Best effort: a lost close is covered by the peer's timeout.
                let _ = try_send(&self.socket, &self.tx[..len], peer);
            }
            let wake = self
                .conn
                .poll_timeout()
                .map_or(until, |t| t.as_micros().min(until));
            select(
                self.socket.wait_recv_ready(),
                Timer::at(Instant::from_micros(wake)),
            )
            .await;
        }
        if !self.conn.is_closed() {
            warn!("connection did not finish closing; dropping it");
        }
        // Discard anything left over from this client.
        while try_recv(&self.socket, &mut self.rx).is_some() {}
    }
}

/// Receives a datagram if one is queued, without waiting.
fn try_recv(
    socket: &UdpSocket<'_>,
    buf: &mut [u8],
) -> Option<Result<(usize, embassy_net::udp::UdpMetadata), RecvError>> {
    // The no-op waker is fine: before sleeping, the loop always waits on
    // `wait_recv_ready`, which registers the task's real waker.
    match socket.poll_recv_from(buf, &mut Context::from_waker(Waker::noop())) {
        Poll::Ready(r) => Some(r),
        Poll::Pending => None,
    }
}

/// Queues a datagram if the socket has room, without waiting.
fn try_send(
    socket: &UdpSocket<'_>,
    buf: &[u8],
    peer: IpEndpoint,
) -> Option<Result<(), embassy_net::udp::SendError>> {
    match socket.poll_send_to(buf, peer, &mut Context::from_waker(Waker::noop())) {
        Poll::Ready(r) => Some(r),
        Poll::Pending => None,
    }
}
