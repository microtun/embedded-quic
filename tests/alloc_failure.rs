//! Allocator exhaustion with the `alloc` backend. The library must fail
//! softly (drop a datagram, refuse an operation, or defer work) and never
//! abort through an infallible allocation.
//!
//! Dependency crates (`ml-kem`, `ml-dsa`) still allocate infallibly during
//! the handshake, so failures are only injected around library code that
//! does not call into them.
#![cfg(feature = "alloc")]

mod common;
use common::*;
use embedded_quic::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ptr::null_mut;

/// Fails allocations on the current thread while armed. The switch is
/// thread-local, so the test harness and other tests are unaffected.
struct FailingAlloc;

thread_local! {
    /// 0: never fail; n: fail every nth allocation on this thread.
    static FAIL_EVERY: Cell<u64> = const { Cell::new(0) };
    static SEEN: Cell<u64> = const { Cell::new(0) };
    static FAILED: Cell<u64> = const { Cell::new(0) };
}

fn should_fail() -> bool {
    let every = FAIL_EVERY.try_with(Cell::get).unwrap_or(0);
    if every == 0 {
        return false;
    }
    let seen = SEEN.try_with(|s| {
        s.set(s.get() + 1);
        s.get()
    });
    let fail = seen.is_ok_and(|n| n.is_multiple_of(every));
    if fail {
        let _ = FAILED.try_with(|f| f.set(f.get() + 1));
    }
    fail
}

// SAFETY: forwards to `System`, or returns null, which `GlobalAlloc` permits
// to signal allocation failure.
unsafe impl GlobalAlloc for FailingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if should_fail() {
            return null_mut();
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if should_fail() {
            return null_mut();
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: FailingAlloc = FailingAlloc;

/// Run `f` with every `every`th allocation on this thread failing. Returns
/// `f`'s result and the number of failed allocations. `f` must not allocate
/// itself, other than through the library under test.
fn failing<R>(every: u64, f: impl FnOnce() -> R) -> (R, u64) {
    SEEN.with(|s| s.set(0));
    FAILED.with(|s| s.set(0));
    FAIL_EVERY.with(|s| s.set(every));
    let r = f();
    FAIL_EVERY.with(|s| s.set(0));
    (r, FAILED.with(Cell::get))
}

fn configs() -> (&'static Config<'static>, &'static Config<'static>) {
    let sid = identity();
    let alpn: &'static [&'static [u8]] = leak([b"test".as_slice()]);
    let mut c = Config::new(alpn);
    c.peer_auth = PeerAuth::Pinned(leak([sid.spki_sha256()]));
    let mut s = Config::new(alpn);
    s.identity = Some(sid);
    (leak(c), leak(s))
}

#[test]
fn endpoint_drops_initial_when_no_slot_can_be_allocated() {
    let (cc, sc) = configs();
    let mut client = Box::new(Connection::<1, 2048>::new());
    client.connect(cc, Instant(0), rng).unwrap();
    let mut first = [0u8; 1500];
    let n = client.poll_transmit(Instant(0), &mut first).unwrap();
    let mut ep = Endpoint::<u8, _, 1, 2048>::new(sc, HeapStore::<u8, 1, 2048>::new(1));
    let mut reply = [0u8; 128];
    let mut d = first;
    let (outcome, failed) = failing(1, || {
        ep.handle_datagram(Instant(0), 1, &mut d[..n], &mut reply, |b: &mut [u8]| {
            b.fill(8)
        })
    });
    assert_eq!(outcome, Handled::Dropped);
    assert!(failed > 0);
    assert_eq!(ep.handles().count(), 0);
    let mut d = first;
    assert!(matches!(
        ep.handle_datagram(Instant(0), 1, &mut d[..n], &mut reply, rng),
        Handled::Accepted(_)
    ));
}

#[test]
fn endpoint_drops_initial_when_freed_slot_cannot_be_reallocated() {
    let (cc, sc) = configs();
    let mut client = Box::new(Connection::<1, 2048>::new());
    client.connect(cc, Instant(0), rng).unwrap();
    let mut first = [0u8; 1500];
    let n = client.poll_transmit(Instant(0), &mut first).unwrap();
    let mut ep = Endpoint::<u8, _, 1, 2048>::new(sc, HeapStore::<u8, 1, 2048>::new(1));
    let mut reply = [0u8; 128];
    // An Initial that fails authentication takes a slot and gives it back,
    // so the slot table keeps its capacity but holds no slot.
    let mut bad = first;
    bad[n / 2] ^= 1;
    assert_eq!(
        ep.handle_datagram(Instant(0), 1, &mut bad[..n], &mut reply, rng),
        Handled::Dropped
    );
    assert_eq!(ep.drops().accept_failed, 1);
    assert_eq!(ep.handles().count(), 0);
    // Only the slot itself must be allocated now, and that fails.
    let mut d = first;
    let (outcome, failed) = failing(1, || {
        ep.handle_datagram(Instant(0), 1, &mut d[..n], &mut reply, |b: &mut [u8]| {
            b.fill(8)
        })
    });
    assert_eq!(outcome, Handled::Dropped);
    assert!(failed > 0);
    assert_eq!(ep.drops().admission_refused, 1);
    assert_eq!(ep.handles().count(), 0);
    // With the allocator back, the same Initial is accepted.
    let mut d = first;
    assert!(matches!(
        ep.handle_datagram(Instant(0), 1, &mut d[..n], &mut reply, rng),
        Handled::Accepted(_)
    ));
    assert_eq!(ep.handles().count(), 1);
}

#[test]
fn connect_reports_allocation_failure() {
    let (cc, _) = configs();
    let mut client = Box::new(Connection::<1, 2048>::new());
    let (r, failed) = failing(1, || {
        client.connect(cc, Instant(0), |b: &mut [u8]| b.fill(7))
    });
    assert_eq!(r, Err(Error::WouldBlock));
    assert!(failed > 0);
    assert!(client.is_closed());
    let mut out = [0u8; 1500];
    assert!(client.poll_transmit(Instant(0), &mut out).is_none());
    // The same connection can start over once memory is available.
    client.connect(cc, Instant(0), rng).unwrap();
    assert!(client.poll_transmit(Instant(0), &mut out).is_some());
}

/// One round of the armed phase. Uses only stack buffers and preallocated
/// vectors, so every allocation comes from the library.
fn armed_round(
    p: &mut Pair,
    id: StreamId,
    data: &[u8],
    sent: &mut usize,
    got: &mut Vec<u8>,
    server_stream: &mut Option<StreamId>,
) {
    if *sent < data.len()
        && let Ok(n) = p.client.stream_write(id, &data[*sent..], true)
    {
        *sent += n;
    }
    let mut dg = [0u8; 1500];
    while let Some(n) = p.client.poll_transmit(p.now, &mut dg) {
        p.server.handle_datagram(p.now, &mut dg[..n]);
    }
    while let Some(n) = p.server.poll_transmit(p.now, &mut dg) {
        p.client.handle_datagram(p.now, &mut dg[..n]);
    }
    while let Some(e) = p.server.poll_event() {
        if let Event::StreamOpened(s) = e {
            *server_stream = Some(s);
        }
    }
    while p.client.poll_event().is_some() {}
    if let Some(s) = *server_stream {
        let mut b = [0u8; 1500];
        // `got` has capacity for all of `data`: this never reallocates.
        while let Ok((n, _)) = p.server.stream_read(s, &mut b)
            && n > 0
        {
            got.extend_from_slice(&b[..n]);
        }
    }
    p.now = p.now.add_us(1000);
    p.client.handle_timeout(p.now);
    p.server.handle_timeout(p.now);
}

#[test]
fn transfer_survives_intermittent_allocation_failure() {
    let (cc, sc) = configs();
    let mut p = Pair::new(cc, sc);
    p.run_until(5000, |p| {
        p.client.is_handshake_confirmed() && p.server.is_handshake_confirmed()
    });
    while p.client.poll_event().is_some() {}
    while p.server.poll_event().is_some() {}
    let id = p.client.open_bidi().unwrap();
    let data: Vec<u8> = (0..4_000_000).map(|i| (i * 7 % 251) as u8).collect();
    let mut got = Vec::with_capacity(data.len());
    let mut sent = 0;
    let mut server_stream = None;

    // Phases: occasional failures, total exhaustion, then frequent failures.
    let mut total_failed = 0;
    for (every, rounds) in [(5, 300), (1, 300), (2, 300)] {
        let ((), failed) = failing(every, || {
            for _ in 0..rounds {
                armed_round(&mut p, id, &data, &mut sent, &mut got, &mut server_stream);
            }
        });
        total_failed += failed;
        assert!(
            !p.client.is_closed() && !p.server.is_closed(),
            "connection closed under allocation failure (every {every}): client={:?} server={:?}",
            p.client.close_reason(),
            p.server.close_reason()
        );
    }
    assert!(total_failed > 0, "no allocation failure was injected");
    assert!(
        got.len() < data.len(),
        "transfer finished while failures were injected"
    );
    eprintln!(
        "{total_failed} failed allocations; {} of {} bytes delivered while failing",
        got.len(),
        data.len()
    );

    // Memory is back: the transfer completes with intact data.
    p.run_until(120_000, |p| {
        armed_round(p, id, &data, &mut sent, &mut got, &mut server_stream);
        got.len() == data.len()
    });
    assert_eq!(got, data);
}
