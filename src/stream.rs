//! Fixed-capacity stream buffers.
//!
//! Byte-level bookkeeping (acknowledged, lost and received data) is kept as
//! bounded sets of ranges rather than bitmaps, so a buffer's metadata does
//! not grow with its capacity. When a set is full, each buffer degrades
//! safely: senders over-approximate loss (a spurious retransmission), and
//! receivers refuse a frame so that its packet is dropped unacknowledged and
//! retransmitted by the peer.

use crate::collections::FixedArray;
use crate::ranges::RangeSet;

/// Disjoint byte ranges each buffer can track (acknowledged, lost, or
/// received islands). Chunks that extend an existing range always fit.
pub(crate) const RANGES: usize = 8;

fn ring_write<const N: usize>(data: &mut [u8], offset: u64, src: &[u8]) {
    if src.is_empty() {
        return;
    }
    debug_assert_eq!(data.len(), N);
    let at = (offset % N as u64) as usize;
    let first = src.len().min(N - at);
    data[at..at + first].copy_from_slice(&src[..first]);
    data[..src.len() - first].copy_from_slice(&src[first..]);
}
fn ring_read<const N: usize>(data: &[u8], offset: u64, out: &mut [u8]) {
    if out.is_empty() {
        return;
    }
    debug_assert_eq!(data.len(), N);
    let at = (offset % N as u64) as usize;
    let first = out.len().min(N - at);
    let (a, b) = out.split_at_mut(first);
    a.copy_from_slice(&data[at..at + first]);
    b.copy_from_slice(&data[..b.len()]);
}

/// Stream identifier (RFC 9000 §2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct StreamId(pub u64);

// Stream ID low bits encode the initiator and direction (RFC 9000 §2.1).
const SERVER_INITIATED_BIT: u64 = 1;
const UNIDIRECTIONAL_BIT: u64 = 2;
const STREAM_INDEX_SHIFT: u32 = 2;

impl StreamId {
    pub fn is_server_initiated(self) -> bool {
        self.0 & SERVER_INITIATED_BIT != 0
    }
    pub fn is_uni(self) -> bool {
        self.0 & UNIDIRECTIONAL_BIT != 0
    }
    pub fn index(self) -> u64 {
        self.0 >> STREAM_INDEX_SHIFT
    }
    pub(crate) fn new(index: u64, server: bool, uni: bool) -> Self {
        Self(
            index << STREAM_INDEX_SHIFT
                | ((uni as u64) * UNIDIRECTIONAL_BIT)
                | ((server as u64) * SERVER_INITIATED_BIT),
        )
    }
}

/// Send-side buffer: holds data from the lowest unacknowledged offset.
/// Storage is a ring of `N` bytes indexed by `offset % N`.
pub struct SendBuf<const N: usize, const R: usize = RANGES> {
    data: FixedArray<u8, N>,
    /// All data below `base` is acknowledged and dropped.
    base: u64,
    /// Offset after the last byte written by the application.
    end: u64,
    /// Next never-sent offset.
    next: u64,
    /// Acknowledged ranges above `base`, within `[base, next)`.
    acked: RangeSet<R>,
    /// Ranges awaiting retransmission, within `[base, next)`. May include
    /// acknowledged or in-flight bytes when the set had to be widened.
    lost: RangeSet<R>,
    pub fin: bool,
    fin_sent: bool,
    fin_acked: bool,
    fin_lost: bool,
}

/// A chunk of data selected for transmission.
#[derive(Clone, Copy, Debug)]
pub struct Chunk {
    pub offset: u64,
    pub len: usize,
    pub fin: bool,
    /// Number of never-sent bytes (counts toward connection flow control).
    pub fresh: u64,
}

impl<const N: usize, const R: usize> SendBuf<N, R> {
    pub const fn new() -> Self {
        assert!(N > 0 && R > 0);
        Self {
            data: FixedArray::new(),
            base: 0,
            end: 0,
            next: 0,
            acked: RangeSet::new(),
            lost: RangeSet::new(),
            fin: false,
            fin_sent: false,
            fin_acked: false,
            fin_lost: false,
        }
    }
    /// Allocate the storage (`alloc` only); see [`FixedArray::allocate`].
    pub fn allocate(&mut self) -> Result<(), ()> {
        self.data.allocate()
    }
    #[cfg(test)]
    pub fn allocated() -> Self {
        let mut b = Self::new();
        b.allocate().unwrap();
        b
    }
    pub fn reset(&mut self) {
        self.base = 0;
        self.end = 0;
        self.next = 0;
        self.acked.clear();
        self.lost.clear();
        self.fin = false;
        self.fin_sent = false;
        self.fin_acked = false;
        self.fin_lost = false;
    }
    /// Empty the buffer and free its storage (`alloc` only). Until the next
    /// [`allocate`](Self::allocate) it accepts no data; acknowledgments and
    /// losses for earlier offsets are ignored.
    pub fn release(&mut self) {
        self.reset();
        self.data.release();
    }
    /// Bytes of storage: `N`, or 0 while unallocated or released.
    #[cfg(test)]
    pub fn capacity(&self) -> usize {
        self.data.len()
    }
    pub fn free_space(&self) -> usize {
        // `data` holds `N` bytes, or none while unallocated or released.
        self.data
            .len()
            .saturating_sub((self.end - self.base) as usize)
    }
    pub fn written(&self) -> u64 {
        self.end
    }
    pub fn sent_offset(&self) -> u64 {
        self.next
    }

    /// Append data; returns bytes accepted.
    pub fn write(&mut self, src: &[u8]) -> usize {
        let n = src.len().min(self.free_space());
        ring_write::<N>(&mut self.data, self.end, &src[..n]);
        self.end += n as u64;
        n
    }

    pub fn copy_out(&self, offset: u64, out: &mut [u8]) {
        debug_assert!(offset >= self.base && offset + out.len() as u64 <= self.end);
        ring_read::<N>(&self.data, offset, out);
    }

    /// Whether anything (retransmission, fresh data or a FIN) is ready, given
    /// the peer's stream flow-control limit.
    pub fn has_pending(&self, limit: u64) -> bool {
        !self.lost.is_empty()
            || self.fin_lost
            || (self.next < self.end && self.next < limit)
            || (self.fin && !self.fin_sent && self.next == self.end)
    }

    /// Choose the next chunk: retransmissions first, then fresh data up to `limit`
    /// (stream flow control) and `fresh_budget` (connection flow control).
    pub fn next_chunk(&self, max_len: usize, limit: u64, fresh_budget: u64) -> Option<Chunk> {
        if let Some(lost) = self.lost.first() {
            let len = (lost.end - lost.start).min(max_len as u64);
            let end = lost.start + len;
            return Some(Chunk {
                offset: lost.start,
                len: len as usize,
                fin: self.fin && end == self.end && (self.fin_lost || !self.fin_sent),
                fresh: 0,
            });
        }
        if self.fin_lost && self.next == self.end {
            return Some(Chunk {
                offset: self.end,
                len: 0,
                fin: true,
                fresh: 0,
            });
        }
        let avail = self
            .end
            .min(limit)
            .min(self.next.saturating_add(fresh_budget))
            .saturating_sub(self.next);
        let len = (avail as usize).min(max_len);
        let fin =
            self.fin && self.end <= limit && self.next + len as u64 == self.end && !self.fin_sent;
        if len == 0 && !fin {
            return None;
        }
        Some(Chunk {
            offset: self.next,
            len,
            fin,
            fresh: len as u64,
        })
    }

    /// Record that `chunk` was put in a packet.
    pub fn on_sent(&mut self, c: &Chunk) {
        let end = c.offset + c.len as u64;
        // Retransmissions start at the first lost byte, so this only trims
        // the front of a range and cannot fail.
        self.lost.remove(c.offset.max(self.base), end);
        self.next = self.next.max(end);
        if c.fin {
            self.fin_sent = true;
            self.fin_lost = false;
        }
    }

    pub fn on_ack(&mut self, offset: u64, len: u64, fin: bool) {
        if fin {
            self.fin_acked = true;
            self.fin_lost = false;
        }
        let start = offset.max(self.base);
        let end = (offset + len).min(self.next);
        if start >= end {
            return;
        }
        // A failed split leaves acknowledged bytes marked lost: at worst a
        // spurious retransmission.
        self.lost.remove(start, end);
        if start == self.base {
            self.base = end;
        } else if !self.acked.insert(start, end) {
            // Too fragmented to remember: resend it so that a later ACK,
            // which can then extend `base` or an existing range, covers it.
            self.lost.insert_or_widen(start, end);
        }
        while let Some(r) = self.acked.first().filter(|r| r.start <= self.base) {
            self.base = self.base.max(r.end);
            self.acked.remove_below(self.base);
        }
        self.lost.remove_below(self.base);
    }

    pub fn on_lost(&mut self, offset: u64, len: u64, fin: bool) {
        if fin && !self.fin_acked {
            self.fin_lost = true;
        }
        let mut start = offset.max(self.base);
        let end = (offset + len).min(self.next);
        // Mark only the gaps between acknowledged ranges.
        for acked in self.acked.iter() {
            if start >= end || acked.start >= end {
                break;
            }
            if acked.start > start {
                self.lost.insert_or_widen(start, acked.start);
            }
            start = start.max(acked.end);
        }
        if start < end {
            self.lost.insert_or_widen(start, end);
        }
    }

    /// Mark everything sent but unacknowledged as needing retransmission (PTO probe).
    pub fn requeue_unacked(&mut self) {
        let (b, n) = (self.base, self.next);
        self.on_lost(b, n - b, self.fin_sent);
    }

    pub fn all_acked(&self) -> bool {
        self.base == self.end && (!self.fin || self.fin_acked)
    }
    pub fn has_unacked(&self) -> bool {
        self.next > self.base || (self.fin_sent && !self.fin_acked)
    }
}

/// Receive-side ring buffer with out-of-order reassembly. The window is `N`
/// bytes past the application's read offset.
pub struct RecvBuf<const N: usize, const R: usize = RANGES> {
    data: FixedArray<u8, N>,
    read: u64,
    /// End of the data received without a gap: `read..head` is readable.
    /// Kept apart from `present`, so that the data a stalled reader waits for
    /// can be stored however fragmented the rest is.
    head: u64,
    /// Ranges received out of order, all above `head`.
    present: RangeSet<R>,
    pub fin_size: Option<u64>,
    /// Highest offset received (for flow control accounting).
    pub highest: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvError {
    /// Data beyond the window (flow-control violation by the peer).
    FlowControl,
    /// Inconsistent final size.
    FinalSize,
    /// Storing this data would need another disjoint range. Nothing was
    /// changed; drop the packet unacknowledged so that it is retransmitted.
    Fragmented,
}

impl<const N: usize, const R: usize> RecvBuf<N, R> {
    pub const fn new() -> Self {
        assert!(N > 0 && R > 0);
        Self {
            data: FixedArray::new(),
            read: 0,
            head: 0,
            present: RangeSet::new(),
            fin_size: None,
            highest: 0,
        }
    }
    /// Allocate the storage (`alloc` only); see [`FixedArray::allocate`].
    pub fn allocate(&mut self) -> Result<(), ()> {
        self.data.allocate()
    }
    #[cfg(test)]
    pub fn allocated() -> Self {
        let mut b = Self::new();
        b.allocate().unwrap();
        b
    }
    pub fn reset(&mut self) {
        self.read = 0;
        self.head = 0;
        self.present.clear();
        self.fin_size = None;
        self.highest = 0;
    }
    pub fn read_offset(&self) -> u64 {
        self.read
    }

    /// Check final-size rules without modifying state.
    pub fn check(&self, offset: u64, len: usize, fin: bool) -> Result<(), RecvError> {
        let end = offset + len as u64;
        if let Some(f) = self.fin_size
            && (end > f || (fin && end != f))
        {
            return Err(RecvError::FinalSize);
        }
        if fin && end < self.highest {
            return Err(RecvError::FinalSize);
        }
        if end > self.read + N as u64 {
            return Err(RecvError::FlowControl);
        }
        Ok(())
    }

    /// Store a STREAM frame. On error nothing is changed.
    pub fn insert(&mut self, offset: u64, src: &[u8], fin: bool) -> Result<(), RecvError> {
        self.check(offset, src.len(), fin)?;
        let end = offset + src.len() as u64;
        let s = offset.max(self.read);
        if s < end {
            if s <= self.head {
                self.head = self.head.max(end);
                while let Some(r) = self.present.first().filter(|r| r.start <= self.head) {
                    self.head = self.head.max(r.end);
                    self.present.remove_below(self.head);
                }
            } else if !self.present.insert(s, end) {
                return Err(RecvError::Fragmented);
            }
            ring_write::<N>(&mut self.data, s, &src[(s - offset) as usize..]);
        }
        if fin {
            self.fin_size = Some(end);
        }
        self.highest = self.highest.max(end);
        Ok(())
    }

    /// Contiguous bytes available to read.
    pub fn readable(&self) -> usize {
        (self.head - self.read) as usize
    }

    /// Read in-order data. Returns (bytes, fin_reached).
    pub fn read(&mut self, out: &mut [u8]) -> (usize, bool) {
        let n = self.readable().min(out.len());
        ring_read::<N>(&self.data, self.read, &mut out[..n]);
        self.read += n as u64;
        (n, self.is_finished())
    }

    /// Discard data through a known final size when the application has stopped
    /// receiving. Return the number of bytes whose connection credit is released.
    pub fn discard_final(&mut self) -> u64 {
        let Some(end) = self.fin_size else {
            return 0;
        };
        if self.read >= end {
            // Already discarded: nothing at or beyond `end` can be stored.
            return 0;
        }
        let n = end - self.read;
        self.read = end;
        self.head = end;
        self.present.clear();
        n
    }

    /// All data up to the final size has been read.
    pub fn is_finished(&self) -> bool {
        self.fin_size == Some(self.read)
    }
}

/// Linear reassembly buffer for CRYPTO data (one level at a time).
pub struct CryptoRecv<const N: usize, const R: usize = RANGES> {
    data: FixedArray<u8, N>,
    /// Stream offset of `data[0]`.
    base: u64,
    /// Received ranges, all at or above `base`.
    present: RangeSet<R>,
}

impl<const N: usize, const R: usize> CryptoRecv<N, R> {
    pub const fn new() -> Self {
        assert!(N > 0 && R > 0);
        Self {
            data: FixedArray::new(),
            base: 0,
            present: RangeSet::new(),
        }
    }
    /// Allocate the storage (`alloc` only); see [`FixedArray::allocate`].
    pub fn allocate(&mut self) -> Result<(), ()> {
        self.data.allocate()
    }
    #[cfg(test)]
    pub fn allocated() -> Self {
        let mut b = Self::new();
        b.allocate().unwrap();
        b
    }
    pub fn reset(&mut self, base: u64) {
        self.base = base;
        self.present.clear();
    }
    /// Free the storage (`alloc` only) while keeping the stream position.
    /// Only call this with nothing unconsumed; [`allocate`](Self::allocate)
    /// before storing more data.
    pub fn release(&mut self) {
        debug_assert!(!self.has_unconsumed());
        self.present.clear();
        self.data.release();
    }
    /// Bytes of storage: `N`, or 0 while unallocated or released.
    #[cfg(test)]
    pub fn capacity(&self) -> usize {
        self.data.len()
    }
    pub fn has_unconsumed(&self) -> bool {
        !self.present.is_empty()
    }
    /// Store CRYPTO data. `FlowControl` means it exceeds the buffer; on
    /// error nothing is changed.
    pub fn insert(&mut self, offset: u64, src: &[u8]) -> Result<(), RecvError> {
        let end = offset + src.len() as u64;
        let s = offset.max(self.base);
        if s >= end {
            return Ok(());
        }
        if end - self.base > N as u64 {
            return Err(RecvError::FlowControl);
        }
        if !self.present.insert(s, end) {
            return Err(RecvError::Fragmented);
        }
        debug_assert_eq!(self.data.len(), N, "crypto receive buffer released");
        let at = (s - self.base) as usize;
        self.data[at..(end - self.base) as usize].copy_from_slice(&src[(s - offset) as usize..]);
        Ok(())
    }
    /// Contiguous bytes at the front.
    pub fn contiguous(&self) -> &[u8] {
        match self.present.first() {
            Some(r) if r.start == self.base => &self.data[..(r.end - self.base) as usize],
            _ => &[],
        }
    }
    pub fn consume(&mut self, n: usize) {
        assert!(n <= self.contiguous().len());
        let extent = self
            .present
            .max()
            .map_or(0, |m| (m + 1 - self.base) as usize);
        self.data.copy_within(n..extent, 0);
        self.base += n as u64;
        self.present.remove_below(self.base);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_at_the_read_offset_is_always_accepted() {
        let mut b = RecvBuf::<256, 2>::allocated();
        b.insert(100, &[3; 10], false).unwrap();
        b.insert(120, &[4; 10], false).unwrap();
        let full = Err(RecvError::Fragmented);
        assert_eq!(b.insert(50, &[2; 10], false), full);
        // The gap before the first range is larger than what arrives, so
        // this touches no stored range, but the reader is waiting for it.
        b.insert(0, &[1; 50], false).unwrap();
        assert_eq!(b.readable(), 50);
        b.insert(50, &[2; 50], false).unwrap();
        assert_eq!(b.readable(), 110);
        b.insert(105, &[5; 20], true).unwrap_err(); // before stored data
        b.insert(110, &[5; 10], false).unwrap();
        let mut out = [0; 256];
        assert_eq!(b.read(&mut out), (130, false));
        assert_eq!((out[49], out[50], out[109], out[129]), (1, 2, 3, 4));
    }

    struct X(u64);
    impl X {
        fn n(&mut self, k: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % k
        }
    }

    /// Cached contiguous lengths agree with a byte-by-byte model under random
    /// out-of-order, overlapping delivery and interleaved reads.
    #[test]
    fn recv_buf_contig_matches_model() {
        let mut x = X(0x9e37_79b9_7f4a_7c15);
        for _ in 0..300 {
            let mut b = RecvBuf::<64, 64>::allocated();
            let total = 1 + x.n(400);
            let stream: [u8; 512] = core::array::from_fn(|i| i as u8);
            let mut model = [false; 512];
            let mut read = 0u64;
            for _ in 0..400 {
                let off = read + x.n(64);
                let len = x.n(20).min(read + 64 - off).min(total.saturating_sub(off));
                let fin = off + len == total && x.n(3) == 0;
                if b.insert(off, &stream[off as usize..(off + len) as usize], fin)
                    .is_ok()
                {
                    for p in off..off + len {
                        model[p as usize] = true;
                    }
                }
                let mut want = 0;
                while read + want < 512 && want < 64 && model[(read + want) as usize] {
                    want += 1;
                }
                assert_eq!(b.readable() as u64, want);
                if x.n(3) == 0 {
                    let mut out = [0u8; 32];
                    let (n, _) = b.read(&mut out[..x.n(33) as usize]);
                    assert_eq!(&out[..n], &stream[read as usize..read as usize + n]);
                    read += n as u64;
                }
            }
        }
    }

    #[test]
    fn crypto_recv_contig_matches_model() {
        let mut x = X(0x1234_5678_9abc_def0);
        for _ in 0..300 {
            let mut c = CryptoRecv::<128, 64>::allocated();
            let src: [u8; 1024] = core::array::from_fn(|i| (i * 7) as u8);
            let mut model = [false; 1024];
            let mut base = 0u64;
            for _ in 0..300 {
                let off = base + x.n(128);
                let len = x.n(24).min(base + 128 - off);
                c.insert(off, &src[off as usize..(off + len) as usize])
                    .unwrap();
                for p in off..off + len {
                    model[p as usize] = true;
                }
                let mut want = 0usize;
                while want < 128 && model[base as usize + want] {
                    want += 1;
                }
                assert_eq!(c.contiguous().len(), want);
                assert_eq!(c.contiguous(), &src[base as usize..base as usize + want]);
                let any = (base..base + 128).any(|p| model[p as usize]);
                assert_eq!(c.has_unconsumed(), any);
                if want > 0 && x.n(3) == 0 {
                    let k = 1 + x.n(want as u64) as usize;
                    c.consume(k);
                    base += k as u64;
                }
            }
        }
    }

    #[test]
    fn send_matches_byte_state_model() {
        const N: usize = 65;
        // Enough ranges for any fragmentation of N bytes: no widening.
        let mut send = SendBuf::<N, 64>::allocated();
        // 0 = unmarked, 1 = ACKed, 2 = lost. This mirrors the old byte arrays.
        let mut model = [0u8; N];
        let (mut base, mut end, mut next) = (0u64, 0u64, 0u64);
        let mut x = X(0xa409_3822_299f_31d0);
        for _ in 0..20_000 {
            match x.n(5) {
                0 => {
                    let len = x.n(N as u64 + 1) as usize;
                    let accepted = len.min(N - (end - base) as usize);
                    assert_eq!(send.write(&[7; N][..len]), accepted);
                    end += accepted as u64;
                }
                1 => {
                    let cap = 1 + x.n(N as u64);
                    let lost = (base..next).find(|&p| model[(p % N as u64) as usize] == 2);
                    let (offset, len, fresh) = if let Some(start) = lost {
                        let stop = (start..next.min(start + cap))
                            .find(|&p| model[(p % N as u64) as usize] != 2)
                            .unwrap_or(next.min(start + cap));
                        (start, stop - start, 0)
                    } else {
                        let len = (end - next).min(cap);
                        (next, len, len)
                    };
                    let chunk = send.next_chunk(cap as usize, u64::MAX, u64::MAX);
                    if len == 0 {
                        assert!(chunk.is_none());
                    } else {
                        let c = chunk.unwrap();
                        assert_eq!((c.offset, c.len as u64, c.fresh), (offset, len, fresh));
                        send.on_sent(&c);
                        for pos in offset..offset + len {
                            let mark = &mut model[(pos % N as u64) as usize];
                            if *mark == 2 {
                                *mark = 0;
                            }
                        }
                        next = next.max(offset + len);
                    }
                }
                action => {
                    let lower = base.saturating_sub(N as u64);
                    let start = lower + x.n(next - lower + 1);
                    let len = x.n(N as u64 + 1);
                    if action == 2 {
                        send.on_ack(start, len, false);
                        for pos in start.max(base)..(start + len).min(next) {
                            model[(pos % N as u64) as usize] = 1;
                        }
                        while base < next && model[(base % N as u64) as usize] == 1 {
                            model[(base % N as u64) as usize] = 0;
                            base += 1;
                        }
                    } else {
                        send.on_lost(start, len, false);
                        for pos in start.max(base)..(start + len).min(next) {
                            let mark = &mut model[(pos % N as u64) as usize];
                            if *mark != 1 {
                                *mark = 2;
                            }
                        }
                    }
                }
            }
            assert_eq!(send.free_space(), N - (end - base) as usize);
            assert_eq!(send.written(), end);
            assert_eq!(send.sent_offset(), next);
            assert_eq!(send.base, base);
            let first_lost = (base..next)
                .find(|&p| model[(p % N as u64) as usize] == 2)
                .unwrap_or(next);
            assert_eq!(send.lost.min().unwrap_or(next), first_lost);
            for pos in base..next {
                let mark = model[(pos % N as u64) as usize];
                assert_eq!(send.acked.contains(pos), mark == 1);
                assert_eq!(send.lost.contains(pos), mark == 2);
            }
        }
    }

    #[test]
    fn send_ack_loss_overlap_and_odd_ring_wrap() {
        let mut s = SendBuf::<19>::allocated();
        // Advance the base to force the next write to wrap.
        assert_eq!(s.write(&[1; 13]), 13);
        let c = s.next_chunk(19, 100, 100).unwrap();
        s.on_sent(&c);
        s.on_ack(0, 13, false);
        assert_eq!(s.write(&[2; 19]), 19);
        s.fin = true;
        let c = s.next_chunk(19, 100, 100).unwrap();
        assert!(c.fin);
        s.on_sent(&c);
        s.on_lost(13, 19, true);
        s.on_ack(17, 7, false);
        // A duplicate loss notification must not resurrect acknowledged bytes.
        s.on_lost(13, 19, true);
        let c = s.next_chunk(19, 100, 0).unwrap();
        assert_eq!((c.offset, c.len, c.fresh, c.fin), (13, 4, 0, false));
        s.on_sent(&c);
        s.on_ack(13, 4, false);
        let c = s.next_chunk(19, 100, 0).unwrap();
        assert_eq!((c.offset, c.len, c.fresh, c.fin), (24, 8, 0, true));
        s.on_sent(&c);
        s.on_ack(24, 8, true);
        s.on_lost(13, 19, true);
        assert_eq!(s.free_space(), 19);
        assert!(s.all_acked());
        assert!(s.next_chunk(19, 100, 0).is_none());
        s.reset();
        assert_eq!(s.write(&[3; 19]), 19);
        let c = s.next_chunk(19, 19, 19).unwrap();
        assert_eq!((c.offset, c.len, c.fresh, c.fin), (0, 19, 19, false));
    }

    #[test]
    fn receive_odd_ring_and_reset() {
        let mut r = RecvBuf::<19>::allocated();
        r.insert(0, &[1; 13], false).unwrap();
        assert_eq!(r.read(&mut [0; 13]), (13, false));
        r.insert(20, &[3; 12], true).unwrap();
        assert_eq!(r.readable(), 0);
        r.insert(13, &[2; 7], false).unwrap();
        let mut out = [0; 19];
        assert_eq!(r.read(&mut out), (19, true));
        assert_eq!(&out[..7], &[2; 7]);
        assert_eq!(&out[7..], &[3; 12]);
        r.reset();
        assert_eq!(r.readable(), 0);
        r.insert(1, b"b", false).unwrap();
        assert_eq!(r.readable(), 0);
        r.insert(0, b"a", true).unwrap_err(); // final size below highest
        r.insert(0, b"a", false).unwrap();
        assert_eq!(r.read(&mut out), (2, false));
        assert_eq!(&out[..2], b"ab");
    }

    #[test]
    fn send_buf_flow() {
        let mut s = SendBuf::<16>::allocated();
        assert_eq!(s.write(b"hello world, this is long"), 16);
        let c = s.next_chunk(10, 100, 100).unwrap();
        assert_eq!((c.offset, c.len), (0, 10));
        s.on_sent(&c);
        let c2 = s.next_chunk(10, 100, 100).unwrap();
        assert_eq!((c2.offset, c2.len), (10, 6));
        s.on_sent(&c2);
        s.on_lost(0, 10, false);
        let c3 = s.next_chunk(4, 100, 100).unwrap();
        assert_eq!((c3.offset, c3.len, c3.fresh), (0, 4, 0));
        s.on_sent(&c3);
        s.on_ack(10, 6, false);
        assert_eq!(s.free_space(), 0);
        s.on_ack(0, 10, false);
        assert_eq!(s.free_space(), 16);
        assert_eq!(s.write(b"abc"), 3);
        let mut out = [0u8; 3];
        s.copy_out(16, &mut out);
        assert_eq!(&out, b"abc");
        s.fin = true;
        let c = s.next_chunk(100, 100, 100).unwrap();
        assert!(c.fin && c.len == 3);
    }

    #[test]
    fn fragmented_ack_and_loss_keep_monotonic_sent_offset() {
        let mut s = SendBuf::<64, 64>::allocated();
        s.write(&[7; 64]);
        let c = s.next_chunk(64, 64, 64).unwrap();
        s.on_sent(&c);
        for i in (1..64).step_by(2) {
            s.on_ack(i, 1, false);
        }
        s.requeue_unacked();
        for i in (0..64).step_by(2) {
            let c = s.next_chunk(64, 64, 0).unwrap();
            assert_eq!((c.offset, c.len, c.fresh), (i, 1, 0));
            s.on_sent(&c);
            s.on_ack(i, 1, false);
        }
        assert_eq!(s.sent_offset(), 64);
        assert_eq!(s.free_space(), 64);
        assert!(s.all_acked());
    }

    #[test]
    fn fragmented_receive_and_wrap() {
        let mut r = RecvBuf::<64, 64>::allocated();
        for i in (1..64).step_by(2) {
            r.insert(i, &[i as u8], false).unwrap();
        }
        for i in (0..64).step_by(2) {
            r.insert(i, &[i as u8], false).unwrap();
        }
        let mut out = [0; 64];
        assert_eq!(r.read(&mut out), (64, false));
        for (i, &b) in out.iter().enumerate() {
            assert_eq!(b, i as u8);
        }
        r.insert(64, b"next", true).unwrap();
        assert_eq!(r.read(&mut out), (4, true));
    }

    #[test]
    fn recv_buf_reassembly() {
        let mut r = RecvBuf::<8>::allocated();
        r.insert(4, b"efgh", true).unwrap();
        assert_eq!(r.readable(), 0);
        r.insert(0, b"abcd", false).unwrap();
        let mut out = [0u8; 8];
        assert_eq!(r.read(&mut out), (8, true));
        assert_eq!(&out, b"abcdefgh");
        assert_eq!(r.insert(9, b"x", false), Err(RecvError::FinalSize));
    }

    #[test]
    fn crypto_recv() {
        let mut c = CryptoRecv::<16>::allocated();
        c.insert(4, b"5678").unwrap();
        assert!(c.contiguous().is_empty());
        c.insert(0, b"1234").unwrap();
        assert_eq!(c.contiguous(), b"12345678");
        c.consume(6);
        assert_eq!(c.contiguous(), b"78");
        c.insert(8, b"9").unwrap();
        assert_eq!(c.contiguous(), b"789");
        assert_eq!(c.insert(16, &[0; 8]), Err(RecvError::FlowControl));
    }

    #[test]
    fn crypto_recv_refuses_extra_fragments_without_change() {
        let mut c = CryptoRecv::<32, 2>::allocated();
        c.insert(2, b"c").unwrap();
        c.insert(6, b"g").unwrap();
        assert_eq!(c.insert(10, b"k"), Err(RecvError::Fragmented));
        // Data touching an existing range always fits.
        c.insert(3, b"de").unwrap();
        c.insert(0, b"ab").unwrap();
        assert_eq!(c.contiguous(), b"abcde");
        c.insert(5, b"f").unwrap();
        c.insert(10, b"k").unwrap();
        assert_eq!(c.contiguous(), b"abcdefg");
        c.consume(7);
        assert!(c.has_unconsumed());
        c.insert(7, b"hij").unwrap();
        assert_eq!(c.contiguous(), b"hijk");
    }

    /// With almost no range capacity, a receiver that refuses (and so does
    /// not acknowledge) fragmenting frames still reassembles everything from
    /// a sender that keeps retransmitting unacknowledged data.
    #[test]
    fn tiny_receive_range_capacity_still_reassembles() {
        let mut x = X(0x51f1_5eed);
        let mut refused = 0;
        for _ in 0..200 {
            let mut r = RecvBuf::<128, 2>::allocated();
            let src: [u8; 400] = core::array::from_fn(|i| (i * 13) as u8);
            let mut acked = [false; 400];
            let mut out = [0u8; 400];
            let mut read = 0usize;
            for _ in 0..100_000 {
                if read == src.len() {
                    break;
                }
                if x.n(2) == 0 {
                    let (n, _) = r.read(&mut out[read..]);
                    read += n;
                }
                // Retransmit a random unacknowledged chunk inside the window.
                let off = r.read_offset() as usize + x.n(128) as usize;
                let len = (1 + x.n(16) as usize).min(r.read_offset() as usize + 128 - off);
                let end = (off + len).min(src.len());
                if off >= end || acked[off..end].iter().all(|&a| a) {
                    continue;
                }
                let before = r.readable();
                match r.insert(off as u64, &src[off..end], end == src.len()) {
                    Ok(()) => acked[off..end].fill(true),
                    Err(e) => {
                        assert_eq!(e, RecvError::Fragmented);
                        assert_eq!(r.readable(), before);
                        refused += 1;
                    }
                }
            }
            assert_eq!(read, src.len());
            assert_eq!(out, src);
            assert!(r.is_finished());
        }
        assert!(refused > 1000, "overflow path not exercised: {refused}");
    }

    /// With almost no range capacity, a sender over a lossy, reordering
    /// path only releases acknowledged bytes and still finishes.
    #[test]
    fn tiny_send_range_capacity_is_safe_and_completes() {
        extern crate std;
        use std::vec::Vec;
        let mut x = X(0xacc0_1ade);
        let mut full = 0;
        for _ in 0..200 {
            let mut s = SendBuf::<96, 2>::allocated();
            assert_eq!(s.write(&[5; 96]), 96);
            s.fin = true;
            let mut truly_acked = [false; 96];
            let mut fin_acked = false;
            let mut in_flight: Vec<Chunk> = Vec::new();
            let mut done = false;
            for _ in 0..100_000 {
                match x.n(4) {
                    0 | 1 => {
                        if let Some(c) = s.next_chunk(1 + x.n(12) as usize, u64::MAX, u64::MAX) {
                            s.on_sent(&c);
                            in_flight.push(c);
                        }
                    }
                    2 if !in_flight.is_empty() => {
                        let c = in_flight.swap_remove(x.n(in_flight.len() as u64) as usize);
                        if x.n(3) == 0 {
                            s.on_lost(c.offset, c.len as u64, c.fin);
                        } else {
                            let (a, b) = (c.offset as usize, c.offset as usize + c.len);
                            truly_acked[a..b].fill(true);
                            fin_acked |= c.fin;
                            s.on_ack(c.offset, c.len as u64, c.fin);
                        }
                    }
                    _ if x.n(50) == 0 => {
                        // PTO: everything in flight may be lost.
                        for c in in_flight.drain(..) {
                            s.on_lost(c.offset, c.len as u64, c.fin);
                        }
                        s.requeue_unacked();
                    }
                    _ => {}
                }
                full += usize::from(s.acked.len() == 2 || s.lost.len() == 2);
                // Safety: only acknowledged bytes are released.
                assert!(truly_acked[..s.base as usize].iter().all(|&a| a));
                if s.all_acked() {
                    assert!(fin_acked && truly_acked.iter().all(|&a| a));
                    done = true;
                    break;
                }
            }
            assert!(done, "sender did not finish");
        }
        assert!(full > 1000, "overflow path not exercised: {full}");
    }
}
