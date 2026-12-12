//! Fixed-capacity queue of whole unreliable datagrams (RFC 9221).

use crate::collections::FixedArray;

/// Bytes stored ahead of each payload: its length as a big-endian `u16`.
const RECORD_HEADER: usize = 2;

/// FIFO of whole datagrams in an `N`-byte ring. Each record is a two-byte
/// length followed by the payload, and may wrap around the end of the ring,
/// so the full capacity is usable regardless of where the head is.
pub(crate) struct DatagramQueue<const N: usize> {
    data: FixedArray<u8, N>,
    head: usize,
    used: usize,
    count: usize,
}

impl<const N: usize> DatagramQueue<N> {
    /// Largest payload a single record can hold (in an empty queue).
    pub(crate) const MAX_PAYLOAD: usize = {
        let room = N.saturating_sub(RECORD_HEADER);
        if room > u16::MAX as usize {
            u16::MAX as usize
        } else {
            room
        }
    };

    pub(crate) const fn new() -> Self {
        Self {
            data: FixedArray::new(),
            head: 0,
            used: 0,
            count: 0,
        }
    }

    /// Allocate the ring (`alloc` only); see [`FixedArray::allocate`].
    pub(crate) fn allocate(&mut self) -> Result<(), ()> {
        self.data.allocate()
    }

    #[cfg(test)]
    pub(crate) fn allocated() -> Self {
        let mut q = Self::new();
        q.allocate().unwrap();
        q
    }

    pub(crate) fn clear(&mut self) {
        self.head = 0;
        self.used = 0;
        self.count = 0;
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.count
    }

    /// Whether a payload of `len` bytes can be queued now.
    pub(crate) fn has_room(&self, len: usize) -> bool {
        len <= Self::MAX_PAYLOAD && N - self.used >= RECORD_HEADER + len
    }

    /// Queue a copy of `payload`. Returns `false`, queueing nothing, if it
    /// does not fit.
    pub(crate) fn push(&mut self, payload: &[u8]) -> bool {
        if !self.has_room(payload.len()) {
            return false;
        }
        // `has_room` implies N >= RECORD_HEADER, so the modulus is nonzero.
        let tail = (self.head + self.used) % N;
        self.copy_in(tail, &(payload.len() as u16).to_be_bytes());
        self.copy_in((tail + RECORD_HEADER) % N, payload);
        self.used += RECORD_HEADER + payload.len();
        self.count += 1;
        true
    }

    /// Payload length of the oldest datagram.
    pub(crate) fn front_len(&self) -> Option<usize> {
        if self.count == 0 {
            return None;
        }
        let mut len = [0; RECORD_HEADER];
        self.copy_out(self.head, &mut len);
        Some(u16::from_be_bytes(len) as usize)
    }

    /// Move the oldest datagram into the start of `out` and return its length.
    /// Returns `None`, removing nothing, if the queue is empty or `out` is
    /// shorter than the datagram.
    pub(crate) fn pop_into(&mut self, out: &mut [u8]) -> Option<usize> {
        let len = self.front_len()?;
        let dst = out.get_mut(..len)?;
        self.copy_out((self.head + RECORD_HEADER) % N, dst);
        self.head = (self.head + RECORD_HEADER + len) % N;
        self.used -= RECORD_HEADER + len;
        self.count -= 1;
        if self.count == 0 {
            self.head = 0;
        }
        Some(len)
    }

    fn copy_in(&mut self, at: usize, src: &[u8]) {
        let first = src.len().min(N - at);
        self.data[at..at + first].copy_from_slice(&src[..first]);
        self.data[..src.len() - first].copy_from_slice(&src[first..]);
    }

    fn copy_out(&self, at: usize, dst: &mut [u8]) {
        let first = dst.len().min(N - at);
        dst[..first].copy_from_slice(&self.data[at..at + first]);
        let rest = dst.len() - first;
        dst[first..].copy_from_slice(&self.data[..rest]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fifo_with_wraparound() {
        let mut q = DatagramQueue::<16>::allocated();
        assert_eq!(DatagramQueue::<16>::MAX_PAYLOAD, 14);
        assert!(q.push(b"hello"));
        assert!(q.push(b"world!"));
        // 7 + 8 bytes used; a third record needs at least 2.
        assert!(!q.push(b""));
        let mut out = [0u8; 16];
        assert_eq!(q.pop_into(&mut out), Some(5));
        assert_eq!(&out[..5], b"hello");
        // This record wraps around the end of the ring.
        assert!(q.push(b"wrap"));
        assert_eq!(q.len(), 2);
        assert_eq!(q.front_len(), Some(6));
        assert_eq!(q.pop_into(&mut out), Some(6));
        assert_eq!(&out[..6], b"world!");
        assert_eq!(q.pop_into(&mut out), Some(4));
        assert_eq!(&out[..4], b"wrap");
        assert!(q.is_empty());
        assert_eq!(q.pop_into(&mut out), None);
    }

    #[test]
    fn rejects_oversized_and_short_output() {
        let mut q = DatagramQueue::<16>::allocated();
        assert!(!q.push(&[0; 15]));
        assert!(q.push(&[7; 14]));
        let mut short = [0u8; 13];
        assert_eq!(q.pop_into(&mut short), None);
        assert_eq!(q.front_len(), Some(14));
        let mut out = [0u8; 14];
        assert_eq!(q.pop_into(&mut out), Some(14));
        assert_eq!(out, [7; 14]);
    }

    #[test]
    fn empty_payloads_and_zero_capacity() {
        let mut q = DatagramQueue::<4>::allocated();
        assert!(q.push(b""));
        assert!(q.push(b""));
        assert!(!q.push(b""));
        assert_eq!(q.pop_into(&mut []), Some(0));
        let mut none = DatagramQueue::<0>::allocated();
        assert_eq!(DatagramQueue::<0>::MAX_PAYLOAD, 0);
        assert!(!none.push(b""));
        assert_eq!(none.front_len(), None);
    }

    #[test]
    fn matches_a_reference_fifo() {
        extern crate std;
        use std::collections::VecDeque;
        use std::vec::Vec;

        let mut q = DatagramQueue::<37>::allocated();
        let mut model: VecDeque<Vec<u8>> = VecDeque::new();
        let mut used = 0;
        let mut out = [0u8; 37];
        for i in 0..5000u32 {
            let len = (i.wrapping_mul(7919) % 23) as usize;
            let payload: Vec<u8> = (0..len).map(|k| (i as u8).wrapping_add(k as u8)).collect();
            let fits = used + RECORD_HEADER + len <= 37;
            assert_eq!(q.push(&payload), fits);
            if fits {
                used += RECORD_HEADER + len;
                model.push_back(payload);
            }
            if i % 3 == 0 {
                let got = q.pop_into(&mut out);
                let want = model.pop_front();
                assert_eq!(got, want.as_ref().map(Vec::len));
                if let Some(w) = want {
                    assert_eq!(&out[..w.len()], &w[..]);
                    used -= RECORD_HEADER + w.len();
                }
            }
            assert_eq!(q.len(), model.len());
        }
    }
}
