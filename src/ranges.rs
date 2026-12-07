//! Fixed-capacity set of disjoint half-open `u64` ranges, kept sorted ascending.

use crate::collections::BoundedVec;
use core::ops::Range;

#[derive(Debug)]
pub struct RangeSet<const N: usize> {
    r: BoundedVec<(u64, u64), N>,
}

impl<const N: usize> Default for RangeSet<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> RangeSet<N> {
    pub const fn new() -> Self {
        Self {
            r: BoundedVec::new(),
        }
    }
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.r.len()
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.r.is_empty()
    }
    pub fn clear(&mut self) {
        self.r.clear();
    }
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = Range<u64>> + Clone + '_ {
        self.r.iter().map(|&(s, e)| s..e)
    }
    pub fn first(&self) -> Option<Range<u64>> {
        self.iter().next()
    }
    pub fn last(&self) -> Option<Range<u64>> {
        self.iter().next_back()
    }
    pub fn max(&self) -> Option<u64> {
        self.last().map(|r| r.end - 1)
    }
    pub fn min(&self) -> Option<u64> {
        self.first().map(|r| r.start)
    }
    pub fn contains(&self, v: u64) -> bool {
        self.iter().any(|r| r.contains(&v))
    }

    /// Insert `[s, e)`, merging neighbours. If the set is full and the range
    /// cannot be merged, returns `false` and leaves the set unchanged.
    pub fn insert(&mut self, s: u64, e: u64) -> bool {
        if s >= e {
            return true;
        }
        // first index whose end >= s (could merge / is after)
        let mut i = 0;
        while i < self.r.len() && self.r[i].1 < s {
            i += 1;
        }
        // all ranges [i, j) overlap or touch [s, e)
        let mut j = i;
        let (mut ns, mut ne) = (s, e);
        while j < self.r.len() && self.r[j].0 <= e {
            ns = ns.min(self.r[j].0);
            ne = ne.max(self.r[j].1);
            j += 1;
        }
        if i == j {
            // pure insertion at i
            // Fails when full or, with `alloc`, when the allocator is exhausted.
            if self.r.insert(i, (ns, ne)).is_err() {
                return false;
            }
        } else {
            self.r[i] = (ns, ne);
            let removed = j - i - 1;
            let len = self.r.len();
            self.r.copy_within(j..len, i + 1);
            self.r.truncate(len - removed);
        }
        true
    }

    /// Like [`insert`](Self::insert) but if full, evicts the lowest range to
    /// make room. Returns the end of the evicted range, if any (`e` itself if
    /// the set has no range to evict and cannot store `[s, e)`).
    pub fn insert_evict_low(&mut self, s: u64, e: u64) -> Option<u64> {
        if self.insert(s, e) {
            return None;
        }
        // Nothing to evict: a zero-capacity set, or (with `alloc`) an exhausted
        // allocator. The range itself cannot be retained, so report it as
        // evicted; callers then treat everything below `e` as already seen.
        if self.r.is_empty() {
            return Some(e);
        }
        let evicted = self.r.remove(0).1;
        // Removal never shrinks the allocation, so this cannot need memory.
        let ok = self.insert(s, e);
        debug_assert!(ok);
        Some(evicted)
    }

    /// Insert `[s, e)`. If the set is full and the range cannot be merged,
    /// insert a superset instead: `[s, e)` joined to its nearest range.
    pub fn insert_or_widen(&mut self, s: u64, e: u64) {
        if self.insert(s, e) {
            return;
        }
        let gap = |&(rs, re): &(u64, u64)| if re < s { s - re } else { rs - e };
        let Some(&(rs, re)) = self.r.iter().min_by_key(|r| gap(r)) else {
            return;
        };
        let merged = self.insert(s.min(rs), e.max(re));
        debug_assert!(merged);
    }

    /// Remove `[s, e)`. Returns `false` (unchanged) if a split would overflow.
    pub fn remove(&mut self, s: u64, e: u64) -> bool {
        if s >= e {
            return true;
        }
        let mut i = 0;
        while i < self.r.len() {
            let (rs, re) = self.r[i];
            if re <= s || rs >= e {
                i += 1;
                continue;
            }
            let left = rs < s;
            let right = re > e;
            match (left, right) {
                (true, true) => {
                    if self.r.len() == N {
                        return false;
                    }
                    self.r
                        .insert(i + 1, (e, re))
                        .expect("range capacity checked");
                    self.r[i] = (rs, s);
                    return true;
                }
                (true, false) => {
                    self.r[i].1 = s;
                    i += 1;
                }
                (false, true) => {
                    self.r[i].0 = e;
                    return true;
                }
                (false, false) => {
                    self.r.remove(i);
                }
            }
        }
        true
    }

    /// Drop everything below `v`.
    pub fn remove_below(&mut self, v: u64) {
        if let Some(min) = self.min() {
            self.remove(min, v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;

    fn v<const N: usize>(s: &RangeSet<N>) -> Vec<(u64, u64)> {
        s.iter().map(|r| (r.start, r.end)).collect()
    }

    #[test]
    fn insert_merge() {
        let mut s = RangeSet::<4>::new();
        assert!(s.insert(10, 20));
        assert!(s.insert(30, 40));
        assert!(s.insert(0, 5));
        assert_eq!(v(&s), [(0, 5), (10, 20), (30, 40)]);
        assert!(s.insert(5, 10));
        assert_eq!(v(&s), [(0, 20), (30, 40)]);
        assert!(s.insert(15, 35));
        assert_eq!(v(&s), [(0, 40)]);
        assert!(s.insert(50, 51));
        assert!(s.insert(60, 61));
        assert!(s.insert(70, 71));
        assert!(!s.insert(80, 81));
        s.insert_evict_low(80, 81);
        assert_eq!(v(&s), [(50, 51), (60, 61), (70, 71), (80, 81)]);
    }

    #[test]
    fn evict_low_reports_a_range_it_cannot_store() {
        // Same path as an exhausted allocator on an empty set: the caller must
        // learn that `[s, e)` was not retained, so it can treat it as seen.
        let mut s = RangeSet::<0>::new();
        assert_eq!(s.insert_evict_low(7, 8), Some(8));
        assert!(s.is_empty());
    }

    #[test]
    fn capacity_failure_leaves_ranges_unchanged() {
        let mut s = RangeSet::<2>::new();
        assert!(s.insert(0, 10));
        assert!(s.insert(20, 30));
        assert!(!s.insert(40, 50));
        assert!(!s.remove(2, 4));
        assert_eq!(v(&s), [(0, 10), (20, 30)]);
        assert!(s.insert(10, 20));
        assert_eq!(v(&s), [(0, 30)]);
        assert!(s.remove(2, 4));
        assert_eq!(v(&s), [(0, 2), (4, 30)]);
        s.clear();
        assert!(s.is_empty());
        assert!(s.insert(5, 6));
    }

    #[test]
    fn remove_split() {
        let mut s = RangeSet::<4>::new();
        s.insert(0, 100);
        assert!(s.remove(10, 20));
        assert_eq!(v(&s), [(0, 10), (20, 100)]);
        assert!(s.remove(5, 25));
        assert_eq!(v(&s), [(0, 5), (25, 100)]);
        assert!(s.remove(0, 200));
        assert!(s.is_empty());
    }

    #[test]
    fn range_operations_match_bytewise_reference() {
        use rand::{RngExt, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x5155_4943);
        let mut ranges = RangeSet::<64>::new();
        let mut reference = [false; 64];
        for _ in 0..4096 {
            let start = rng.random_range(0..=64usize);
            let end = rng.random_range(start..=64usize);
            let present = rng.random_bool(0.5);
            if present {
                assert!(ranges.insert(start as u64, end as u64));
            } else {
                assert!(ranges.remove(start as u64, end as u64));
            }
            reference[start..end].fill(present);
            for (i, &expected) in reference.iter().enumerate() {
                assert_eq!(ranges.contains(i as u64), expected);
            }
            let mut last_end = None;
            for r in ranges.iter() {
                assert!(r.start < r.end);
                assert!(last_end.is_none_or(|end| end < r.start));
                last_end = Some(r.end);
            }
        }
    }
}
