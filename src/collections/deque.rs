/// A FIFO with a fixed logical capacity `N`. With `alloc`, growth is fallible
/// and capped at `N`, like [`BoundedVec`](super::BoundedVec).
pub(crate) struct BoundedDeque<T, const N: usize> {
    #[cfg(not(feature = "alloc"))]
    inner: heapless::Deque<T, N>,
    #[cfg(feature = "alloc")]
    inner: alloc::collections::VecDeque<T>,
}

impl<T, const N: usize> BoundedDeque<T, N> {
    pub(crate) const fn new() -> Self {
        Self {
            #[cfg(not(feature = "alloc"))]
            inner: heapless::Deque::new(),
            #[cfg(feature = "alloc")]
            inner: alloc::collections::VecDeque::new(),
        }
    }

    /// Ensure room for `total` queued elements, so pushes up to that length
    /// cannot fail afterwards. Fails if `total > N` or the allocator is exhausted.
    pub(crate) fn reserve_to(&mut self, total: usize) -> Result<(), ()> {
        if total > N {
            return Err(());
        }
        #[cfg(feature = "alloc")]
        {
            let additional = total.saturating_sub(self.inner.len());
            if !self.try_grow(additional) {
                return Err(());
            }
        }
        Ok(())
    }

    #[cfg(feature = "alloc")]
    fn try_grow(&mut self, additional: usize) -> bool {
        let len = self.inner.len();
        let needed = len + additional;
        let cap = self.inner.capacity();
        if needed <= cap {
            return true;
        }
        let target = needed.max(cap.saturating_mul(2)).max(4).min(N);
        self.inner.try_reserve_exact(target - len).is_ok()
    }

    pub(crate) fn push_back(&mut self, value: T) -> Result<(), T> {
        if self.inner.len() == N {
            return Err(value);
        }
        #[cfg(not(feature = "alloc"))]
        return self.inner.push_back(value);
        #[cfg(feature = "alloc")]
        {
            if !self.try_grow(1) {
                return Err(value);
            }
            self.inner.push_back(value);
            Ok(())
        }
    }

    pub(crate) fn pop_front(&mut self) -> Option<T> {
        self.inner.pop_front()
    }

    pub(crate) fn front(&self) -> Option<&T> {
        self.inner.front()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn iter(&self) -> impl Iterator<Item = &T> {
        self.inner.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_fifo_reuses_space() {
        let mut q = BoundedDeque::<u8, 2>::new();
        q.push_back(1).unwrap();
        q.push_back(2).unwrap();
        assert_eq!(q.push_back(3), Err(3));
        assert_eq!(q.pop_front(), Some(1));
        q.push_back(3).unwrap();
        assert_eq!(q.pop_front(), Some(2));
        assert_eq!(q.pop_front(), Some(3));
        assert!(q.is_empty());
    }

    #[test]
    fn reserve_to_is_bounded_by_logical_capacity() {
        let mut q = BoundedDeque::<u64, 3>::new();
        assert!(q.reserve_to(4).is_err());
        q.reserve_to(3).unwrap();
        #[cfg(feature = "alloc")]
        assert!(q.inner.capacity() >= 3);
        for i in 0..3 {
            q.push_back(i).unwrap();
        }
        assert_eq!(q.push_back(3), Err(3));
    }
}
