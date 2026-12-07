use core::ops::{Deref, DerefMut};
use heapless::LenType;

/// A vector with a fixed logical capacity `N`.
///
/// Without `alloc` the storage is inline. With `alloc` it lives on the heap,
/// grows on demand, never grows past `N`, and every growth is fallible: a
/// failed allocation is reported through the same `Err` as a full vector, so
/// callers need only one resource-exhaustion path.
#[derive(Debug)]
pub(crate) struct BoundedVec<T, const N: usize, L: LenType = usize> {
    #[cfg(not(feature = "alloc"))]
    inner: heapless::Vec<T, N, L>,
    #[cfg(feature = "alloc")]
    inner: alloc::vec::Vec<T>,
    #[cfg(feature = "alloc")]
    len_type: core::marker::PhantomData<L>,
}

impl<T, const N: usize, L: LenType> BoundedVec<T, N, L> {
    pub(crate) const fn new() -> Self {
        Self {
            #[cfg(not(feature = "alloc"))]
            inner: heapless::Vec::new(),
            #[cfg(feature = "alloc")]
            inner: alloc::vec::Vec::new(),
            #[cfg(feature = "alloc")]
            len_type: core::marker::PhantomData,
        }
    }

    /// Ensure room for `total` elements, so growth up to that length cannot
    /// fail afterwards. Fails if `total > N` or the allocator is exhausted.
    pub(crate) fn reserve_to(&mut self, total: usize) -> Result<(), ()> {
        if total > N {
            return Err(());
        }
        #[cfg(feature = "alloc")]
        {
            let additional = total.saturating_sub(self.len());
            if !self.try_grow(additional) {
                return Err(());
            }
        }
        Ok(())
    }

    /// Make room for `additional` more elements (the caller has checked that
    /// the result stays within `N`). Grows geometrically but never past `N`,
    /// so heap use is bounded by the logical capacity.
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

    pub(crate) fn push(&mut self, value: T) -> Result<(), T> {
        if self.len() == N {
            return Err(value);
        }
        #[cfg(not(feature = "alloc"))]
        return self.inner.push(value);
        #[cfg(feature = "alloc")]
        {
            if !self.try_grow(1) {
                return Err(value);
            }
            self.inner.push(value);
            Ok(())
        }
    }

    pub(crate) fn insert(&mut self, index: usize, value: T) -> Result<(), T> {
        if self.len() == N || index > self.len() {
            return Err(value);
        }
        #[cfg(not(feature = "alloc"))]
        return self.inner.insert(index, value);
        #[cfg(feature = "alloc")]
        {
            if !self.try_grow(1) {
                return Err(value);
            }
            self.inner.insert(index, value);
            Ok(())
        }
    }

    pub(crate) fn remove(&mut self, index: usize) -> T {
        self.inner.remove(index)
    }

    pub(crate) fn clear(&mut self) {
        self.inner.clear();
    }

    pub(crate) fn truncate(&mut self, len: usize) {
        self.inner.truncate(len);
    }

    pub(crate) fn as_slice(&self) -> &[T] {
        self.inner.as_slice()
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [T] {
        self.inner.as_mut_slice()
    }
}

impl<T: Clone, const N: usize, L: LenType> BoundedVec<T, N, L> {
    pub(crate) fn extend_from_slice(&mut self, values: &[T]) -> Result<(), ()> {
        if values.len() > N - self.len() {
            return Err(());
        }
        #[cfg(not(feature = "alloc"))]
        return self.inner.extend_from_slice(values).map_err(|_| ());
        #[cfg(feature = "alloc")]
        {
            if !self.try_grow(values.len()) {
                return Err(());
            }
            self.inner.extend_from_slice(values);
            Ok(())
        }
    }

    pub(crate) fn resize(&mut self, len: usize, value: T) -> Result<(), ()> {
        if len > N {
            return Err(());
        }
        #[cfg(not(feature = "alloc"))]
        return self.inner.resize(len, value).map_err(|_| ());
        #[cfg(feature = "alloc")]
        {
            if !self.try_grow(len.saturating_sub(self.len())) {
                return Err(());
            }
            self.inner.resize(len, value);
            Ok(())
        }
    }
}

impl<T, const N: usize, L: LenType> Deref for BoundedVec<T, N, L> {
    type Target = [T];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl<T, const N: usize, L: LenType> DerefMut for BoundedVec<T, N, L> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_capacity_and_contents() {
        let mut v = BoundedVec::<u8, 3, u8>::new();
        v.extend_from_slice(&[1, 2]).unwrap();
        assert!(v.extend_from_slice(&[3, 4]).is_err());
        assert!(v.resize(4, 0).is_err());
        v.push(3).unwrap();
        assert_eq!(v.push(4), Err(4));
        assert_eq!(&*v, &[1, 2, 3]);
        v.truncate(1);
        v.resize(3, 9).unwrap();
        assert_eq!(&*v, &[1, 9, 9]);
        v.clear();
        assert!(v.is_empty());
    }

    #[test]
    fn reserve_to_is_bounded_by_logical_capacity() {
        let mut v = BoundedVec::<u16, 5, u8>::new();
        assert!(v.reserve_to(6).is_err());
        v.reserve_to(5).unwrap();
        #[cfg(feature = "alloc")]
        assert!(v.inner.capacity() >= 5);
        for i in 0..5 {
            v.push(i).unwrap();
        }
        assert_eq!(v.push(5), Err(5));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn heap_capacity_never_exceeds_logical_capacity() {
        let mut v = BoundedVec::<u8, 7>::new();
        for i in 0..7 {
            v.push(i).unwrap();
            assert!(v.inner.capacity() <= 7, "capacity {}", v.inner.capacity());
        }
        let mut w = BoundedVec::<u8, 1000>::new();
        w.extend_from_slice(&[1; 3]).unwrap();
        w.insert(0, 0).unwrap();
        w.resize(10, 2).unwrap();
        assert!(w.inner.capacity() < 1000);
        assert_eq!(&w[..5], &[0, 1, 1, 1, 2]);
    }
}
