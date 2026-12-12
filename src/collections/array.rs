use core::ops::{Deref, DerefMut};

/// A value usable in `const` contexts to fill fixed storage.
pub(crate) trait ConstDefault {
    const DEFAULT: Self;
}

impl ConstDefault for u8 {
    const DEFAULT: Self = 0;
}

impl ConstDefault for u32 {
    const DEFAULT: Self = 0;
}

/// Exactly `N` elements, for buffers whose size is set by a const generic.
///
/// Without `alloc` the elements are inline and always present. With `alloc`
/// construction allocates nothing and builds nothing on the stack: the
/// storage starts empty and [`allocate`](Self::allocate) fills it on the heap
/// in place. Until then it derefs to an empty slice.
pub(crate) struct FixedArray<T, const N: usize> {
    #[cfg(not(feature = "alloc"))]
    inner: [T; N],
    #[cfg(feature = "alloc")]
    inner: alloc::vec::Vec<T>,
}

impl<T: ConstDefault, const N: usize> FixedArray<T, N> {
    pub(crate) const fn new() -> Self {
        Self {
            #[cfg(not(feature = "alloc"))]
            inner: [const { T::DEFAULT }; N],
            #[cfg(feature = "alloc")]
            inner: alloc::vec::Vec::new(),
        }
    }

    /// Make all `N` elements present, so indexing up to `N` cannot fail
    /// afterwards. Does nothing without `alloc` or once allocated, and fails
    /// only if the allocator is exhausted.
    pub(crate) fn allocate(&mut self) -> Result<(), ()> {
        #[cfg(feature = "alloc")]
        if self.inner.len() < N {
            self.inner
                .try_reserve_exact(N - self.inner.len())
                .map_err(|_| ())?;
            self.inner.resize_with(N, || T::DEFAULT);
        }
        Ok(())
    }

    /// Free the storage (`alloc` only), so it derefs to an empty slice
    /// until the next [`allocate`](Self::allocate). Does nothing without
    /// `alloc`, where the elements are inline.
    pub(crate) fn release(&mut self) {
        #[cfg(feature = "alloc")]
        {
            self.inner = alloc::vec::Vec::new();
        }
    }
}

impl<T, const N: usize> Deref for FixedArray<T, N> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.inner
    }
}

impl<T, const N: usize> DerefMut for FixedArray<T, N> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.inner
    }
}

impl<'a, T, const N: usize> IntoIterator for &'a FixedArray<T, N> {
    type Item = &'a T;
    type IntoIter = core::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a, T, const N: usize> IntoIterator for &'a mut FixedArray<T, N> {
    type Item = &'a mut T;
    type IntoIter = core::slice::IterMut<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocate_makes_all_elements_present() {
        let mut a = FixedArray::<u8, 5>::new();
        #[cfg(feature = "alloc")]
        assert!(a.is_empty());
        a.allocate().unwrap();
        assert_eq!(&*a, &[0; 5]);
        a[4] = 7;
        // Allocating again keeps the contents.
        a.allocate().unwrap();
        assert_eq!(&*a, &[0, 0, 0, 0, 7]);
        #[cfg(feature = "alloc")]
        assert_eq!(a.inner.capacity(), 5);
        a.release();
        #[cfg(feature = "alloc")]
        assert!(a.is_empty() && a.inner.capacity() == 0);
        #[cfg(not(feature = "alloc"))]
        assert_eq!(a.len(), 5);
        a.allocate().unwrap();
        assert_eq!(a.len(), 5);
    }

    #[test]
    fn construction_is_const() {
        static A: FixedArray<u8, 3> = FixedArray::new();
        assert!(A.iter().all(|&b| b == 0));
    }
}
