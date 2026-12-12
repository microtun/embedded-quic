//! Connection slots and fixed/allocator-backed storage.

use crate::connection::Connection;
use crate::types::PathId;

/// A connection plus the address of its peer. `S`, `B`, `P` and `D` match
/// the capacities of [`Connection`].
pub struct Slot<'a, A, const S: usize, const B: usize, const P: usize = 48, const D: usize = 0> {
    pub conn: Connection<'a, S, B, P, D>,
    pub peer: Option<A>,
    pub(super) generation: u64,
    pub(super) candidate_peer: Option<(PathId, A)>,
    pub(super) next_path: u64,
}

impl<'a, A, const S: usize, const B: usize, const P: usize, const D: usize>
    Slot<'a, A, S, B, P, D>
{
    pub const EMPTY: Self = Self {
        conn: Connection::new(),
        peer: None,
        generation: 0,
        candidate_peer: None,
        next_path: 1,
    };
}

/// Where an [`Endpoint`](super::Endpoint) keeps its connections.
#[allow(clippy::len_without_is_empty)]
pub trait SlotStore<'a, A, const S: usize, const B: usize, const P: usize = 48, const D: usize = 0>
{
    /// Number of slot indices (occupied or not).
    fn len(&self) -> usize;
    /// The connection at `i`, if that slot is in use.
    fn get(&mut self, i: usize) -> Option<&mut Slot<'a, A, S, B, P, D>>;
    fn get_ref(&self, i: usize) -> Option<&Slot<'a, A, S, B, P, D>>;
    /// Reserve an unused slot, returning its index.
    fn insert(&mut self) -> Option<usize>;
    /// Release a slot.
    fn remove(&mut self, i: usize);
}

/// Fixed array of `N` connection slots, reserved up front.
/// No allocator is needed without the `alloc` feature. With `alloc` enabled,
/// each slot is a few kilobytes and a connection's buffers are allocated on
/// the heap when it is accepted.
pub struct ArrayStore<
    'a,
    A,
    const N: usize,
    const S: usize,
    const B: usize,
    const P: usize = 48,
    const D: usize = 0,
> {
    slots: [Slot<'a, A, S, B, P, D>; N],
    used: [bool; N],
}

impl<'a, A, const N: usize, const S: usize, const B: usize, const P: usize, const D: usize>
    ArrayStore<'a, A, N, S, B, P, D>
{
    pub const fn new() -> Self {
        Self {
            slots: [const { Slot::EMPTY }; N],
            used: [false; N],
        }
    }
}

impl<'a, A, const N: usize, const S: usize, const B: usize, const P: usize, const D: usize> Default
    for ArrayStore<'a, A, N, S, B, P, D>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<'a, A, const N: usize, const S: usize, const B: usize, const P: usize, const D: usize>
    SlotStore<'a, A, S, B, P, D> for ArrayStore<'a, A, N, S, B, P, D>
{
    fn len(&self) -> usize {
        N
    }
    fn get(&mut self, i: usize) -> Option<&mut Slot<'a, A, S, B, P, D>> {
        if *self.used.get(i)? {
            Some(&mut self.slots[i])
        } else {
            None
        }
    }
    fn get_ref(&self, i: usize) -> Option<&Slot<'a, A, S, B, P, D>> {
        if *self.used.get(i)? {
            Some(&self.slots[i])
        } else {
            None
        }
    }
    fn insert(&mut self) -> Option<usize> {
        let i = self.used.iter().position(|u| !u)?;
        self.used[i] = true;
        self.slots[i].peer = None;
        Some(i)
    }
    fn remove(&mut self, i: usize) {
        self.slots[i].conn.release_slot_secrets();
        self.used[i] = false;
        self.slots[i].peer = None;
    }
}

/// Connections allocated on demand, up to `max` at once (requires `alloc`).
///
/// Allocation is fallible: if the allocator cannot provide a slot or a
/// connection's buffers, the endpoint drops the datagram instead of aborting.
/// A slot is a few kilobytes; the connection's buffers are allocated on the
/// heap when it is accepted.
#[cfg(feature = "alloc")]
pub struct HeapStore<'a, A, const S: usize, const B: usize, const P: usize = 48, const D: usize = 0>
{
    // A one-element boxed slice per slot: unlike `Box::new`, it can be
    // allocated fallibly on stable Rust without `unsafe`.
    slots: alloc::vec::Vec<Option<alloc::boxed::Box<[Slot<'a, A, S, B, P, D>]>>>,
    max: usize,
}

#[cfg(feature = "alloc")]
impl<'a, A, const S: usize, const B: usize, const P: usize, const D: usize>
    HeapStore<'a, A, S, B, P, D>
{
    pub const fn new(max: usize) -> Self {
        Self {
            slots: alloc::vec::Vec::new(),
            max,
        }
    }

    fn try_alloc_slot() -> Option<alloc::boxed::Box<[Slot<'a, A, S, B, P, D>]>> {
        let mut v = alloc::vec::Vec::new();
        v.try_reserve_exact(1).ok()?;
        v.push(Slot::EMPTY);
        // Exact capacity, so this does not reallocate.
        Some(v.into_boxed_slice())
    }
}

#[cfg(feature = "alloc")]
impl<'a, A, const S: usize, const B: usize, const P: usize, const D: usize>
    SlotStore<'a, A, S, B, P, D> for HeapStore<'a, A, S, B, P, D>
{
    fn len(&self) -> usize {
        self.slots.len()
    }
    fn get(&mut self, i: usize) -> Option<&mut Slot<'a, A, S, B, P, D>> {
        self.slots.get_mut(i)?.as_deref_mut()?.first_mut()
    }
    fn get_ref(&self, i: usize) -> Option<&Slot<'a, A, S, B, P, D>> {
        self.slots.get(i)?.as_deref()?.first()
    }
    fn insert(&mut self) -> Option<usize> {
        let free = self.slots.iter().position(|s| s.is_none());
        let live = self.slots.iter().filter(|s| s.is_some()).count();
        if live >= self.max {
            return None;
        }
        if free.is_none() {
            self.slots.try_reserve(1).ok()?;
        }
        let b = Self::try_alloc_slot()?;
        match free {
            Some(i) => {
                self.slots[i] = Some(b);
                Some(i)
            }
            None => {
                self.slots.push(Some(b));
                Some(self.slots.len() - 1)
            }
        }
    }
    fn remove(&mut self, i: usize) {
        if let Some(s) = self.slots.get_mut(i) {
            *s = None;
        }
        while matches!(self.slots.last(), Some(None)) {
            self.slots.pop();
        }
    }
}
