//! Connection slots and fixed/allocator-backed storage.

use crate::connection::Connection;
use crate::types::PathId;

/// A connection plus the addresses of its peer. `S`, `B`, `P`, `D` and `M`
/// match the capacities of [`Connection`].
pub struct Slot<
    'a,
    A,
    const S: usize,
    const B: usize,
    const P: usize = 48,
    const D: usize = 0,
    const M: usize = 0,
    const H: usize = 0,
> {
    pub conn: Connection<'a, S, B, P, D, M, H>,
    /// Address of the connection's active network path.
    pub peer: Option<A>,
    pub(super) generation: u64,
    /// The network path that `peer` belongs to.
    peer_path: PathId,
    /// The address `peer` may move to.
    candidate_peer: Option<(PathId, A)>,
    /// Each additional multipath path can have an address of its own, and
    /// another that it may move to.
    path_peers: [[Option<(PathId, A)>; 2]; M],
    /// Addresses that a NAT traversal attempt probes, or is probed from.
    punch_peers: [[Option<(PathId, A)>; 2]; H],
    next_path: u64,
}

impl<
    'a,
    A,
    const S: usize,
    const B: usize,
    const P: usize,
    const D: usize,
    const M: usize,
    const H: usize,
> Slot<'a, A, S, B, P, D, M, H>
{
    pub const EMPTY: Self = Self {
        conn: Connection::new(),
        peer: None,
        generation: 0,
        peer_path: PathId::INITIAL,
        candidate_peer: None,
        path_peers: [const { [None, None] }; M],
        punch_peers: [const { [None, None] }; H],
        next_path: 1,
    };
}

impl<
    'a,
    A: Copy + PartialEq,
    const S: usize,
    const B: usize,
    const P: usize,
    const D: usize,
    const M: usize,
    const H: usize,
> Slot<'a, A, S, B, P, D, M, H>
{
    /// Take the slot for a new connection from `peer`.
    pub(super) fn start(&mut self, peer: A, generation: u64) {
        self.peer = Some(peer);
        self.generation = generation;
        self.peer_path = PathId::INITIAL;
        self.candidate_peer = None;
        self.path_peers = [const { [None, None] }; M];
        self.punch_peers = [const { [None, None] }; H];
        self.next_path = 1;
    }

    fn others(&self) -> impl Iterator<Item = (PathId, A)> + '_ {
        let paths = self.path_peers.iter().chain(&self.punch_peers).flatten();
        core::iter::once(&self.candidate_peer)
            .chain(paths)
            .flatten()
            .copied()
    }

    fn others_mut(&mut self) -> impl Iterator<Item = &mut Option<(PathId, A)>> {
        let paths = self.path_peers.iter_mut().chain(&mut self.punch_peers);
        core::iter::once(&mut self.candidate_peer).chain(paths.flatten())
    }

    /// The network path that `peer` belongs to.
    pub(super) fn peer_path(&self) -> PathId {
        self.peer_path
    }

    /// The network path of a known peer address.
    pub(super) fn path_of(&self, address: A) -> Option<PathId> {
        if self.peer == Some(address) {
            return Some(self.peer_path);
        }
        self.others().find(|&(_, a)| a == address).map(|(id, _)| id)
    }

    pub(super) fn address_of(&self, path: PathId) -> Option<A> {
        if path == self.peer_path {
            return self.peer;
        }
        self.others().find(|&(id, _)| id == path).map(|(_, a)| a)
    }

    /// An ID for the network path of an address not seen before, if there is
    /// room for one. Not recorded until [`learn`](Self::learn).
    pub(super) fn new_path(&mut self) -> Option<PathId> {
        let room = self.others_mut().any(|p| p.is_none());
        (room && self.next_path != u64::MAX).then_some(PathId(self.next_path))
    }

    /// Record the address of the path that [`new_path`](Self::new_path) returned.
    pub(super) fn learn(&mut self, path: PathId, address: A) {
        self.next_path += 1;
        if let Some(free) = self.others_mut().find(|p| p.is_none()) {
            *free = Some((path, address));
        }
    }

    /// Follow the connection: `peer` is the address of its active path, and
    /// addresses that it stopped using are forgotten.
    pub(super) fn sync_paths(&mut self) {
        let active = self.conn.active_path();
        if active != self.peer_path
            && let Some(address) = self.address_of(active)
            && let Some(old) = self.peer.replace(address)
        {
            let old = (core::mem::replace(&mut self.peer_path, active), old);
            for p in self.others_mut() {
                if p.is_some_and(|(id, _)| id == active) {
                    *p = Some(old);
                }
            }
        }
        let Self {
            conn,
            candidate_peer,
            path_peers,
            punch_peers,
            ..
        } = self;
        let paths = path_peers.iter_mut().chain(punch_peers).flatten();
        for p in core::iter::once(candidate_peer).chain(paths) {
            if p.is_some_and(|(id, _)| !conn.uses_network_path(id)) {
                *p = None;
            }
        }
    }
}

/// Where an [`Endpoint`](super::Endpoint) keeps its connections.
#[allow(clippy::len_without_is_empty)]
pub trait SlotStore<
    'a,
    A,
    const S: usize,
    const B: usize,
    const P: usize = 48,
    const D: usize = 0,
    const M: usize = 0,
    const H: usize = 0,
>
{
    /// Number of slot indices (occupied or not).
    fn len(&self) -> usize;
    /// The connection at `i`, if that slot is in use.
    fn get(&mut self, i: usize) -> Option<&mut Slot<'a, A, S, B, P, D, M, H>>;
    fn get_ref(&self, i: usize) -> Option<&Slot<'a, A, S, B, P, D, M, H>>;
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
    const M: usize = 0,
    const H: usize = 0,
> {
    slots: [Slot<'a, A, S, B, P, D, M, H>; N],
    used: [bool; N],
}

impl<
    'a,
    A,
    const N: usize,
    const S: usize,
    const B: usize,
    const P: usize,
    const D: usize,
    const M: usize,
    const H: usize,
> ArrayStore<'a, A, N, S, B, P, D, M, H>
{
    pub const fn new() -> Self {
        Self {
            slots: [const { Slot::EMPTY }; N],
            used: [false; N],
        }
    }
}

impl<
    'a,
    A,
    const N: usize,
    const S: usize,
    const B: usize,
    const P: usize,
    const D: usize,
    const M: usize,
    const H: usize,
> Default for ArrayStore<'a, A, N, S, B, P, D, M, H>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<
    'a,
    A,
    const N: usize,
    const S: usize,
    const B: usize,
    const P: usize,
    const D: usize,
    const M: usize,
    const H: usize,
> SlotStore<'a, A, S, B, P, D, M, H> for ArrayStore<'a, A, N, S, B, P, D, M, H>
{
    fn len(&self) -> usize {
        N
    }
    fn get(&mut self, i: usize) -> Option<&mut Slot<'a, A, S, B, P, D, M, H>> {
        if *self.used.get(i)? {
            Some(&mut self.slots[i])
        } else {
            None
        }
    }
    fn get_ref(&self, i: usize) -> Option<&Slot<'a, A, S, B, P, D, M, H>> {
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
pub struct HeapStore<
    'a,
    A,
    const S: usize,
    const B: usize,
    const P: usize = 48,
    const D: usize = 0,
    const M: usize = 0,
    const H: usize = 0,
> {
    // A one-element boxed slice per slot: unlike `Box::new`, it can be
    // allocated fallibly on stable Rust without `unsafe`.
    slots: alloc::vec::Vec<Option<alloc::boxed::Box<[Slot<'a, A, S, B, P, D, M, H>]>>>,
    max: usize,
}

#[cfg(feature = "alloc")]
impl<
    'a,
    A,
    const S: usize,
    const B: usize,
    const P: usize,
    const D: usize,
    const M: usize,
    const H: usize,
> HeapStore<'a, A, S, B, P, D, M, H>
{
    pub const fn new(max: usize) -> Self {
        Self {
            slots: alloc::vec::Vec::new(),
            max,
        }
    }

    fn try_alloc_slot() -> Option<alloc::boxed::Box<[Slot<'a, A, S, B, P, D, M, H>]>> {
        let mut v = alloc::vec::Vec::new();
        v.try_reserve_exact(1).ok()?;
        v.push(Slot::EMPTY);
        // Exact capacity, so this does not reallocate.
        Some(v.into_boxed_slice())
    }
}

#[cfg(feature = "alloc")]
impl<
    'a,
    A,
    const S: usize,
    const B: usize,
    const P: usize,
    const D: usize,
    const M: usize,
    const H: usize,
> SlotStore<'a, A, S, B, P, D, M, H> for HeapStore<'a, A, S, B, P, D, M, H>
{
    fn len(&self) -> usize {
        self.slots.len()
    }
    fn get(&mut self, i: usize) -> Option<&mut Slot<'a, A, S, B, P, D, M, H>> {
        self.slots.get_mut(i)?.as_deref_mut()?.first_mut()
    }
    fn get_ref(&self, i: usize) -> Option<&Slot<'a, A, S, B, P, D, M, H>> {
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
