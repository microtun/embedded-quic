//! Server-side datagram routing: stateless helpers plus a thin [`Endpoint`].
//!
//! Use the helpers ([`peek`], [`write_version_negotiation`]) if you manage
//! connections yourself, or [`Endpoint`] to have them routed for you.

use crate::config::Config;
use crate::connection::{Connection, Event, MIN_STATELESS_RESET_LEN};
use crate::crypto;
use crate::packet::{self, HeaderForm, LongType, MIN_INITIAL_SIZE, VERSION_1, VERSION_2, Version};
use crate::transport_params::MAX_UDP_PAYLOAD_SIZE;
use crate::types::{
    ConnectionId, Instant, LOCAL_CID_LEN, MAX_CID_LEN, MIN_INITIAL_DCID_LEN, PathId,
};
use core::hash::{Hash, Hasher};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

/// Routing-relevant facts about a received datagram (its first packet).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// QUIC Initial: may create a new connection if no existing one matches `dcid`.
    /// `acceptable` is true if it meets the size/CID-length rules for a new connection.
    Initial {
        dcid: ConnectionId,
        acceptable: bool,
    },
    /// Any other supported QUIC packet for connection `dcid`.
    Existing { dcid: ConnectionId },
    /// A long header with an unsupported version; answer with
    /// [`write_version_negotiation`] if `respond` is true.
    UnsupportedVersion { respond: bool },
    /// Not routable (garbage, Version Negotiation, ...): drop.
    Drop,
}

/// Classify a datagram without decrypting it.
pub fn peek(datagram: &[u8]) -> Route {
    let Ok(h) = packet::parse_header(datagram, LOCAL_CID_LEN) else {
        return Route::Drop;
    };
    let dcid = ConnectionId::new(h.dcid).unwrap_or_default();
    match h.form {
        HeaderForm::Long {
            ty: LongType::Initial,
            ..
        } => Route::Initial {
            dcid,
            acceptable: datagram.len() >= MIN_INITIAL_SIZE && h.dcid.len() >= MIN_INITIAL_DCID_LEN,
        },
        HeaderForm::Long { .. } | HeaderForm::Short => Route::Existing { dcid },
        HeaderForm::UnsupportedVersion { .. } => Route::UnsupportedVersion {
            respond: datagram.len() >= MIN_INITIAL_SIZE,
        },
        HeaderForm::VersionNegotiation => Route::Drop,
    }
}

/// Write a Version Negotiation packet answering `datagram` (RFC 9000 §17.2.1),
/// advertising QUIC v1 and v2. Returns the length, or `None` if `datagram` is not a
/// long-header packet or `out` is too small.
pub fn write_version_negotiation(datagram: &[u8], out: &mut [u8]) -> Option<usize> {
    // Invariant prefix: first byte, four-byte version, two CID lengths (§17.2.1).
    if datagram.len() < 7 || datagram[0] & packet::LONG_HEADER_BIT == 0 {
        return None;
    }
    let dl = datagram[5] as usize;
    let dcid = datagram.get(6..6 + dl)?;
    let sl = *datagram.get(6 + dl)? as usize;
    let scid = datagram.get(7 + dl..7 + dl + sl)?;
    // Three four-byte versions follow the swapped connection IDs.
    let n = 1 + 4 + 1 + sl + 1 + dl + 12;
    if out.len() < n {
        return None;
    }
    // VN sets the header-form bit; other bits are unused. Preserve the existing
    // deterministic variation of those unused bits (RFC 9000 §17.2.1).
    out[0] = packet::LONG_HEADER_BIT | (datagram[0] & !packet::LONG_HEADER_BIT) ^ 0x2a;
    out[1..5].fill(0);
    out[5] = sl as u8;
    out[6..6 + sl].copy_from_slice(scid);
    out[6 + sl] = dl as u8;
    out[7 + sl..7 + sl + dl].copy_from_slice(dcid);
    let at = 7 + sl + dl;
    out[at..at + 4].copy_from_slice(&VERSION_1.to_be_bytes());
    out[at + 4..at + 8].copy_from_slice(&VERSION_2.to_be_bytes());
    // a reserved "greasing" version (RFC 9000 §15) so clients don't ossify
    out[at + 8..at + 12].copy_from_slice(&0x1a2a_3a4au32.to_be_bytes());
    Some(n)
}

/// Stateless Retry (RFC 9000 §8.1.2) for servers.
///
/// Without Retry, any spoofed Initial makes the server run a full
/// handshake (key exchange and signature) and hold a connection slot
/// until the handshake times out. With Retry, a new client must first echo a
/// token that only reaches its real address, so off-path attackers can neither
/// spend server CPU nor fill slots. The cost is one extra round trip.
///
/// Tokens are `marker || issued_at || odcid` authenticated with
/// HMAC-SHA256 over the client address, QUIC version and Retry Source Connection ID.
/// Use a fresh random key at every boot (from the TRNG); tokens then never
/// outlive a restart.
pub struct RetryTokens {
    key: [u8; 32],
    lifetime_us: u64,
}

/// Default validity of a Retry token.
pub const RETRY_TOKEN_LIFETIME_MS: u64 = 10_000;
// Local Retry token format discriminator, not a standardized QUIC token field.
const TOKEN_MARKER: u8 = 0x6d;
// Local truncated HMAC-SHA256 length, distinct from the QUIC Retry integrity tag.
const TOKEN_MAC_LEN: usize = 16;
// Marker (1), issuance timestamp (8), and original DCID length (1).
const TOKEN_PREFIX_LEN: usize = 1 + 8 + 1;
/// Longest token we issue: marker, issued_at, odcid length + odcid, MAC.
pub const MAX_RETRY_TOKEN_LEN: usize = TOKEN_PREFIX_LEN + MAX_CID_LEN + TOKEN_MAC_LEN;
/// Longest Retry packet we write (so a reply buffer of this size always suffices).
pub const MAX_RETRY_PACKET_LEN: usize =
    1 + 4 + 1 + MAX_CID_LEN + 1 + LOCAL_CID_LEN + MAX_RETRY_TOKEN_LEN + crypto::TAG_LEN;

/// Result of checking the token in a client Initial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenCheck {
    /// No token, or one we did not issue (e.g. a NEW_TOKEN token from
    /// elsewhere): answer with a Retry.
    Absent,
    /// A token we issued for this address and connection ID; carries the
    /// client's original Destination Connection ID for
    /// [`Connection::accept_retried`].
    Valid(ConnectionId),
    /// Looks like ours but is forged, expired or for another address/CID:
    /// drop it (the client will not accept a second Retry).
    Invalid,
}

struct MacHasher(Hmac<Sha256>);
impl Hasher for MacHasher {
    fn finish(&self) -> u64 {
        0
    }
    fn write(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
}

impl RetryTokens {
    /// `key` must be secret and random (draw it from the TRNG at startup).
    pub const fn new(key: [u8; 32]) -> Self {
        Self {
            key,
            lifetime_us: RETRY_TOKEN_LIFETIME_MS * 1000,
        }
    }

    pub const fn with_lifetime_ms(mut self, ms: u64) -> Self {
        self.lifetime_us = ms.saturating_mul(1000);
        self
    }

    fn mac<A: Hash>(
        &self,
        version: u32,
        from: &A,
        retry_scid: &[u8],
        body: &[u8],
    ) -> [u8; TOKEN_MAC_LEN] {
        let mut h =
            MacHasher(<Hmac<Sha256> as KeyInit>::new_from_slice(&self.key).expect("hmac key"));
        h.0.update(b"mquic retry token v1");
        h.0.update(&version.to_be_bytes());
        h.0.update(&[body.len() as u8]);
        h.0.update(body);
        h.0.update(&[retry_scid.len() as u8]);
        h.0.update(retry_scid);
        from.hash(&mut h);
        let full = h.0.finalize().into_bytes();
        let mut out = [0u8; TOKEN_MAC_LEN];
        out.copy_from_slice(&full[..TOKEN_MAC_LEN]);
        out
    }

    /// Write a Retry packet answering the client Initial `datagram` from
    /// `from`, with `retry_scid` (random) as its Source Connection ID.
    /// Returns its length, or `None` if `datagram` is not a supported Initial or
    /// `out` is shorter than [`MAX_RETRY_PACKET_LEN`].
    pub fn write_retry<A: Hash>(
        &self,
        now: Instant,
        from: &A,
        datagram: &[u8],
        retry_scid: &[u8; LOCAL_CID_LEN],
        out: &mut [u8],
    ) -> Option<usize> {
        let h = packet::parse_header(datagram, LOCAL_CID_LEN).ok()?;
        let HeaderForm::Long {
            ty: LongType::Initial,
            version,
        } = h.form
        else {
            return None;
        };
        let wire_version = Version::from_wire(version)?;
        if h.dcid == retry_scid || out.len() < MAX_RETRY_PACKET_LEN {
            return None;
        }
        let mut body = [0u8; MAX_RETRY_TOKEN_LEN - TOKEN_MAC_LEN];
        body[0] = TOKEN_MARKER;
        body[1..9].copy_from_slice(&now.as_micros().to_be_bytes());
        body[9] = h.dcid.len() as u8;
        body[TOKEN_PREFIX_LEN..TOKEN_PREFIX_LEN + h.dcid.len()].copy_from_slice(h.dcid);
        let body = &body[..TOKEN_PREFIX_LEN + h.dcid.len()];
        let mac = self.mac(version, from, retry_scid, body);

        let mut n = 0;
        let mut put = |b: &[u8]| {
            out[n..n + b.len()].copy_from_slice(b);
            n += b.len();
        };
        // Long-header form, fixed bit, Retry type, zero unused low bits (§17.2.5).
        put(&[packet::LONG_HEADER_BIT
            | packet::FIXED_BIT
            | (wire_version.long_type(LongType::Retry) << packet::LONG_TYPE_SHIFT)]);
        put(&version.to_be_bytes());
        put(&[h.scid.len() as u8]);
        put(h.scid);
        put(&[LOCAL_CID_LEN as u8]);
        put(retry_scid);
        put(body);
        put(&mac);
        let tag = crypto::retry_tag_for_version(wire_version, h.dcid, &out[..n])?;
        out[n..n + crypto::TAG_LEN].copy_from_slice(&tag);
        Some(n + crypto::TAG_LEN)
    }

    /// Check the token of the client Initial `datagram` from `from`.
    pub fn validate<A: Hash>(&self, now: Instant, from: &A, datagram: &[u8]) -> TokenCheck {
        let Ok(h) = packet::parse_header(datagram, LOCAL_CID_LEN) else {
            return TokenCheck::Invalid;
        };
        let HeaderForm::Long {
            ty: LongType::Initial,
            version,
        } = h.form
        else {
            return TokenCheck::Invalid;
        };
        let t = h.token;
        if t.is_empty() || t[0] != TOKEN_MARKER || t.len() < TOKEN_PREFIX_LEN + TOKEN_MAC_LEN {
            return TokenCheck::Absent;
        }
        let ol = t[9] as usize;
        if !(MIN_INITIAL_DCID_LEN..=MAX_CID_LEN).contains(&ol)
            || t.len() != TOKEN_PREFIX_LEN + ol + TOKEN_MAC_LEN
        {
            return TokenCheck::Absent;
        }
        let (body, mac) = t.split_at(TOKEN_PREFIX_LEN + ol);
        if !crypto::ct_eq(&self.mac(version, from, h.dcid, body), mac) {
            return TokenCheck::Invalid;
        }
        let issued = u64::from_be_bytes(body[1..9].try_into().unwrap());
        if issued > now.as_micros() || now.as_micros() - issued > self.lifetime_us {
            return TokenCheck::Invalid;
        }
        match ConnectionId::new(&body[TOKEN_PREFIX_LEN..]) {
            Some(odcid) => TokenCheck::Valid(odcid),
            None => TokenCheck::Invalid,
        }
    }
}

impl Drop for RetryTokens {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// A connection plus the address of its peer. `S`, `B`, `P`, and `M` match
/// the capacities of [`Connection`].
pub struct Slot<'a, A, const S: usize, const B: usize, const P: usize = 48, const M: usize = 256> {
    pub conn: Connection<'a, S, B, P, M>,
    pub peer: Option<A>,
    generation: u64,
    candidate_peer: Option<(PathId, A)>,
    next_path: u64,
}

impl<'a, A, const S: usize, const B: usize, const P: usize, const M: usize>
    Slot<'a, A, S, B, P, M>
{
    pub const EMPTY: Self = Self {
        conn: Connection::new(),
        peer: None,
        generation: 0,
        candidate_peer: None,
        next_path: 1,
    };
}

/// Where an [`Endpoint`] keeps its connections.
#[allow(clippy::len_without_is_empty)]
pub trait SlotStore<
    'a,
    A,
    const S: usize,
    const B: usize,
    const P: usize = 48,
    const M: usize = 256,
>
{
    /// Number of slot indices (occupied or not).
    fn len(&self) -> usize;
    /// The connection at `i`, if that slot is in use.
    fn get(&mut self, i: usize) -> Option<&mut Slot<'a, A, S, B, P, M>>;
    fn get_ref(&self, i: usize) -> Option<&Slot<'a, A, S, B, P, M>>;
    /// Reserve an unused slot, returning its index.
    fn insert(&mut self) -> Option<usize>;
    /// Release a slot.
    fn remove(&mut self, i: usize);
}

/// Fixed array of `N` connection slots, reserved up front.
/// No allocator is needed without the `alloc` feature; with `alloc` enabled,
/// the connections themselves use allocator-backed bounded collections.
pub struct ArrayStore<
    'a,
    A,
    const N: usize,
    const S: usize,
    const B: usize,
    const P: usize = 48,
    const M: usize = 256,
> {
    slots: [Slot<'a, A, S, B, P, M>; N],
    used: [bool; N],
}

impl<'a, A, const N: usize, const S: usize, const B: usize, const P: usize, const M: usize>
    ArrayStore<'a, A, N, S, B, P, M>
{
    pub const fn new() -> Self {
        Self {
            slots: [const { Slot::EMPTY }; N],
            used: [false; N],
        }
    }
}

impl<'a, A, const N: usize, const S: usize, const B: usize, const P: usize, const M: usize> Default
    for ArrayStore<'a, A, N, S, B, P, M>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<'a, A, const N: usize, const S: usize, const B: usize, const P: usize, const M: usize>
    SlotStore<'a, A, S, B, P, M> for ArrayStore<'a, A, N, S, B, P, M>
{
    fn len(&self) -> usize {
        N
    }
    fn get(&mut self, i: usize) -> Option<&mut Slot<'a, A, S, B, P, M>> {
        if *self.used.get(i)? {
            Some(&mut self.slots[i])
        } else {
            None
        }
    }
    fn get_ref(&self, i: usize) -> Option<&Slot<'a, A, S, B, P, M>> {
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
/// Construction can require an intermediate stack allocation depending on optimization.
#[cfg(feature = "alloc")]
pub struct HeapStore<
    'a,
    A,
    const S: usize,
    const B: usize,
    const P: usize = 48,
    const M: usize = 256,
> {
    slots: alloc::vec::Vec<Option<alloc::boxed::Box<Slot<'a, A, S, B, P, M>>>>,
    max: usize,
}

#[cfg(feature = "alloc")]
impl<'a, A, const S: usize, const B: usize, const P: usize, const M: usize>
    HeapStore<'a, A, S, B, P, M>
{
    pub const fn new(max: usize) -> Self {
        Self {
            slots: alloc::vec::Vec::new(),
            max,
        }
    }
}

#[cfg(feature = "alloc")]
impl<'a, A, const S: usize, const B: usize, const P: usize, const M: usize>
    SlotStore<'a, A, S, B, P, M> for HeapStore<'a, A, S, B, P, M>
{
    fn len(&self) -> usize {
        self.slots.len()
    }
    fn get(&mut self, i: usize) -> Option<&mut Slot<'a, A, S, B, P, M>> {
        self.slots.get_mut(i)?.as_deref_mut()
    }
    fn get_ref(&self, i: usize) -> Option<&Slot<'a, A, S, B, P, M>> {
        self.slots.get(i)?.as_deref()
    }
    fn insert(&mut self) -> Option<usize> {
        let free = self.slots.iter().position(|s| s.is_none());
        let live = self.slots.iter().filter(|s| s.is_some()).count();
        if live >= self.max {
            return None;
        }
        let mut b = alloc::boxed::Box::<Slot<'a, A, S, B, P, M>>::new_uninit();
        b.write(Slot::EMPTY);
        // SAFETY: fully initialised just above.
        let b = unsafe { b.assume_init() };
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

/// Handle to a connection inside an [`Endpoint`]. The first field is the
/// slot index, the second is a generation. Do not construct handles manually.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ConnHandle(pub usize, pub u64);

/// Outcome of [`Endpoint::handle_datagram`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handled {
    /// Delivered to an existing connection.
    Delivered(ConnHandle),
    /// A new connection was created.
    Accepted(ConnHandle),
    /// A Version Negotiation or Retry reply of this length was written to
    /// `reply`; send it back to the datagram's source.
    Reply(usize),
    /// Dropped (unroutable, or no free connection slot).
    Dropped,
}

/// Bounded server admission policy. Counts new Initial attempts, not existing connections.
/// Address identity is the endpoint's `A` (often an IP/port pair).
#[derive(Clone, Copy, Debug)]
pub struct AdmissionLimits {
    pub max_pending: usize,
    pub max_pending_per_address: usize,
    pub attempts_per_second: u32,
    pub attempts_per_address_per_second: u32,
}
impl AdmissionLimits {
    pub const DEFAULT: Self = Self {
        max_pending: 8,
        max_pending_per_address: 2,
        attempts_per_second: 32,
        attempts_per_address_per_second: 8,
    };
}
impl Default for AdmissionLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

const ADMISSION_ADDRESSES: usize = 16;
const ADMISSION_WINDOW_US: u64 = 1_000_000;

/// A server endpoint: routes datagrams to connections by connection ID.
///
/// `A` is your address type (e.g. `SocketAddr`, or an IP/port tuple).
/// Connections are released after their [`Event::Closed`] has been returned
/// by [`poll_event`](Self::poll_event). The capacity parameters `S`, `B`, `P`,
/// and `M` must match the store and use the same units as [`Connection`].
pub struct Endpoint<
    'a,
    A,
    St,
    const S: usize = 4,
    const B: usize = 2048,
    const P: usize = 48,
    const M: usize = 256,
> {
    cfg: &'a Config<'a>,
    store: St,
    retry: Option<RetryTokens>,
    admission: AdmissionLimits,
    admission_window: Instant,
    admission_count: u32,
    admission_addresses: [Option<(A, u32)>; ADMISSION_ADDRESSES],
    rr: usize,
    next_generation: u64,
    _a: core::marker::PhantomData<A>,
}

impl<
    'a,
    A: Copy + PartialEq + Hash,
    St,
    const S: usize,
    const B: usize,
    const P: usize,
    const M: usize,
> Endpoint<'a, A, St, S, B, P, M>
where
    St: SlotStore<'a, A, S, B, P, M>,
{
    pub const fn new(cfg: &'a Config<'a>, store: St) -> Self {
        Self {
            cfg,
            store,
            retry: None,
            admission: AdmissionLimits::DEFAULT,
            admission_window: Instant(0),
            admission_count: 0,
            admission_addresses: [None; ADMISSION_ADDRESSES],
            rr: 0,
            next_generation: 1,
            _a: core::marker::PhantomData,
        }
    }

    /// Require new clients to complete a stateless Retry before any
    /// handshake work or slot is spent on them. Strongly recommended for
    /// servers reachable from untrusted networks. Pass `None` to disable.
    pub fn set_retry(&mut self, tokens: Option<RetryTokens>) {
        self.retry = tokens;
    }

    /// Configure handshake admission. Choose a pending limit below the store
    /// capacity if other connections need reserved capacity. Zero limits reject
    /// new connection allocations (stateless Retry can still be generated).
    /// Existing connections are unaffected. Limits use a one-second fixed window.
    pub fn set_admission_limits(&mut self, limits: AdmissionLimits) {
        self.admission = limits;
    }

    fn admit_attempt(&mut self, now: Instant, from: A) -> bool {
        if now.since(self.admission_window) >= ADMISSION_WINDOW_US {
            self.admission_window = now;
            self.admission_count = 0;
            self.admission_addresses = [None; ADMISSION_ADDRESSES];
        }
        if self.admission_count >= self.admission.attempts_per_second {
            return false;
        }
        let Some(i) = self
            .admission_addresses
            .iter()
            .position(|v| v.is_some_and(|(a, _)| a == from))
            .or_else(|| self.admission_addresses.iter().position(Option::is_none))
        else {
            // Fail closed rather than let rotating addresses evict rate history.
            return false;
        };
        let count = self.admission_addresses[i].map_or(0, |(_, n)| n);
        if count >= self.admission.attempts_per_address_per_second {
            return false;
        }
        self.admission_addresses[i] = Some((from, count + 1));
        self.admission_count += 1;
        true
    }

    fn admit_slot(&self, from: A) -> bool {
        let mut total = 0;
        let mut same = 0;
        for i in 0..self.store.len() {
            if let Some(slot) = self.store.get_ref(i).filter(|s| s.conn.admission_pending()) {
                total += 1;
                if slot.peer == Some(from) {
                    same += 1;
                }
            }
        }
        total < self.admission.max_pending && same < self.admission.max_pending_per_address
    }

    fn reset_fallback(&mut self, now: Instant, from: A, datagram: &[u8]) -> Handled {
        if datagram.len() < MIN_STATELESS_RESET_LEN || datagram[0] & 0xc0 != 0x40 {
            return Handled::Dropped;
        }
        for i in 0..self.store.len() {
            let Some(slot) = self.store.get(i) else {
                continue;
            };
            Self::sync_path(slot);
            let path = if slot.peer == Some(from) {
                Some(slot.conn.active_path())
            } else {
                slot.candidate_peer
                    .filter(|(_, a)| *a == from)
                    .map(|(id, _)| id)
            };
            if path.is_some_and(|path| slot.conn.try_stateless_reset(now, path, datagram)) {
                return Handled::Delivered(ConnHandle(i, slot.generation));
            }
        }
        Handled::Dropped
    }

    pub fn connection(&mut self, h: ConnHandle) -> Option<&mut Connection<'a, S, B, P, M>> {
        self.store
            .get(h.0)
            .filter(|s| s.generation == h.1)
            .map(|s| &mut s.conn)
    }

    pub fn peer(&self, h: ConnHandle) -> Option<A> {
        self.store
            .get_ref(h.0)
            .filter(|s| s.generation == h.1)
            .and_then(|s| s.peer)
    }

    /// Iterate live connection handles.
    pub fn handles(&self) -> impl Iterator<Item = ConnHandle> + '_ {
        (0..self.store.len())
            .filter_map(|i| self.store.get_ref(i).map(|s| ConnHandle(i, s.generation)))
    }

    fn find(&self, dcid: &ConnectionId) -> Option<usize> {
        (0..self.store.len()).find(|&i| {
            self.store
                .get_ref(i)
                .is_some_and(|s| s.conn.accepts_local_cid(dcid))
        })
    }

    /// Route a received datagram. `reply` receives a Version Negotiation or
    /// Retry packet when needed (give it at least [`MAX_RETRY_PACKET_LEN`]
    /// bytes; Version Negotiation needs at most 529).
    pub fn handle_datagram(
        &mut self,
        now: Instant,
        from: A,
        datagram: &mut [u8],
        reply: &mut [u8],
        mut rng: impl FnMut(&mut [u8]),
    ) -> Handled {
        match peek(datagram) {
            Route::Drop => self.reset_fallback(now, from, datagram),
            Route::UnsupportedVersion { respond: true } => {
                match write_version_negotiation(datagram, reply) {
                    Some(n) => Handled::Reply(n),
                    None => Handled::Dropped,
                }
            }
            Route::UnsupportedVersion { respond: false } => Handled::Dropped,
            Route::Existing { dcid } => match self.find(&dcid) {
                Some(i) => {
                    let slot = self.store.get(i).unwrap();
                    let (routed, processed) = Self::deliver(slot, now, from, datagram);
                    let handle = ConnHandle(i, slot.generation);
                    if !processed {
                        let reset = self.reset_fallback(now, from, datagram);
                        if reset != Handled::Dropped {
                            return reset;
                        }
                    }
                    if routed {
                        Handled::Delivered(handle)
                    } else {
                        Handled::Dropped
                    }
                }
                None => self.reset_fallback(now, from, datagram),
            },
            Route::Initial { dcid, acceptable } => {
                if let Some(i) = self.find(&dcid) {
                    let slot = self.store.get(i).unwrap();
                    if slot.peer != Some(from) {
                        return Handled::Dropped;
                    }
                    slot.conn.handle_datagram(now, datagram);
                    return Handled::Delivered(ConnHandle(i, slot.generation));
                }
                if !acceptable
                    || datagram.len() as u64
                        > self
                            .cfg
                            .max_udp_payload_size
                            .clamp(MIN_INITIAL_SIZE as u64, MAX_UDP_PAYLOAD_SIZE)
                {
                    return Handled::Dropped;
                }
                let mut retried_from = None;
                if let Some(rt) = &self.retry {
                    match rt.validate(now, &from, datagram) {
                        TokenCheck::Valid(odcid) => retried_from = Some(odcid),
                        TokenCheck::Invalid => return Handled::Dropped,
                        TokenCheck::Absent => {
                            let mut cid = [0u8; LOCAL_CID_LEN];
                            rng(&mut cid);
                            return match rt.write_retry(now, &from, datagram, &cid, reply) {
                                Some(n) => Handled::Reply(n),
                                None => Handled::Dropped,
                            };
                        }
                    }
                }
                if !self.admit_slot(from) || !self.admit_attempt(now, from) {
                    return Handled::Dropped;
                }
                let generation = self.next_generation;
                let Some(next_generation) = generation.checked_add(1) else {
                    return Handled::Dropped;
                };
                // Provisional reservation only. accept() performs the single
                // authoritative Initial AEAD check, then processes the frames.
                // Invalid packet protection releases the slot synchronously;
                // a protected TLS error keeps the closing slot for transmission.
                let Some(i) = self.store.insert() else {
                    return Handled::Dropped;
                };
                let slot = self.store.get(i).unwrap();
                slot.peer = Some(from);
                slot.candidate_peer = None;
                slot.next_path = 1;
                slot.generation = generation;
                let r = match retried_from {
                    Some(odcid) => slot
                        .conn
                        .accept_retried(self.cfg, now, datagram, odcid, &mut rng),
                    None => slot.conn.accept(self.cfg, now, datagram, &mut rng),
                };
                if r.is_err() {
                    self.store.remove(i);
                    return Handled::Dropped;
                }
                self.next_generation = next_generation;
                Handled::Accepted(ConnHandle(i, generation))
            }
        }
    }

    fn sync_path(slot: &mut Slot<'a, A, S, B, P, M>) {
        if let Some((id, address)) = slot.candidate_peer {
            if slot.conn.active_path() == id {
                slot.peer = Some(address);
                slot.candidate_peer = None;
            } else if slot.conn.candidate_path() != Some(id) {
                slot.candidate_peer = None;
            }
        }
    }

    fn deliver(
        slot: &mut Slot<'a, A, S, B, P, M>,
        now: Instant,
        from: A,
        datagram: &mut [u8],
    ) -> (bool, bool) {
        Self::sync_path(slot);
        if slot.peer == Some(from) {
            let processed =
                slot.conn
                    .handle_datagram_on_path_checked(now, slot.conn.active_path(), datagram);
            Self::sync_path(slot);
            return (true, processed);
        }
        let path = match slot.candidate_peer {
            Some((id, address)) if address == from => id,
            Some(_) => return (false, false), // one bounded candidate per connection
            None if slot.next_path != u64::MAX => PathId(slot.next_path),
            None => return (false, false),
        };
        // A routed CID is not proof of authenticity. Only keep the new address
        // if the connection actually accepted an authenticated packet on it.
        let processed = slot
            .conn
            .handle_datagram_on_path_checked(now, path, datagram);
        if slot.conn.candidate_path() == Some(path) || slot.conn.active_path() == path {
            if slot.candidate_peer.is_none() {
                let Some(next) = slot.next_path.checked_add(1) else {
                    return (false, false);
                };
                slot.next_path = next;
            }
            slot.candidate_peer = Some((path, from));
            Self::sync_path(slot);
            (true, processed)
        } else {
            Self::sync_path(slot);
            (
                processed && slot.conn.close_reason() == Some(crate::CloseReason::StatelessReset),
                processed,
            )
        }
    }

    /// Next datagram to send, with its destination.
    pub fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<(A, usize)> {
        let n = self.store.len();
        for k in 0..n {
            let i = (self.rr + k) % n;
            if let Some(slot) = self.store.get(i) {
                let tx = slot.conn.poll_transmit_on_path(now, out);
                Self::sync_path(slot);
                if let Some((path, len)) = tx {
                    let to = if path == slot.conn.active_path() {
                        slot.peer
                    } else {
                        slot.candidate_peer
                            .filter(|(id, _)| *id == path)
                            .map(|(_, a)| a)
                    };
                    if let Some(peer) = to {
                        self.rr = (i + 1) % n.max(1);
                        return Some((peer, len));
                    }
                }
            }
        }
        None
    }

    /// Earliest timer across all connections.
    pub fn poll_timeout(&self) -> Option<Instant> {
        (0..self.store.len())
            .filter_map(|i| self.store.get_ref(i)?.conn.poll_timeout())
            .min()
    }

    pub fn handle_timeout(&mut self, now: Instant) {
        for i in 0..self.store.len() {
            if let Some(s) = self.store.get(i) {
                s.conn.handle_timeout(now);
                Self::sync_path(s);
            }
        }
    }

    /// Next event from any connection. A connection's slot is freed after
    /// its `Event::Closed` is returned and it has fully closed.
    pub fn poll_event(&mut self) -> Option<(ConnHandle, Event)> {
        for i in 0..self.store.len() {
            let Some(s) = self.store.get(i) else { continue };
            if let Some(e) = s.conn.poll_event() {
                return Some((ConnHandle(i, s.generation), e));
            }
            if s.conn.is_closed() {
                self.store.remove(i);
            }
        }
        None
    }

    pub fn store(&self) -> &St {
        &self.store
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_negotiation() {
        let mut d = [0u8; 1200];
        d[0] = 0xc0;
        d[1..5].copy_from_slice(&0xbabababau32.to_be_bytes());
        d[5] = 8;
        d[6..14].copy_from_slice(&[1; 8]);
        d[14] = 4;
        d[15..19].copy_from_slice(&[2; 4]);
        assert_eq!(peek(&d), Route::UnsupportedVersion { respond: true });
        let mut out = [0u8; 64];
        let n = write_version_negotiation(&d, &mut out).unwrap();
        let h = packet::parse_header(&out[..n], 8).unwrap();
        assert_eq!(h.form, HeaderForm::VersionNegotiation);
        assert_eq!(h.dcid, &[2; 4]);
        assert_eq!(h.scid, &[1; 8]);
        assert_eq!(&out[n - 12..n - 8], &VERSION_1.to_be_bytes());
        assert_eq!(&out[n - 8..n - 4], &VERSION_2.to_be_bytes());
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    use crate::PeerAuth;

    #[test]
    fn protected_initial_with_tls_error_sends_close() {
        static SERVER_ALPN: [&[u8]; 1] = [b"server"];
        static CLIENT_ALPN: [&[u8]; 1] = [b"client"];
        let identity = crate::auth::test_identity(1);
        let mut server_cfg = Config::new(&SERVER_ALPN);
        server_cfg.identity = Some(&identity);
        let mut client_cfg = Config::new(&CLIENT_ALPN);
        client_cfg.peer_auth = PeerAuth::InsecureAcceptAnyServer;
        let mut client = Connection::<1, 64>::new();
        client
            .connect(&client_cfg, Instant(0), |b| b.fill(7))
            .unwrap();
        let mut buf = [0; MIN_INITIAL_SIZE];
        let n = client.poll_transmit(Instant(0), &mut buf).unwrap();
        assert_eq!(n, MIN_INITIAL_SIZE);
        assert!(matches!(
            peek(&buf[..n]),
            Route::Initial {
                acceptable: true,
                ..
            }
        ));

        // Feed identical copies of the complete ClientHello to both paths.
        // Multiple KEM shares can exceed the initial two-packet pacing burst.
        let mut direct = Connection::<1, 64>::new();
        let mut direct_buf = buf;
        let result = direct.accept(&server_cfg, Instant(0), &mut direct_buf[..n], |b| b.fill(8));
        assert_eq!(result, Ok(()), "direct accept: {:?}", direct.close_reason());
        let mut ep = Endpoint::new(&server_cfg, ArrayStore::<u8, 1, 1, 64>::new());
        let mut reply = [0; 64];
        let outcome = ep.handle_datagram(Instant(0), 1, &mut buf[..n], &mut reply, |b| b.fill(8));
        let Handled::Accepted(h) = outcome else {
            panic!("valid Initial with TLS error must retain its closing slot; got {outcome:?}")
        };
        let mut now = Instant(0);
        loop {
            while let Some(n) = client.poll_transmit(now, &mut buf) {
                let mut copy = buf;
                direct.handle_datagram(now, &mut copy[..n]);
                let outcome = ep.handle_datagram(now, 1, &mut buf[..n], &mut reply, |b| b.fill(8));
                assert_eq!(outcome, Handled::Delivered(h));
            }
            let Some(next) = client.initial_pacing_for_test() else {
                break;
            };
            assert!(next > now);
            now = next;
            client.handle_timeout(now);
        }
        assert!(
            matches!(direct.close_reason(), Some(crate::CloseReason::LocalError(e))
            if e.code == 0x178 && e.reason == "tls: no common ALPN"),
            "direct close reason: {:?}",
            direct.close_reason()
        );
        let mut direct_close = [0; MIN_INITIAL_SIZE];
        assert!(
            direct.poll_transmit(now, &mut direct_close).is_some(),
            "direct closing connection must emit a packet"
        );

        let reason = ep.connection(h).unwrap().close_reason();
        assert!(matches!(reason, Some(crate::CloseReason::LocalError(e))
            if e.code == 0x178 && e.reason == "tls: no common ALPN"));
        let (to, n) = ep.poll_transmit(now, &mut buf).unwrap();
        assert_eq!(to, 1);
        client.handle_datagram(now, &mut buf[..n]);
        assert_eq!(
            client.close_reason(),
            Some(crate::CloseReason::Peer {
                app: false,
                code: 0x178,
            })
        );
        ep.handle_timeout(ep.poll_timeout().unwrap());
        while ep.poll_event().is_some() {}
        assert_eq!(ep.handles().count(), 0);
    }

    #[test]
    fn invalid_initial_does_not_reserve_slot_and_stale_handle_is_rejected() {
        static ALPN: [&[u8]; 1] = [b"test"];
        let identity = crate::auth::test_identity(1);
        let mut server_cfg = Config::new(&ALPN);
        server_cfg.identity = Some(&identity);
        server_cfg.handshake_timeout_ms = 5;
        let mut client_cfg = Config::new(&ALPN);
        client_cfg.peer_auth = PeerAuth::InsecureAcceptAnyServer;
        let mut client = Connection::<1, 64>::new();
        client
            .connect(&client_cfg, Instant(0), |b| b.fill(7))
            .unwrap();
        let mut original = [0; MIN_INITIAL_SIZE];
        let n = client.poll_transmit(Instant(0), &mut original).unwrap();
        assert_eq!(n, MIN_INITIAL_SIZE);
        let mut ep = Endpoint::new(&server_cfg, ArrayStore::<u8, 1, 1, 64>::new());
        let mut reply = [0; 64];
        let mut corrupted = original;
        corrupted[n - 1] ^= 1;
        let mut direct = Connection::<1, 64>::new();
        let mut bad = corrupted;
        assert_eq!(
            direct.accept(&server_cfg, Instant(0), &mut bad, |b| b.fill(8)),
            Err(crate::Error::InvalidState)
        );
        assert!(direct.is_closed());
        assert!(direct.poll_transmit(Instant(0), &mut bad).is_none());
        assert_eq!(
            ep.handle_datagram(Instant(0), 1, &mut corrupted, &mut reply, |b| b.fill(8)),
            Handled::Dropped
        );
        assert_eq!(ep.handles().count(), 0);
        let mut first = original;
        let Handled::Accepted(old) =
            ep.handle_datagram(Instant(0), 1, &mut first, &mut reply, |b| b.fill(8))
        else {
            panic!()
        };
        let mut wrong_path = original;
        assert_eq!(
            ep.handle_datagram(Instant(1), 2, &mut wrong_path, &mut reply, |b| b.fill(8)),
            Handled::Dropped
        );
        ep.handle_timeout(Instant(5000));
        while ep.poll_event().is_some() {}
        assert_eq!(ep.handles().count(), 0);
        let mut second = original;
        let Handled::Accepted(new) =
            ep.handle_datagram(Instant(5001), 1, &mut second, &mut reply, |b| b.fill(8))
        else {
            panic!()
        };
        assert_ne!(old, new);
        assert_eq!(old.0, new.0);
        assert!(ep.connection(old).is_none());
        assert!(ep.peer(old).is_none());
        assert!(ep.connection(new).is_some());
    }

    fn retry_setup(version: Version) -> (&'static Config<'static>, &'static Config<'static>) {
        static ALPN: [&[u8]; 1] = [b"test"];
        extern crate std;
        let identity = std::boxed::Box::leak(std::boxed::Box::new(crate::auth::test_identity(1)));
        let mut s = Config::new(&ALPN);
        s.identity = Some(identity);
        let mut c = Config::new(&ALPN);
        c.version = version;
        c.peer_auth = PeerAuth::Pinned(std::boxed::Box::leak(std::boxed::Box::new([
            identity.spki_sha256()
        ])));
        (
            std::boxed::Box::leak(std::boxed::Box::new(c)),
            std::boxed::Box::leak(std::boxed::Box::new(s)),
        )
    }

    fn counter_rng() -> impl FnMut(&mut [u8]) {
        let mut k = 1u8;
        move |b: &mut [u8]| {
            for x in b.iter_mut() {
                k = k.wrapping_mul(31).wrapping_add(7);
                *x = k;
            }
        }
    }

    #[test]
    fn admission_is_bounded_and_recovers_after_window() {
        let (_, sc) = retry_setup(Version::V1);
        let mut ep = Endpoint::new(sc, ArrayStore::<u8, 1, 1, 64>::new());
        ep.set_admission_limits(AdmissionLimits {
            max_pending: 1,
            max_pending_per_address: 1,
            attempts_per_second: 2,
            attempts_per_address_per_second: 1,
        });
        assert!(ep.admit_attempt(Instant(0), 1));
        assert!(!ep.admit_attempt(Instant(1), 1));
        assert!(ep.admit_attempt(Instant(2), 2));
        assert!(!ep.admit_attempt(Instant(3), 3));
        assert!(ep.admit_attempt(Instant(ADMISSION_WINDOW_US), 1));
        ep.set_admission_limits(AdmissionLimits {
            max_pending: 0,
            ..AdmissionLimits::DEFAULT
        });
        assert!(!ep.admit_slot(1));
    }

    #[test]
    fn reset_without_routable_cid_reaches_correct_connection() {
        let (cc, sc) = retry_setup(Version::V1);
        let mut client = Connection::<1, 64>::new();
        client.connect(cc, Instant(0), counter_rng()).unwrap();
        let mut ep = Endpoint::new(sc, ArrayStore::<u8, 1, 1, 64>::new());
        let mut buf = [0; MIN_INITIAL_SIZE];
        let mut reply = [0; MAX_RETRY_PACKET_LEN];
        let n = client.poll_transmit(Instant(0), &mut buf).unwrap();
        let Handled::Accepted(h) =
            ep.handle_datagram(Instant(0), 1, &mut buf[..n], &mut reply, counter_rng())
        else {
            panic!("initial not accepted")
        };
        ep.connection(h)
            .unwrap()
            .set_reset_token_for_test([0xC3; 16]);
        let mut reset = [0xA5; 32];
        reset[0] = 0x40;
        reset[16..].fill(0xC3);
        assert!(ep.find(&ConnectionId::new(&reset[1..9]).unwrap()).is_none());
        assert_eq!(
            ep.handle_datagram(Instant(1), 2, &mut reset, &mut reply, counter_rng()),
            Handled::Dropped
        );
        assert_eq!(
            ep.handle_datagram(Instant(2), 1, &mut reset, &mut reply, counter_rng()),
            Handled::Delivered(h)
        );
        assert_eq!(
            ep.connection(h).unwrap().close_reason(),
            Some(crate::CloseReason::StatelessReset)
        );
    }

    #[test]
    fn retry_round_trip_then_handshake() {
        retry_round_trip(Version::V1);
    }

    #[test]
    fn v2_retry_round_trip_then_handshake() {
        retry_round_trip(Version::V2);
    }

    fn retry_round_trip(version: Version) {
        extern crate std;
        let (cc, sc) = retry_setup(version);
        let mut client = std::boxed::Box::new(Connection::<1, 64>::new());
        client.connect(cc, Instant(0), counter_rng()).unwrap();
        let mut ep = Endpoint::new(sc, ArrayStore::<u8, 1, 1, 64>::new());
        ep.set_retry(Some(RetryTokens::new([9; 32])));
        let mut buf = [0u8; 1500];
        let mut reply = [0u8; MAX_RETRY_PACKET_LEN];
        let n = client.poll_transmit(Instant(0), &mut buf).unwrap();
        let odcid = ConnectionId::new(packet::parse_header(&buf[..n], LOCAL_CID_LEN).unwrap().dcid)
            .unwrap();
        let Handled::Reply(r) =
            ep.handle_datagram(Instant(0), 1, &mut buf[..n], &mut reply, counter_rng())
        else {
            panic!("expected a Retry")
        };
        assert_eq!(ep.handles().count(), 0, "no state before the token returns");
        // A fragmented ClientHello may produce additional Initials in the
        // first pacing burst. A stateless server replies to them too; the
        // client must ignore later Retries (RFC 9000 §17.2.5.2).
        let mut stray = [0u8; MAX_RETRY_PACKET_LEN];
        let mut stray_len = None;
        while let Some(n) = client.poll_transmit(Instant(0), &mut buf) {
            let Handled::Reply(r) =
                ep.handle_datagram(Instant(0), 1, &mut buf[..n], &mut stray, counter_rng())
            else {
                panic!("expected a Retry for the rest of the first flight")
            };
            stray_len = Some(r);
        }
        // Even a Retry with a valid integrity tag must be ignored when its
        // version differs from the original Initial.
        let wrong_version = match version {
            Version::V1 => Version::V2,
            Version::V2 => Version::V1,
        };
        let mut wrong = reply;
        wrong[0] = (wrong[0] & !0x30)
            | (wrong_version.long_type(LongType::Retry) << packet::LONG_TYPE_SHIFT);
        wrong[1..5].copy_from_slice(&wrong_version.wire().to_be_bytes());
        let tag_at = r - crypto::TAG_LEN;
        let tag = crypto::retry_tag_for_version(wrong_version, odcid.as_slice(), &wrong[..tag_at])
            .unwrap();
        wrong[tag_at..r].copy_from_slice(&tag);
        client.handle_datagram(Instant(1), &mut wrong[..r]);
        assert!(client.poll_transmit(Instant(1), &mut buf).is_none());
        client.handle_datagram(Instant(1), &mut reply[..r]);
        if let Some(n) = stray_len {
            let accepted_retry = client.retry_scid_for_test();
            assert!(accepted_retry.is_some());
            client.handle_datagram(Instant(1), &mut stray[..n]);
            assert_eq!(
                client.retry_scid_for_test(),
                accepted_retry,
                "second Retry must be ignored"
            );
        }
        let mut now = Instant(1);
        let mut accepted = None;
        // Fragmented hellos and authentication flights can need several bursts.
        for _ in 0..2000 {
            while let Some(n) = client.poll_transmit(now, &mut buf) {
                match ep.handle_datagram(now, 1, &mut buf[..n], &mut reply, counter_rng()) {
                    Handled::Accepted(h) => accepted = Some(h),
                    Handled::Reply(_) => panic!("second Retry"),
                    _ => {}
                }
            }
            while let Some((_, n)) = ep.poll_transmit(now, &mut buf) {
                client.handle_datagram(now, &mut buf[..n]);
            }
            now = now.add_us(1000);
            if client.is_handshake_confirmed() {
                break;
            }
        }
        assert_eq!(ep.connection(accepted.unwrap()).unwrap().version(), version);
        assert!(
            client.is_handshake_confirmed(),
            "client verified retry_source_connection_id"
        );
    }

    #[test]
    fn retry_token_rejections() {
        let (cc, sc) = retry_setup(Version::V1);
        let rt = RetryTokens::new([9; 32]);
        let mut client = Connection::<1, 64>::new();
        client.connect(cc, Instant(0), counter_rng()).unwrap();
        let mut first = [0u8; 1500];
        let n = client.poll_transmit(Instant(0), &mut first).unwrap();
        assert_eq!(
            rt.validate(Instant(0), &1u8, &first[..n]),
            TokenCheck::Absent
        );
        let mut retry = [0u8; MAX_RETRY_PACKET_LEN];
        let r = rt
            .write_retry(Instant(0), &1u8, &first[..n], &[5; 8], &mut retry)
            .unwrap();
        client.handle_datagram(Instant(1), &mut retry[..r]);
        let mut second = [0u8; 1500];
        let n = client.poll_transmit(Instant(1), &mut second).unwrap();
        let d = &second[..n];
        let h = packet::parse_header(d, LOCAL_CID_LEN).unwrap();
        let odcid = packet::parse_header(&first, LOCAL_CID_LEN).unwrap().dcid;
        assert_eq!(
            rt.validate(Instant(2), &1u8, d),
            TokenCheck::Valid(ConnectionId::new(odcid).unwrap())
        );
        // Re-label the Initial as v2 without changing its token. The token
        // must fail even though its CID and address are unchanged.
        let mut switched = second;
        switched[0] = (switched[0] & !0x30) | 0x10;
        switched[1..5].copy_from_slice(&VERSION_2.to_be_bytes());
        assert_eq!(
            rt.validate(Instant(2), &1u8, &switched[..n]),
            TokenCheck::Invalid
        );
        // Another address, another key, or too late.
        assert_eq!(rt.validate(Instant(2), &2u8, d), TokenCheck::Invalid);
        assert_eq!(
            RetryTokens::new([8; 32]).validate(Instant(2), &1u8, d),
            TokenCheck::Invalid
        );
        let late = Instant(RETRY_TOKEN_LIFETIME_MS * 1000 + 1);
        assert_eq!(rt.validate(late, &1u8, d), TokenCheck::Invalid);
        // Tampered token byte (MAC fails).
        let tok_at = h.token.as_ptr() as usize - d.as_ptr() as usize;
        let mut bad = second;
        bad[tok_at + 3] ^= 1;
        assert_eq!(
            rt.validate(Instant(2), &1u8, &bad[..n]),
            TokenCheck::Invalid
        );
        // A token bound to a different Retry SCID (datagram DCID) fails.
        let mut other_dcid = second;
        other_dcid[6] ^= 1;
        assert_eq!(
            rt.validate(Instant(2), &1u8, &other_dcid[..n]),
            TokenCheck::Invalid
        );

        // Through the Endpoint: an invalid token is dropped, never accepted.
        let mut ep = Endpoint::new(sc, ArrayStore::<u8, 1, 1, 64>::new());
        ep.set_retry(Some(RetryTokens::new([9; 32])));
        let mut reply = [0u8; MAX_RETRY_PACKET_LEN];
        let mut spoofed = second;
        assert_eq!(
            ep.handle_datagram(Instant(2), 2, &mut spoofed[..n], &mut reply, counter_rng()),
            Handled::Dropped
        );
        assert_eq!(ep.handles().count(), 0);
        let mut real = second;
        assert!(matches!(
            ep.handle_datagram(Instant(2), 1, &mut real[..n], &mut reply, counter_rng()),
            Handled::Accepted(_)
        ));
    }
}
