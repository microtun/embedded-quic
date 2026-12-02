#![no_std]
#![doc = include_str!("../README.md")]

#[cfg(feature = "alloc")]
extern crate alloc;

// Cargo features are additive, so heapless must remain a dependency for
// allocator-free builds even when alloc replaces its collections.
#[cfg(feature = "alloc")]
use heapless as _;

pub mod codec;
mod config;
mod connection;
pub mod crypto;
pub mod endpoint;
pub mod frame;
pub mod packet;
pub mod ranges;
mod recovery;
mod stream;
pub mod tls;
pub mod transport_params;
mod types;

pub use config::{Config, Identity, PeerAuth};
pub use connection::{CloseReason, Connection, Event, Stats};
#[cfg(feature = "alloc")]
pub use endpoint::HeapStore;
pub use endpoint::{AdmissionLimits, ArrayStore, ConnHandle, Endpoint, Handled, RetryTokens};
pub use packet::Version;
pub use stream::StreamId;
pub use types::*;

/// Bytes of packed state needed for a stream buffer of `capacity` bytes.
/// Use as a concrete const expression in the final connection/store parameter.
pub const fn bitmap_bytes(capacity: usize) -> usize {
    capacity.div_ceil(8)
}
