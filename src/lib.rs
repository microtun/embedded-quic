#![no_std]
#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(not(key_exchange))]
compile_error!("embedded-quic needs at least one key exchange algorithm enabled");
#[cfg(not(signature))]
compile_error!("embedded-quic needs at least one authentication algorithm enabled");
#[cfg(not(cipher_suite))]
compile_error!("embedded-quic needs at least one cipher suite enabled");

#[cfg(all(feature = "defmt", feature = "log"))]
compile_error!("embedded-quic logging features `defmt` and `log` are mutually exclusive");

mod auth;
mod codec;
mod collections;
mod config;
mod connection;
mod crypto;
mod datagram;
mod endpoint;
mod entropy;
mod frame;
mod packet;
mod ranges;
mod recovery;
mod stream;
mod tls;
mod transport_params;
mod types;

pub use config::{AddressDiscovery, Config, CongestionControl, Identity, PeerAuth};
pub use connection::{CloseReason, Connection, DropCounts, DropReason, Event, PathStats, Stats};
#[cfg(feature = "alloc")]
pub use endpoint::HeapStore;
pub use endpoint::{
    AdmissionLimits, ArrayStore, ConnHandle, Endpoint, EndpointDrops, Handled, RetryTokens,
};
pub use entropy::FillResult;
pub use packet::Version;
pub use stream::StreamId;
pub use types::*;
