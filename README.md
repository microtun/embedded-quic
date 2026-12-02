# embedded-quic

A `no_std` QUIC client and server for microcontrollers. The transport is synchronous and allocator-free by default. Firmware supplies UDP buffers, a monotonic microsecond clock, and cryptographically secure randomness.

## Getting started

Add to your `Cargo.toml`:

```toml
[dependencies]
embedded-quic = "0.1.0"
```

The library is `no_std` with either storage backend. The default configuration
uses fixed-capacity collections; an allocator is not required.

| Feature | Default | Purpose |
| --- | --- | --- |
| `alloc` | No | Allocator-backed collections and `HeapStore` |
| `curve25519` | No | X25519 key exchange in addition to P-256 |

`heapless` is an unconditional dependency, not a feature. Without `alloc`, the
library uses fixed-capacity collections. Enabling `alloc` takes precedence at
storage call sites that have an allocator-backed implementation; fixed-size
buffers and explicit capacity limits are retained. Cargo unifies dependency
features, so if any dependent enables `alloc` for this crate, the allocator-backed
implementations are selected for all users of that build. `--all-features` is
supported. To select the allocator-backed configuration:

```toml
[dependencies]
embedded-quic = { version = "0.1.0", features = ["alloc"] }
```

P-256 is the default key exchange. To enable X25519 as well, opt in to
`curve25519`:

```toml
[dependencies]
embedded-quic = { version = "0.1.0", features = ["curve25519"] }
```

The `alloc` and `curve25519` features can be enabled independently or together.
The `alloc` feature requires a global allocator on bare-metal targets.
Use a recent stable Rust toolchain (edition 2024); no minimum supported Rust
version is promised for this release.

### Run the host demos

From the crate source directory, run:

```sh
cargo run --example echo
cargo run --features alloc --example echo_alloc
```

These examples exercise client and server communication over localhost UDP.
Firmware supplies its own I/O, clock, and random-number generator.

### Integration model

- Configure ALPN, identity, and peer authentication using `Config`, `Identity`,
  and `PeerAuth`.
- Start clients with `Connection::connect`; accept a client's first Initial
  with `Connection::accept`, or use `Endpoint` for server-side routing.
- Feed received datagrams into `handle_datagram`, drain outgoing datagrams with
  `poll_transmit`, and service `poll_timeout` / `handle_timeout` even when UDP is idle.
- Drain `poll_event` for connection and stream events. Keep per-connection
  buffers and storage sized for your target.

## Security and release status

This is an early `0.1.0` implementation of QUIC and TLS 1.3. Do not treat this
release as independently security-audited or certified RFC-compliant.
Review and validate it for your deployment before using it with sensitive or
production traffic.

## Supported

- **Transport (RFC 9000, RFC 9002, RFC 9369).** Bidirectional and unidirectional streams, stream and connection flow control, ACK-based loss recovery, probe timeouts (PTO), and NewReno congestion control.
- **Paths.** NAT rebinding and client-initiated migration with path validation. Optional stateless Retry costs one round trip and validates the client address before reserving a server connection slot.
- **TLS 1.3 (RFC 8446, RFC 9001).** `TLS_AES_128_GCM_SHA256`, P-256 ECDHE, and QUIC key updates. The optional `curve25519` feature also enables X25519. ALPN is required. Client SNI is optional.
- **Authentication (RFC 7250).** P-256 raw public keys with `ecdsa_secp256r1_sha256`. Provision pins as 65-byte uncompressed SEC1 points. Servers can pin client keys for mutual authentication.

## Unsupported

- X.509 certificate chains and CA-based authentication.
- TLS PSKs, session resumption, and 0-RTT. Each reconnect requires a full handshake.
- Handling TLS `HelloRetryRequest` as a client. The server can issue one.
- Unreliable QUIC DATAGRAM frames and path MTU discovery.

## MCU sizing

| Per-connection limit | Default | Sizing constraint |
| --- | ---: | --- |
| Stream slots (`S`) | 4 | 1–32 shared across both directions and initiators |
| Send ring and receive window (`B`) | 2048 bytes each | Minimum 64 bytes. Size for per-stream bytes/s × RTT in seconds |
| Bytes per bitmap (`M`) | 256 | Three bitmaps per slot. Use `bitmap_bytes(B)` for the minimum |
| Sent-packet records (`P`) | 48 | Minimum 20. Reserving 16 for PTO leaves 32 ordinary records at the default |
| UDP payload | 1200 bytes TX, 1472 bytes RX | TX cap is fixed. Size the RX buffer for the configured receive limit |

Stream rings and bitmaps occupy `S × (2B + 3M)` bytes, **19 KiB at the defaults**, before TLS state and packet tracking. Use the target’s `size_of::<Connection>()` when budgeting static RAM. `ArrayStore` reserves all connection slots up front. With `--features alloc`, `HeapStore` allocates slots on demand up to a configured maximum. Each connection retains its fixed stream buffers.

Service `poll_timeout` deadlines even when UDP is idle. The host echo example (`examples/echo.rs`) shows the receive, timeout, and transmit loop.

## License

Licensed under either the MIT license (`LICENSE-MIT`) or the Apache License, Version 2.0 (`LICENSE-APACHE`), at your option.
