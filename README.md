# embedded-quic

A `no_std` QUIC client and server for microcontrollers. The transport is synchronous and allocator-free by default. Firmware supplies UDP buffers, a monotonic microsecond clock, and cryptographically secure randomness.

## Getting started

Add to your `Cargo.toml`:

```toml
[dependencies]
embedded-quic = "0.3.0"
```

The library is `no_std` with either storage backend. The default configuration
uses fixed-capacity collections; an allocator is not required.

By default the handshake is post-quantum only: X25519MLKEM768 hybrid key
exchange and ML-DSA-44 authentication with pinned raw public keys, with no
classical fallback. The default negotiated cipher is ChaCha20-Poly1305/SHA-256.
Raw public keys (RFC 7250) are the only authentication format, in every build. See
[Defaults](#defaults-post-quantum-only) for what that means for interoperability
and memory.

| Feature | Default | Purpose |
| --- | --- | --- |
| `alloc` | No | Allocator-backed collections and `HeapStore` |
| `x25519mlkem768` | Yes | X25519MLKEM768 hybrid post-quantum key exchange |
| `secp256r1mlkem768` | No | P-256 + ML-KEM-768 hybrid key exchange |
| `secp384r1mlkem1024` | No | P-384 + ML-KEM-1024 hybrid key exchange |
| `ml-kem-768` | No | Standalone ML-KEM-768 key exchange |
| `ml-kem-1024` | No | Standalone ML-KEM-1024 key exchange |
| `ml-dsa-44` | Yes | ML-DSA-44 post-quantum authentication |
| `x25519` | No | Classical X25519 key exchange |
| `secp256r1` | No | Classical P-256 key exchange |
| `secp384r1` | No | Classical P-384 key exchange |
| `ed25519` | No | Ed25519 authentication |
| `ecdsa-p256` | No | ECDSA P-256 authentication |
| `ecdsa-p384` | No | ECDSA P-384 authentication |
| `ml-dsa-65` | No | ML-DSA-65 authentication |
| `ml-dsa-87` | No | ML-DSA-87 authentication |
| `aes-128-gcm` | No | TLS_AES_128_GCM_SHA256 (negotiated traffic) |
| `aes-256-gcm` | No | TLS_AES_256_GCM_SHA384 |
| `chacha20-poly1305` | Yes | TLS_CHACHA20_POLY1305_SHA256 |
| `defmt` | No | Log handshakes, closes and dropped packets with `defmt`; derive `defmt::Format` for public types |
| `log` | No | Log the same events through the standard `log` facade |
| `all-algorithms` | No | Enable every supported cryptographic algorithm |

`heapless` is an unconditional dependency, not a feature. Without `alloc`, the
library uses fixed-capacity collections. Enabling `alloc` takes precedence at
storage call sites that have an allocator-backed implementation; fixed-size
buffers and explicit capacity limits are retained. Cargo unifies dependency
features, so if any dependent enables `alloc` for this crate, the allocator-backed
implementations are selected for all users of that build. Enable `all-algorithms`
to select all cryptographic algorithms. The `defmt` and `log` features are
mutually exclusive, so `--all-features` is not supported. Allocator-backed
collections never grow past their logical capacity,
and this crate's own allocations are fallible: when the allocator is exhausted,
the endpoint drops the datagram, `connect`/`accept` return `Error::WouldBlock`,
or the connection defers sending data until memory is available. The
`ml-kem/alloc` and `ml-dsa/alloc` dependency features still allocate
infallibly during the handshake (key generation, signing and verification);
size the heap for one handshake per concurrently accepted connection. To select
the allocator-backed configuration:

```toml
[dependencies]
embedded-quic = { version = "0.3.0", features = ["alloc"] }
```

### Algorithms

Key exchange, signature and negotiated cipher suite features are independent.
At least one of each is required. Raw public key authentication is always
available, even with `default-features = false`. The former combined
`curve25519` and `p256` features have been
removed; replace them with `x25519,ed25519` or `secp256r1,ecdsa-p256` respectively.

Fixed preference, strongest first (only enabled algorithms are advertised):

- Key exchange: SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768,
  MLKEM1024, MLKEM768, secp384r1, X25519, secp256r1. The client lists every
  enabled group but sends a key share only for the first. The server selects
  the strongest mutually supported group, using HelloRetryRequest if its
  share was not sent; the client then sends a share for the requested group,
  at the cost of one round trip.
- Authentication: ML-DSA-87, ML-DSA-65, ML-DSA-44, ECDSA P-384, Ed25519, ECDSA P-256.
- Cipher suites: AES-256-GCM/SHA-384, ChaCha20-Poly1305/SHA-256, AES-128-GCM/SHA-256.
  The server selects the first enabled suite offered by the client. A client
  accepts any enabled suite selected by the server, as TLS requires.

Standalone `secp384r1` (TLS NamedGroup `0x0018`) uses 97-byte uncompressed
SEC1 key shares and a 48-byte ECDHE shared secret. It is independent of
`ecdsa-p384` and `secp384r1mlkem1024`. For a classical P-384-only configuration:

```toml
embedded-quic = { version = "0.3.0", default-features = false, features = ["secp384r1", "ecdsa-p384", "aes-256-gcm"] }
```

Only enabled TLS suites are advertised or accepted. AES-128-GCM remains
unconditional for QUIC v1/v2 Initial and Retry protection (RFC 9001 and RFC
9369); the `aes-128-gcm` feature enables it for negotiated Handshake and
1-RTT traffic only. Without that feature this crate deliberately departs
from TLS 1.3's mandatory-to-implement cipher suite requirement (RFC 8446
and RFC 9846 §9.1). Peers that offer only TLS_AES_128_GCM_SHA256 cannot
complete a handshake with the default build. Enable `aes-128-gcm` for
such peers. AES-CCM is not supported. No runtime policy knobs are exposed.
The conservative AES-GCM packet-count limit applies to all suites; the failed
packet authentication limit is reduced to 2^36 when ChaCha20 is enabled.

Each endpoint signs with its single configured `Identity`; the peer must
support that scheme. Enabling a stronger signature algorithm does not replace
an existing identity. The scheme order is advertised, not a way to force a
peer to use its strongest key. Constructors are `Identity::from_ml_dsa_44_seed`,
`Identity::from_ml_dsa_65_seed`, `Identity::from_ml_dsa_87_seed`,
`Identity::from_ed25519_secret`, `Identity::from_p256_secret`, and
`Identity::from_p384_secret`.

Peers are pinned by the SHA-256 digest of their DER
SubjectPublicKeyInfo, 32 bytes for every key type. `Identity::spki_sha256`
returns the value to pin, and `Connection::peer_spki_sha256` reports the
authenticated peer's digest. Pin provisioning must use a trusted channel.
SNI is an optional routing hint, not a substitute for checking pins.
Peers must explicitly negotiate raw public keys (RFC 7250); certificate-only
TLS peers cannot connect. If upgrading from a version that exposed certificate
features, remove `raw-public-key` from Cargo feature lists; `x509`,
`PeerAuth::X509`, `X509Verifier` and `Config::certificate_chain` are removed.

#### Defaults: post-quantum only

The default features are `x25519mlkem768`, `ml-dsa-44`, and
`chacha20-poly1305`:

- **Key exchange: X25519MLKEM768** (RFC 10024), which
  combines ML-KEM-768 (FIPS 203) with X25519. The shared secret stays safe
  as long as either component holds, so it protects against later decryption
  by a quantum attacker without relying on ML-KEM alone.
- **Authentication: ML-DSA-44** (FIPS 204) raw public keys. This is not a
  hybrid; it relies on ML-DSA alone. The RustCrypto `ml-dsa` implementation
  is not independently audited.
- **Cipher suite: ChaCha20-Poly1305/SHA-256** (`TLS_CHACHA20_POLY1305_SHA256`).
  This is the only negotiated suite unless another cipher feature is enabled.

A default build has no classical fallback. It neither offers nor accepts
plain X25519, secp256r1 or secp384r1 key shares, and it neither signs with nor accepts
Ed25519 or ECDSA keys, so a handshake can never quietly settle for classical
key exchange. Peers must support both X25519MLKEM768 and mldsa44 raw public
keys, and offer or select ChaCha20-Poly1305/SHA-256:

- As a server, a client that offers X25519MLKEM768 in supported_groups but
  sent another share gets a HelloRetryRequest. A client that does not support
  it at all is refused with a handshake failure.
- As a client, a server without X25519MLKEM768 cannot complete the handshake.
- A peer whose raw public key is not ML-DSA-44 is rejected with
  `unsupported_certificate`.

The defaults cost memory. On x86-64, `size_of::<Connection>()` at the default
generic sizes is about 50 KB, against about 41 KB for a classical-only build:
the CRYPTO send rings grow to 5 KiB, and peak handshake stack use rises too
(see below). The receive window is at least 8 KiB for multi-group peer hellos.
Measure on your target.

To also accept peers without post-quantum support, add the classical fallback.
X25519MLKEM768 is still preferred, but a peer without it can then complete a
classical X25519 handshake. As a client, the first ClientHello still carries
only the X25519MLKEM768 share, so a classical-only server costs one extra
round trip (a HelloRetryRequest):

```toml
[dependencies]
embedded-quic = { version = "0.3.0", features = ["x25519", "ed25519"] }
```

For a classical-only build on a memory-constrained target, disable the
defaults:

```toml
[dependencies]
embedded-quic = { version = "0.3.0", default-features = false, features = ["x25519", "ed25519", "chacha20-poly1305"] }
```

Cargo unifies features, so disabling the defaults only takes effect if every
dependent in the build disables them. Any feature one dependent enables, such
as `x25519`, `ed25519`, or `aes-128-gcm`, is enabled for the whole build.

#### Additional hybrid key exchange groups (opt-in)

[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) defines all three
supported ECDHE/ML-KEM hybrids. The two NIST curve hybrids are independently
selectable and do not enable standalone ECDHE, standalone ML-KEM, or ECDSA
negotiation. P-384 adds the optional RustCrypto `p384` dependency (0.14).

| Feature | TLS NamedGroup | Client share | Server share | Combined secret |
| --- | --- | ---: | ---: | ---: |
| `x25519mlkem768` | `0x11ec` | 1216 B | 1120 B | 64 B |
| `secp256r1mlkem768` | `0x11eb` | 1249 B | 1153 B | 64 B |
| `secp384r1mlkem1024` | `0x11ed` | 1665 B | 1665 B | 80 B |

The NIST hybrids put the uncompressed SEC1 point first in both key shares,
and the fixed-width ECDHE x-coordinate first in the combined shared secret.
X25519MLKEM768 uses the opposite order. Both roles validate peer curve points;
the server also validates ML-KEM encapsulation keys. Key generation and
encapsulation use independent HKDF domains for each group. The implementation
retains only the 32-byte ephemeral seed and re-derives the keys when needed.

For the highest-category hybrid configuration (no allocator required):

```toml
[dependencies]
embedded-quic = { version = "0.3.0", default-features = false, features = ["secp384r1mlkem1024", "ml-dsa-87", "aes-256-gcm"] }
```

A ClientHello carries one key share, so its size depends on the largest
enabled share rather than on the number of groups: 2589 bytes conservatively
with all eight groups, all signature schemes and suites enabled, including
room for a 256-byte HelloRetryRequest cookie. The CRYPTO receive window is
at least 8 KiB even for single-group builds, so a server can still receive a
ClientHello from another implementation that sends shares for many groups.

The pinned rustls/aws-lc-rs provider exposes SecP256r1MLKEM768, so the existing
classical-authentication Quinn interoperability tests also cover that group.
SecP384r1MLKEM1024 has native loopback and deterministic independent ECDHE/KEM
fixture coverage, but not a pinned-provider Quinn interoperability test.
Regenerate the two hybrid fixtures with
`python3 scripts/generate-nist-hybrid-vectors.py` (OpenSSL 3.5+ and Python
cryptography 46+). These are tests of the wire shares and shared secret, not
an independent full TLS interoperability test or security audit.

#### Standalone ML-KEM (opt-in)

The two `ml-kem-*` features implement [draft-ietf-tls-mlkem-11](https://datatracker.ietf.org/doc/html/draft-ietf-tls-mlkem-11) using FIPS 203 and the existing RustCrypto `ml-kem` dependency. They can be enabled independently, with or without hybrid groups or classical cryptography.

| Feature | TLS NamedGroup | Client share | Server share |
| --- | --- | ---: | ---: |
| `ml-kem-768` | `0x0201` | 1184 B | 1088 B |
| `ml-kem-1024` | `0x0202` | 1568 B | 1568 B |

Each group yields a 32-byte shared secret. The server validates the client's
encapsulation key; both roles reject incorrect share lengths. Standalone
ML-KEM is not hybrid: security relies on ML-KEM alone. The IANA registry does
not mark these groups recommended for general-purpose use. All enabled hybrid groups
remain preferred even over standalone ML-KEM-1024 as a resilience policy;
then standalone groups are ordered 1024, 768.

For a fully post-quantum configuration with no elliptic-curve algorithms:

```toml
[dependencies]
embedded-quic = { version = "0.3.0", default-features = false, features = ["ml-kem-768", "ml-dsa-65", "chacha20-poly1305"] }
```

Every enabled group is listed, but only the most preferred gets a key
share, so enabling more groups adds little to the ClientHello. A server that
prefers another listed group costs one HelloRetryRequest round trip.
Send buffers grow only as required by the enabled algorithms. The receive
window remains at least 8 KiB even in single-group builds to accommodate peer
ClientHellos containing additional, unsupported groups.
No allocator is required. Fresh cryptographically secure randomness must be
supplied for every connection, as for the hybrid group.

Tests include OpenSSL 3.5.5 deterministic ML-KEM fixtures for both variants
(regenerate with `python3 scripts/generate-ml-kem-vectors.py`)
and rustls/aws-lc-rs interop for MLKEM768 and MLKEM1024 (with classical raw-key
authentication).

#### P-256 is opt-in (deviation from RFC 8446)

RFC 8446 §9.1 makes secp256r1 key exchange and ecdsa_secp256r1_sha256
signatures mandatory to implement for TLS 1.3, and RFC 9001 carries that
into QUIC. This crate deliberately departs from that: P-256 is opt-in. Enable `secp256r1` for key exchange and `ecdsa-p256` for authentication. `Identity::from_p256_secret` requires `ecdsa-p256`.

Enable P-256 only when you need to talk to such peers:

```toml
[dependencies]
embedded-quic = { version = "0.3.0", features = ["secp256r1", "ecdsa-p256"] }
```

When standalone P-256 is enabled alongside other groups, it is the last key exchange
choice. The hybrid and standalone ML-KEM groups precede plain X25519.

An X25519MLKEM768 key share alone is 1216 bytes, so the default ClientHello spans
two Initial packets, and the ServerHello spans two as well. A server using stateless
Retry may answer multiple client datagrams with a Retry; the client ignores
subsequent Retries, as RFC 9000 requires. The feature increases CRYPTO send-buffer requirements and peak handshake
stack use. Earlier x86-64 release builds measured about 23 KiB additional
peak stack use, or about 14 KiB with `alloc`, which moves large ML-KEM key
material to the heap; these measurements predate the current feature layout. Measure
stack use on your target.

Create an ML-DSA identity with the corresponding `Identity::from_ml_dsa_*_seed`
constructor using a securely random 32-byte seed. All variants use pure FIPS 204
ML-DSA with an empty context, deterministic signing, and RFC 9881 DER SPKI.

| Variant | TLS scheme | Public key | Signature | CRYPTO buffer capacity |
| --- | --- | --- | --- | --- |
| ML-DSA-44 | 0x0904 | 1312 B | 2420 B | 5 KiB |
| ML-DSA-65 | 0x0905 | 1952 B | 3309 B | 6 KiB |
| ML-DSA-87 | 0x0906 | 2592 B | 4627 B | 8 KiB |

Buffers follow the largest enabled variant; expanded keys are computed on demand.
Measure peak stack usage on the target. The RustCrypto `ml-dsa` implementation
is not independently audited.

The `alloc` and key exchange features can be enabled independently or together.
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
The random source is a closure that fills a buffer. It may return `()`, or a
`Result` if it can fail, such as `|b| rng.try_fill_bytes(b)` for a
`rand_core::TryCryptoRng`; a failure closes the connection before any packet
is sent.

### Run the tests

The regular suite exercises every enabled identity type, same-algorithm
pairings, and cyclic mixed-algorithm pairings. Set a larger host test stack for
fixed-capacity connections:

```sh
RUST_MIN_STACK=16777216 cargo test --locked --all-targets
RUST_MIN_STACK=16777216 cargo test --locked --all-targets --features all-algorithms,alloc,defmt
RUST_MIN_STACK=16777216 cargo test --locked --all-targets --features all-algorithms,alloc,log
```

Run the remaining mixed-authentication pairings with:

```sh
RUST_MIN_STACK=16777216 cargo test --locked --all-targets --features all-algorithms,alloc,defmt remaining_key_type_pairs -- --ignored
```

CI runs these extended pairings with and without `alloc` on weekly scheduled
runs, manual dispatches, and release tags. All other feature profiles and their
regular tests remain part of push and pull-request CI. CI also compiles and
executes the standalone codec tests as a 32-bit Linux binary to exercise
`usize` conversion failures on an actual 32-bit target.

### Integration model

- Configure ALPN, identity, and peer authentication using `Config`, `Identity`,
  and `PeerAuth`.
- Start clients with `Connection::connect`; accept a client's first Initial
  with `Connection::accept`, or use `Endpoint` for server-side routing. After
  a stateless Retry, pass the client's original DCID to `accept`.
- Feed received datagrams into `handle_datagram`, drain outgoing datagrams with
  `poll_transmit`, and service `poll_timeout` / `handle_timeout` even when UDP is idle.
- Drain `poll_event` for connection and stream events; `Endpoint` serves
  connections round-robin. A closed connection's slot is released once all its
  events have been returned, by any later `poll_event`, `handle_timeout`, or
  slot allocation. Keep per-connection buffers and storage sized for your target.

### Unreliable datagrams

RFC 9221 DATAGRAM frames are enabled by giving `Connection` (and, for
servers, `Endpoint` and its store) a nonzero datagram queue capacity `D`:

```rust
use embedded_quic::Connection;

// 4 streams, 2 KiB stream buffers, 48 sent-packet records, 2 KiB datagram queues.
type Conn = Connection<'static, 4, 2048, 48, 2048>;
# let _ = core::mem::size_of::<Conn>();
```

`D` is the size in bytes of each of two queues, one outgoing and one incoming.
Each queued datagram also takes 2 bytes of its queue. With `D > 0` the
connection advertises `max_datagram_frame_size`, sized so that any frame it
accepts fits its receive queue. The default `D = 0` advertises nothing and
reserves no queue space.

- After `Event::Connected`, `datagram_max_size()` returns the largest payload
  the peer accepts, or `None` if it did not enable datagrams. Payloads are also
  limited to what fits one 1200-byte packet (about 1150 bytes), because this
  crate does not do path MTU discovery.
- `datagram_send` queues a copy and returns `Error::WouldBlock` while the
  outgoing queue is full. Queued datagrams are sent ahead of stream data, are
  congestion controlled, and are never retransmitted.
- `Event::DatagramReceived` signals arrivals; drain them with `datagram_recv`.
  A datagram that arrives while the incoming queue is full is discarded and
  counted in `Stats::datagrams_dropped`.

### Diagnostics

`handle_datagram` returns nothing, so a packet that is discarded leaves no
trace by default. Each connection counts discarded packets by reason in
`Stats::dropped` (a `DropCounts`, with one field per `DropReason`), and an
`Endpoint` counts datagrams it discarded before any connection saw them in
`Endpoint::drops()`: unknown connection IDs, unacceptable Initials,
admission limits, Retry budget, invalid tokens and so on.

```rust
# use embedded_quic::{Connection, DropReason};
# let conn: Connection<'static> = Connection::new();
let dropped = conn.stats().dropped;
if dropped.decryption_failed > 0 {
    // Keys do not match the peer's, or packets are being corrupted.
}
assert_eq!(dropped.get(DropReason::Duplicate), dropped.duplicate);
```

A clean handshake drops nothing. Some drops are routine afterwards:
duplicates after a retransmission, packets for keys not yet installed or
already discarded (`no_keys`), or a second Retry packet (`ignored`).

The optional `defmt` and `log` features log handshake progress, HelloRetryRequests,
the reason a connection closed (including a handshake timeout, which `CloseReason`
reports as `IdleTimeout`), and every dropped packet or datagram. Logging is
disabled by default. Select only one backend: `defmt` for embedded logging or
`log` for the standard Rust logging facade. The `defmt` feature also derives
`defmt::Format` for public types, such as `Event`, `CloseReason`, `Error` and
`Stats`. Messages use only the `debug` and `trace` levels. With `defmt`, set
`DEFMT_LOG=embedded_quic=debug` (drops are at `trace`); the default level
compiles these messages out, so host tests still link without a defmt logger.
With `log`, install a logger in the application and configure its filter
(e.g. `RUST_LOG=embedded_quic=debug` for an `env_logger`-based application).

## Security and release status

This is an early `0.3.0` implementation of QUIC and TLS 1.3. Do not treat this
release as independently security-audited or certified RFC-compliant.
Review and validate it for your deployment before using it with sensitive or
production traffic.

## Supported

- **Transport (RFC 9000, RFC 9002, RFC 9369).** Bidirectional and unidirectional streams, stream and connection flow control, ACK-based loss recovery, probe timeouts (PTO), and NewReno congestion control.
- **Unreliable datagrams (RFC 9221).** DATAGRAM frames with fixed-capacity send and receive queues; see [Unreliable datagrams](#unreliable-datagrams).
- **Paths.** NAT rebinding and client-initiated migration with path validation. Optional stateless Retry costs one round trip and validates the client address before reserving a server connection slot. Retry replies have their own global per-second budget (`Endpoint::set_retry_limit`), separate from handshake admission.
- **TLS 1.3 (RFC 8446, RFC 9001).** `TLS_CHACHA20_POLY1305_SHA256` by default, optional AES-256-GCM and AES-128-GCM, and QUIC key updates. Key exchange uses X25519MLKEM768 (`x25519mlkem768`, default), X25519 (`x25519`), P-256 ECDHE (`secp256r1`, opt-in), P-384 ECDHE (`secp384r1`, opt-in), the optional P-256/ML-KEM-768 and P-384/ML-KEM-1024 hybrids, or standalone ML-KEM-768/1024, in any combination. Unlike RFC 8446 §9.1, P-256 is not mandatory; see [P-256 is opt-in](#p-256-is-opt-in-deviation-from-rfc-8446). ALPN is required. Client SNI is optional.
- **Authentication.** Raw public keys (RFC 7250): ML-DSA-44/65/87 (`ml-dsa-44` default; `ml-dsa-65` and `ml-dsa-87` optional), Ed25519 with `ed25519` (`ed25519`), P-256 with `ecdsa_secp256r1_sha256` (`ecdsa-p256`, opt-in), and P-384 with `ecdsa_secp384r1_sha384` (`ecdsa-p384`, opt-in). Provision pins as SHA-256 digests of the peer's DER SubjectPublicKeyInfo. Servers can pin client keys for mutual authentication.

## Unsupported

- X.509 certificate chains, PKI validation and RSA authentication.
- TLS PSKs, session resumption, and 0-RTT. Each reconnect requires a full handshake.
- Classical key exchange and signatures in the default build; enable `x25519` and `ed25519` (or `secp256r1` and `ecdsa-p256`, or `secp384r1` and `ecdsa-p384`) for them.
- Path MTU discovery. Outgoing packets, and so datagrams, are limited to 1200 bytes.

## MCU sizing

| Per-connection limit | Default | Sizing constraint |
| --- | ---: | --- |
| Stream slots (`S`) | 4 | 1–32 shared across both directions and initiators |
| Send ring and receive window (`B`) | 2048 bytes each | Minimum 64 bytes. Size for per-stream bytes/s × RTT in seconds |
| Sent-packet records (`P`) | 48 | Minimum 20. Reserving 16 for PTO leaves 32 ordinary records at the default |
| Datagram queues (`D`) | 0 (disabled) | `2 × D` bytes. 0, or at least 64. Each datagram uses its length + 2 bytes of its queue |
| UDP payload | 1200 bytes TX, 1472 bytes RX | TX cap is fixed. Size the RX buffer for the configured receive limit |
| CRYPTO send buffers | 2 × 5 KiB | Maximum of the authentication budget (1/5/6/8 KiB for classical/ML-DSA-44/65/87) and encoded Initial flight budget rounded up to KiB. The ClientHello carries one key share, so even SecP384r1MLKEM1024 needs only 3 KiB. |
| CRYPTO receive window | 8 KiB | At least 8 KiB to receive a multi-group peer ClientHello, or the larger send-buffer capacity. |

Stream rings occupy `S × 2B` bytes, **16 KiB at the defaults**, plus about 400 bytes per slot for
acknowledged, lost and received byte ranges, before TLS state and packet tracking.
Each buffer tracks up to 8 disjoint ranges. A receiver refuses a frame that would
need a ninth island of out-of-order data, dropping its packet unacknowledged so the
peer resends it. A sender that runs out of ranges retransmits more than it strictly needs to. Use the target’s `size_of::<Connection>()` when budgeting static RAM. `ArrayStore` reserves all connection slots up front. With `--features alloc`, `HeapStore` allocates slots on demand up to a configured maximum. Each connection retains its fixed stream buffers.

Service `poll_timeout` deadlines even when UDP is idle. The host echo example (`examples/echo.rs`) shows the receive, timeout, and transmit loop.

## License

Licensed under either the MIT license (`LICENSE-MIT`) or the Apache License, Version 2.0 (`LICENSE-APACHE`), at your option.
