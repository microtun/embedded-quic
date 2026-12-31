# embedded-quic

A `no_std` QUIC client and server for microcontrollers. Post-quantum key exchange by default.
No heap, no `unsafe`, no I/O.

- **Sans-io.** You bring the socket, the clock and the RNG. The library only turns datagrams in into datagrams out.
- **No allocator.** Every buffer has a size fixed at compile time, and a connection is a plain value you can put in a `static`. `alloc` is optional.
- **Post-quantum key exchange by default.** SecP384r1MLKEM1024 key exchange, ECDSA P-384 signatures, ChaCha20-Poly1305.
- **Pinned keys, not certificates.** TLS 1.3 with raw public keys (RFC 7250). A peer is authenticated by the SHA-256 hash of its public key, with no X.509 and no CA store.

## Usage

```toml
[dependencies]
embedded-quic = "0.6"
```

A client is one loop. Feed it datagrams, fire its timer, handle events, and send what it produces:

```rust,no_run
use embedded_quic::{Config, Connection, Error, Event, Instant, PathId, PeerAuth};

static ALPN: [&[u8]; 1] = [b"my-proto"];
// SHA-256 of the server's public key, from `Identity::spki_sha256`.
static SERVER_KEY: [[u8; 32]; 1] = [[0; 32]];
static CONFIG: Config = {
    let mut cfg = Config::new(&ALPN);
    cfg.peer_auth = PeerAuth::Pinned(&SERVER_KEY);
    cfg
};

fn run(
    mut recv: impl FnMut(&mut [u8]) -> Option<usize>,
    mut send: impl FnMut(&[u8]),
    now: impl Fn() -> Instant,
    rng: impl FnMut(&mut [u8]),
) -> Result<(), Error> {
    let mut conn: Connection = Connection::new();
    conn.connect(&CONFIG, now(), rng)?;
    let mut buf = [0; 1500];

    while !conn.is_closed() {
        while let Some(n) = recv(&mut buf) {
            conn.handle_datagram(now(), PathId::INITIAL, &mut buf[..n]);
        }
        if conn.poll_timeout().is_some_and(|deadline| deadline <= now()) {
            conn.handle_timeout(now());
        }
        while let Some(event) = conn.poll_event() {
            match event {
                Event::Connected => {
                    let id = conn.open_bidi()?;
                    conn.stream_write(id, b"hello", true)?;
                }
                Event::StreamReadable(id) => {
                    let mut data = [0; 512];
                    while let Ok((n, fin)) = conn.stream_read(id, &mut data) {
                        println!("{:?}", &data[..n]);
                        if fin {
                            conn.close(now(), 0, "done");
                        }
                    }
                }
                _ => {}
            }
        }
        while let Some((_, n)) = conn.poll_transmit(now(), &mut buf) {
            send(&buf[..n]);
        }
        // Sleep until a datagram arrives or `conn.poll_timeout()` passes.
    }
    Ok(())
}
```

A server runs the same loop, starting with `Connection::accept`, or hands routing for many connections to `Endpoint`. Make its key with `Identity::from_p384_secret` and give clients `identity.spki_sha256()` to pin.

NewReno is the congestion controller unless you set `cfg.congestion_control = CongestionControl::Cubic`. CUBIC regains its window faster after a loss on long, fast paths; on short paths it behaves like NewReno. Each endpoint picks its own; the peer doesn't need to match. Either controller grows its window only while the window is what limits sending, so CUBIC helps only once `B` and `P` (see [Sizing](#sizing)) are large enough not to cap the flight first.

Connections start in QUIC v1 and move to v2 if both sides support it. To stay on v1, set `cfg.versions = &[Version::V1]`.

To see both sides working over real UDP, run `cargo run --example echo`.

## Sizing

All memory is set by the const generics on `Connection<'a, S, B, P, D, M, H>`:

| | Meaning | Default |
|-----|---------------------------------------------------|------|
| `S` | Concurrent stream slots (1–32) | 4 |
| `B` | Per-stream send buffer and receive window, in bytes | 2048 |
| `P` | Sent-packet slots, 16 of them reserved for probes | 48 |
| `D` | Datagram queue each way, in bytes (0 disables datagrams) | 0 |
| `M` | Paths besides the initial one (0–7; 0 disables [multipath](#multiple-paths)) | 0 |
| `H` | [NAT traversal](#nat-traversal) attempts at once, and addresses a server can advertise (0–16; 0 disables both) | 0 |

Without `alloc`, all of this memory is inline in the `Connection` value. With `alloc`, the buffers sized by `B`, `P` and `D` are allocated on the heap when `connect` or `accept` first starts the connection, and reused if it starts again; if that allocation fails, they return `Error::WouldBlock`. The handshake's CRYPTO buffers (about 11 KB with the default algorithms) are allocated the same way and freed once the handshake is confirmed. The `Connection` value is then a few kilobytes plus about 320 bytes per stream slot, whatever `B`, `P` and `D` are, so `new_boxed` never builds a large value on the stack.

Choose them from your bandwidth-delay product. Each stream moves at most `B` bytes per round trip, the connection at most `S × B`, and no more than `P − 16` packets are in flight at once. With the defaults, one stream carries about 20 KB/s over a 100 ms link. The default `P` alone caps the flight at 32 × 1200 bytes, about 3 Mbit/s at 100 ms, whatever the congestion window; to let a larger window carry traffic, raise `S × B` and `P − 16` to cover your bandwidth-delay product.

## Multiple paths

With `M` above 0 on both sides, a client can use several network paths at once ([RFC 10069]), say Wi-Fi and cellular, for failover or for their combined capacity:

```rust,no_run
use embedded_quic::{Connection, Error, Instant, PathId, PathStatus};

fn open_cellular_path(
    conn: &mut Connection<'static, 4, 2048, 48, 0, 1>,
    now: Instant,
) -> Result<(), Error> {
    // Your own name for the second pair of addresses. The first is `PathId::INITIAL`.
    const CELLULAR: PathId = PathId(1);

    if conn.can_open_path() {
        let id = conn.open_path(now, CELLULAR)?;
        // Optional: use it only while Wi-Fi does not respond.
        conn.set_path_status(id, PathStatus::Backup)?;
    }
    Ok(())
}
```

- The same two calls carry every path. Send each datagram from the interface that belongs to the `PathId` that `poll_transmit` returns, and pass what arrives to `handle_datagram` with the `PathId` of its interface.
- `Event::PathOpened` and `Event::PathClosed` report on paths, and `path_stats` gives each one's RTT, window and whether it responds. `abandon_path` closes one; its slot is free for a new path a few round trips later.
- A server needs nothing but `M`: an `Endpoint` learns the additional client addresses by itself. `Config::allow_active_migration` must stay on.

Every path has its own congestion window and packet numbers. Data goes to the available path with the lowest RTT that has room in its window, and spills over to the next. After two probe timeouts in a row, a path's data moves to the others until it responds again. The windows are not coupled, so two paths through one bottleneck take two flows' share of it.

An additional path costs about 1.9 KB with the default `P`, plus 8 bytes for each further `P`. The `P` slots are shared by all paths. A stream reassembles at most 8 gaps, and drops packets that would add another. If the paths' delays differ a lot, a second path may therefore add little throughput; marking it `Backup` avoids that.

## NAT traversal

Two devices behind NATs can start out over a relay and then move to a direct path. This takes two extensions, both Internet-Drafts that may still change:

- **Address discovery** ([draft-ietf-quic-address-discovery]) tells an endpoint its address outside the NAT. Set `cfg.address_discovery` on both sides, and have the side that provides addresses call `handle_datagram_from` (or `Endpoint::observe_addresses`). The other gets `Event::ObservedAddress`.
- **NAT traversal** ([draft-seemann-quic-nat-traversal]) opens the direct path. It needs `H` above 0 on both sides. The server advertises its addresses, and the client picks pairs of addresses for both to probe at the same time.

The relay is yours to provide: anything that forwards UDP payloads will do. An address learned from another server is only good for the socket it was learned on, so use the same socket for the direct path.

```rust,no_run
use embedded_quic::{Connection, Error, Event, Instant, PathId, PunchStatus};
use std::net::SocketAddr;

type Conn = Connection<'static, 4, 2048, 48, 0, 0, 2>;
// Your own name for the direct path. The relay is `PathId::INITIAL`.
const DIRECT: PathId = PathId(1);

/// `local` is our address outside the NAT.
fn client(conn: &mut Conn, now: Instant, event: Event, local: SocketAddr) -> Result<(), Error> {
    match event {
        // Either may come first.
        Event::ServerAddresses | Event::PunchAvailable
            if conn.active_path() != DIRECT && conn.available_punches() > 0 =>
        {
            let server = conn.server_addresses().find(|s| s.address.is_ipv4() == local.is_ipv4());
            if let Some(server) = server {
                // From now on, send what `poll_transmit` returns for `DIRECT`
                // to `server.address`.
                conn.punch(now, DIRECT, local, &server)?;
            }
        }
        Event::PunchDone { status: PunchStatus::Succeeded, .. } => conn.migrate(now, DIRECT)?,
        _ => {}
    }
    Ok(())
}

fn server(conn: &mut Conn, now: Instant, event: Event) -> Result<(), Error> {
    // Beforehand: `conn.advertise_addresses(&[...], &[])`.
    if let Event::PunchRequested { id, client, .. } = event {
        // The client chose this address. Do not let it reach into your network.
        if client.port() >= 1024 {
            // From now on, send what `poll_transmit` returns for `DIRECT` to `client`.
            conn.accept_punch(now, id, DIRECT)?;
        } else {
            conn.reject_punch(id)?;
        }
    }
    Ok(())
}
```

- While an attempt runs, datagrams can arrive from addresses you have not seen. Give each its own `PathId` and pass them on; an `Endpoint` does so by itself.
- With multipath, use `open_path` instead of `migrate` to keep the relay as a fallback.
- `Config::allow_active_migration` must stay on at the server.
- `Config::max_punch_attempts` bounds how often a client can make the server send to an address of the client's choosing. Each attempt takes at most three datagrams if nobody answers.

One attempt costs about 460 bytes.

## Performance

Single-stream, 10-second transfers using NewReno congestion control.

Reproduce the benchmarks using the [host perf tool](perf/README.md) and
[NUCLEO-H753ZI benchmark firmware](perf/stm32/README.md) or
[ESP32-C3 Wi-Fi benchmark firmware](perf/esp32/README.md).

### AMD Ryzen 7 8845HS (x86-64)

Linux, UDP loopback, local sender
(`S=18`, `B=262144`, `P=1024`).

| Metric | Result |
|---|---:|
| Goodput | 1.724 Gbit/s |
| Protocol efficiency | 96.98% |
| CPU utilisation | 100% of one core |
| Smoothed RTT | 0.373 ms |
| Local packet loss | 0% |
| Handshake duration | 82.54 ms |

### ESP32-C3 (RISC-V RV32IMC, 160 MHz)

2.4 GHz Wi-Fi SoftAP, heap-backed (`alloc`), local receiver
(`S=3`, `B=12288`, `P=40`).

| Metric | Result |
|---|---:|
| Goodput | 4.31 Mbit/s |
| Protocol efficiency | 96.62% |
| Smoothed RTT | 7.65 ms |
| Local packet loss | 0% |
| Handshake duration | 872 ms |
| First flight build time | 7.96 ms |
| Heap in use after transfer (including Wi-Fi) | 131 KiB |

Not particularly fast, but reasonable given the ESP32-C3's relatively poor [cryptographic performance](https://www.oryx-embedded.com/benchmark/espressif/crypto-esp32-c3.html).

### STM32H753 (ARM Cortex-M7, 480 MHz)

NUCLEO-H753ZI, Ethernet, heap-free, local receiver
(`S=3`, `B=45056`, `P=80`).

| Metric | Result |
|---|---:|
| Goodput | 19.2 Mbit/s |
| Protocol efficiency | 97.01% |
| CPU utilisation | 99% |
| Smoothed RTT | 4.17 ms |
| Local packet loss | 0% |
| Handshake duration | 447 ms |
| First flight build time | 1.85 ms |
| Peak stack usage | 53 KiB |

## Features

Enable any combination, as long as there is at least one key exchange, one signature scheme and one cipher. Defaults are in **bold**.

| | |
|--------------|---|
| Key exchange | **`secp384r1mlkem1024`**, `x25519mlkem768`, `secp256r1mlkem768`, `ml-kem-768`, `ml-kem-1024`, `x25519`, `secp256r1`, `secp384r1` |
| Signatures | **`ecdsa-p384`**, `ecdsa-p256`, `ed25519` |
| Ciphers | **`chacha20-poly1305`**, `aes-128-gcm`, `aes-256-gcm` |
| Other | `alloc`, `defmt` or `log` (pick one), `all-algorithms` |

## Supported

- QUIC v1 ([RFC 9000], [RFC 9001], [RFC 9002]) and QUIC v2 ([RFC 9369])
- Version negotiation between v1 and v2 ([RFC 9368])
- TLS 1.3 ([RFC 8446]) with raw public keys ([RFC 7250]), optional client authentication, ALPN ([RFC 7301]) and SNI ([RFC 6066])
- Hybrid post-quantum key exchange ([RFC 10024]) and standalone ML-KEM ([draft-ietf-tls-mlkem])
- ECDSA (P-256, P-384) and Ed25519 signatures
- Bidirectional and unidirectional streams, with stream and connection flow control
- Unreliable datagrams ([RFC 9221])
- NewReno congestion control with pacing ([RFC 9002 §7]), or CUBIC ([RFC 9438])
- Key updates ([RFC 9001 §6])
- Connection migration and NAT rebinding, with path validation ([RFC 9000 §9])
- Multiple simultaneous paths ([RFC 10069])
- Address discovery ([draft-ietf-quic-address-discovery]-01)
- NAT traversal ([draft-seemann-quic-nat-traversal]-04), with the server address advertisements it builds on ([draft-munizaga-quic-alternative-server-address]-02)
- Server address validation with Retry tokens, plus per-address admission limits ([RFC 9000 §8.1])
- Detection of incoming stateless resets ([RFC 9000 §10.3])

## Not supported

- 0-RTT and session resumption
- X.509 certificates and CA chains: peers are authenticated by pinned key only
- Sending stateless resets
- Server preferred address ([RFC 9000 §9.6]): the parameter is validated, then ignored
- Staged version rollout across a server fleet ([RFC 9368 §5])
- ECN
- Coupled congestion control across paths ([RFC 6356])
- Congestion controllers other than NewReno and CUBIC, and HyStart++
- HTTP/3 or any other application protocol: this crate is the transport only

[RFC 6066]: https://www.rfc-editor.org/rfc/rfc6066
[RFC 6356]: https://www.rfc-editor.org/rfc/rfc6356
[RFC 7250]: https://www.rfc-editor.org/rfc/rfc7250
[RFC 7301]: https://www.rfc-editor.org/rfc/rfc7301
[RFC 8446]: https://www.rfc-editor.org/rfc/rfc8446
[RFC 9000]: https://www.rfc-editor.org/rfc/rfc9000
[RFC 9000 §8.1]: https://www.rfc-editor.org/rfc/rfc9000#section-8.1
[RFC 9000 §9]: https://www.rfc-editor.org/rfc/rfc9000#section-9
[RFC 9000 §9.6]: https://www.rfc-editor.org/rfc/rfc9000#section-9.6
[RFC 9000 §10.3]: https://www.rfc-editor.org/rfc/rfc9000#section-10.3
[RFC 9001]: https://www.rfc-editor.org/rfc/rfc9001
[RFC 9001 §6]: https://www.rfc-editor.org/rfc/rfc9001#section-6
[RFC 9002]: https://www.rfc-editor.org/rfc/rfc9002
[RFC 9002 §7]: https://www.rfc-editor.org/rfc/rfc9002#section-7
[RFC 9221]: https://www.rfc-editor.org/rfc/rfc9221
[RFC 9368]: https://www.rfc-editor.org/rfc/rfc9368
[RFC 9368 §5]: https://www.rfc-editor.org/rfc/rfc9368#section-5
[RFC 9369]: https://www.rfc-editor.org/rfc/rfc9369
[RFC 9438]: https://www.rfc-editor.org/rfc/rfc9438
[RFC 10024]: https://www.rfc-editor.org/rfc/rfc10024
[RFC 10069]: https://www.rfc-editor.org/rfc/rfc10069
[draft-ietf-quic-address-discovery]: https://datatracker.ietf.org/doc/draft-ietf-quic-address-discovery/
[draft-munizaga-quic-alternative-server-address]: https://datatracker.ietf.org/doc/draft-munizaga-quic-alternative-server-address/
[draft-seemann-quic-nat-traversal]: https://datatracker.ietf.org/doc/draft-seemann-quic-nat-traversal/
[draft-ietf-tls-mlkem]: https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/

## License

Licensed under either of [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.