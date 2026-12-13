# embedded-quic-perf

Measures `embedded-quic` stream goodput over UDP, iperf-style. The client runs on a host; the server runs on a host or a board:

- [`stm32`](stm32/README.md): NUCLEO-H753ZI, Ethernet
- [`esp32`](esp32/README.md): ESP32-C3, Wi-Fi

## Usage

Run from the repository root. Inside a firmware directory, Cargo picks up that board's target.

```sh
# Server: prints its pin, serves one test, exits
cargo run --locked --release --manifest-path perf/Cargo.toml -- server

# Client
cargo run --locked --release --manifest-path perf/Cargo.toml -- \
    client 127.0.0.1:5201 --pin <hex>
```

The host server generates a new key, and so a new pin, on every run. Board servers keep running between tests.

| Client option | Default | |
|---|---|---|
| `--pin <hex>` | | Server's SHA-256 SPKI pin; required unless `--insecure` |
| `--insecure` | | Accept any server key |
| `-t`, `--time <s>` | 10 | Send duration, 1–3600 |
| `-P`, `--parallel <n>` | 1 | Data streams, 1–8 |
| `-R`, `--reverse` | | Server sends |

| Server option | Default | |
|---|---|---|
| `-b`, `--bind <addr>` | `0.0.0.0:5201` | Listen address |

| Common option | Default | |
|---|---|---|
| `--congestion <cc>` | `new-reno` | `new-reno` or `cubic`; affects the local sender only |
| `--interval-ms <ms>` | 1000 | Progress interval, 1–60000 |
| `--socket-buffer <bytes>` | 4194304 | Requested UDP socket buffer size, each way |

## Output

| Line | Meaning |
|---|---|
| `queued` | Bytes the sender handed to QUIC; not goodput |
| `receiver` | **Goodput**: verified bytes, timed from the first byte to the last FIN |
| `fairness` | Jain's index across streams, with `-P` > 1 |
| `efficiency` | Application bytes / UDP payload bytes, handshake included |
| `loss` | Packets this endpoint sent and declared lost; read it on the sender |
| `cpu` | Process CPU time during the transfer (Unix only) |

The receiver checks every payload byte, and the sender checks the receiver's per-stream byte counts. Any mismatch fails the test.

## Protocol

ALPN `embedded-quic-perf/1`, one connection per test. Integers are big-endian.

1. The client opens bidirectional stream 0 and sends a request: `EQP1`, reverse flag (`u8`), stream count (`u8`), two zero bytes, seconds (`u32`). The server replies `RDY1`.
2. The sender opens the unidirectional data streams, writes for the requested time, then finishes them.
3. The receiver sends a report and FIN: `RES1`, microseconds (`u64`), stream count (`u8`), bytes per stream (`u64` each). The sender replies `ACK1` and FIN.
4. The client closes the connection with code 0.

`testdata/protocol_v1.rs` holds the golden vectors. Any change to them needs a new protocol version.

## Tests

```sh
cargo test --locked --manifest-path perf/Cargo.toml
cargo test --locked --manifest-path perf/common/Cargo.toml
```
