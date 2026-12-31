# embedded-quic-perf

Measures `embedded-quic` reliable stream or unreliable QUIC DATAGRAM goodput over UDP, iperf-style. The client runs on a host; the server runs on a host or a board:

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

# Unreliable QUIC DATAGRAMs; restart the one-shot server for each test
cargo run --locked --release --manifest-path perf/Cargo.toml -- \
    client 127.0.0.1:5201 --pin <hex> --datagram

# Reverse datagram test with a 512-byte message
cargo run --locked --release --manifest-path perf/Cargo.toml -- \
    client 127.0.0.1:5201 --pin <hex> -u -R -t 10 --datagram-size 512
```

The host server generates a new key, and so a new pin, on every run. Board servers keep running between tests.

| Client option | Default | |
|---|---|---|
| `--pin <hex>` | | Server's SHA-256 SPKI pin; required unless `--insecure` |
| `--insecure` | | Accept any server key |
| `-t`, `--time <s>` | 10 | Send duration, 1–3600 |
| `-P`, `--parallel <n>` | 1 | Data streams, 1–8 (stream mode only) |
| `-u`, `--datagram` | off | Use unreliable QUIC DATAGRAM frames instead of streams |
| `--datagram-size <bytes>` | 1100 | Message size including 8-byte sequence header, 9–1150; requires `--datagram` |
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
| `receiver` | **Goodput**: verified bytes; stream mode uses first byte to last FIN, datagram mode uses the sender's offer duration |
| `datagrams` | Datagram mode only: received / offered messages and missing messages (percentage) |
| `local dgrams` | Local QUIC DATAGRAM frames sent, received into the queue, and dropped due to a full receive queue |
| `fairness` | Jain's index across streams, with `-P` > 1 |
| `efficiency` | Application bytes / UDP payload bytes, handshake included |
| `loss` | Packets this endpoint sent and declared lost; read it on the sender |
| `cpu` | Process CPU time during the transfer (Unix only) |

The receiver checks every payload byte. In stream mode, the sender checks the receiver's exact per-stream byte counts; any mismatch fails the test.

In datagram mode, the sender offers messages as fast as QUIC congestion control and queue capacity permit, without retransmitting messages at the application layer. Each message carries an 8-byte sequence number so the receiver can independently verify its payload, even when messages are missing or reordered. The size option includes this sequence header; it is excluded from the application-byte rates. The selected size must fit the negotiated DATAGRAM limit (checked after connection). Datagrams do not fragment or use stream flow control.

The sender stops offering messages at the duration deadline, flushes its bounded local queue, and sends the reliable end marker. The receiver waits until every message is received or up to one second after the marker, then reports verified bytes using the sender's measured offer duration. Lost and late messages count as missing, including local receive-queue drops. Zero received messages is a valid outcome. The QUIC packet-loss line is distinct from the application datagram-loss line. CPU and efficiency statistics use the local transfer window (including any drain time) and UDP byte counts, respectively.

The same server command handles either mode; rebuild board firmware to use the new datagram mode. Stream mode retains its original wire request and behavior.

## Protocol

ALPN `embedded-quic-perf/1`, one connection per test. Integers are big-endian.

1. The client opens bidirectional stream 0 and sends a request: `EQP1`, reverse flag (`u8`), stream count (`u8`), two zero bytes, seconds (`u32`). The server replies `RDY1`.
2. The sender opens the unidirectional data streams, writes for the requested time, then finishes them.
3. The receiver sends a report and FIN: `RES1`, microseconds (`u64`), stream count (`u8`), bytes per stream (`u64` each). The sender replies `ACK1` and FIN.
4. The client closes the connection with code 0.

`testdata/protocol_v1.rs` holds the stream golden vectors, unchanged. Any change to them needs a new protocol version.

### Datagram extension

The new, distinct request magic `EQD1` extends the same ALPN without changing the existing stream protocol. Old stream-only servers do not support these requests.

1. On stream 0 the client sends `EQD1`, reverse flag (`u8`), logical flow count (must be 1), message size (`u16`), seconds (`u32`). The server replies `RDY1`. In reverse mode the client then writes `GO01` before the server starts sending.
2. The sender queues whole QUIC DATAGRAM messages: sequence (`u64`, starting at zero), then the stream-0 deterministic pattern at offset `sequence × (message size - 8)`. No unidirectional data streams are opened.
3. After its offer duration and once all queued messages have been emitted, the sender writes `END1`, measured microseconds (`u64`), offered datagram count (`u64`) to the control stream (no FIN).
4. After all messages arrive or the one-second drain, the receiver sends the existing one-entry `RES1` report and FIN, using the sender's duration. Its byte count must be a multiple of the payload size and no greater than the offered bytes. The sender replies `ACK1` and FIN. The client closes the connection.

## Tests

```sh
cargo test --locked --manifest-path perf/Cargo.toml
cargo test --locked --manifest-path perf/common/Cargo.toml
```
