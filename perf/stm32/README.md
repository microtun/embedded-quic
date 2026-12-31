# embedded-quic-perf-stm32

[`embedded-quic-perf`](../README.md) server for the NUCLEO-H753ZI, using Embassy and the on-board Ethernet. No heap.

## Run

Requires [probe-rs](https://probe.rs):

```sh
cargo install probe-rs-tools --locked
```

1. Connect the board's ST-LINK USB port, and its Ethernet port directly to the host.
2. Flash and open the log:

   ```sh
   cd perf/stm32
   cargo run --release --locked
   ```

3. Once the Ethernet link is up, the log shows the server pin. From the repository root, in another terminal:

   ```sh
   cargo run --locked --release --manifest-path perf/Cargo.toml -- \
       client 192.168.77.1:5201 --pin <hex>
   ```

Add `-R` to make the board send, or `--datagram` / `-u` to benchmark QUIC DATAGRAMs (works in either direction). See the [client options](../README.md#usage).

## Network

The board is `192.168.77.1/24` and runs a DHCP server with a single lease, `192.168.77.2`. Without DHCP, give the host that address, with no gateway. Don't connect the board to an existing LAN: its DHCP server will answer other clients.

## Settings

Set at build time through environment variables:

```sh
EQP_CONGESTION=cubic cargo run --release --locked
```

| Variable | Default | |
|---|---|---|
| `EQP_CPU_MHZ` | 480 | 400 or 480; revision Y chips need 400 |
| `EQP_PORT` | 5201 | UDP port, not 67 |
| `EQP_MAX_STREAMS` | 1 | Largest `-P` accepted, 1–8 |
| `EQP_WINDOW` | 45056 | Send and receive buffer per stream slot, in bytes |
| `EQP_DATAGRAM_BUFFER` | 4800 | QUIC DATAGRAM queue bytes per direction, 1154–262144; 0 disables datagram mode |
| `EQP_PACKETS` | 80 | Sent-packet slots, 32–4096 |
| `EQP_UDP_RX` | 32 | UDP receive queue, in datagrams |
| `EQP_UDP_TX` | 12 | UDP transmit queue, in datagrams |
| `EQP_CONGESTION` | `new-reno` | `new-reno` or `cubic` |
| `EQP_INTERVAL_MS` | 1000 | Progress interval |
| `EQP_MAC` | from chip UID | 6 bytes of hex |
| `EQP_IDENTITY_KEY` | random per boot | P-384 private key, 48 bytes of hex |

Set `EQP_IDENTITY_KEY` to keep the pin across resets. The key is stored in flash in the clear, so use a throwaway one:

```sh
export EQP_IDENTITY_KEY=$(openssl rand -hex 48)
```

## Memory

Everything lives in the 512 KiB of AXI SRAM, and the stack gets what the statics leave. The link fails if that is under 80 KiB.

Stream buffers dominate, at `2 × (1 + 2 × EQP_MAX_STREAMS) × EQP_WINDOW` bytes: 264 KiB by default. Lower `EQP_WINDOW` when raising `EQP_MAX_STREAMS`. QUIC DATAGRAM rings add `2 × EQP_DATAGRAM_BUFFER` bytes to the statics (9600 by default); set the buffer to 0 for a stream-only build or lower the window if the stack guard fails.

The log reports the stack high-water mark after the handshake and after each test.

## Notes

- `cpu` is time not spent asleep in `WFE`. Interrupts taken while asleep count as idle.
- The D-cache is off because the Ethernet driver does no cache maintenance.
