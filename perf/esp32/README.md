# embedded-quic-perf-esp32

[`embedded-quic-perf`](../README.md) server for the ESP32-C3, using esp-hal, Embassy and Wi-Fi. The board is its own access point.

## Run

Requires [espflash v4.7+](https://github.com/esp-rs/espflash):

```sh
cargo install espflash --locked
```

1. Connect the board over USB, then flash and open the log:

   ```sh
   cd perf/esp32
   cargo run --release --locked
   ```

2. Join the open Wi-Fi network `embedded-quic-perf`. It accepts one station and has no internet access.
3. Copy the server pin from the log. From the repository root, in another terminal:

   ```sh
   cargo run --locked --release --manifest-path perf/Cargo.toml -- \
       client 192.168.77.1:5201 --pin <hex>
   ```

Add `-R` to make the board send, or `--datagram` / `-u` to benchmark QUIC DATAGRAMs (works in either direction). See the [client options](../README.md#usage).

## Network

The board is `192.168.77.1/24` and runs a DHCP server with a single lease, `192.168.77.2`. Without DHCP, give the host that address, with no gateway.

## Settings

Set at build time through environment variables:

```sh
EQP_AP_CHANNEL=11 EQP_CONGESTION=cubic cargo run --release --locked
```

| Variable | Default | |
|---|---|---|
| `EQP_AP_SSID` | `embedded-quic-perf` | Network name, 1–32 bytes |
| `EQP_AP_CHANNEL` | 6 | 2.4 GHz channel, 1–11 |
| `EQP_CPU_MHZ` | 160 | 80 or 160 |
| `EQP_PORT` | 5201 | UDP port, not 67 |
| `EQP_MAX_STREAMS` | 1 | Largest `-P` accepted, 1–8 |
| `EQP_WINDOW` | 12288 | Send and receive buffer per stream slot, in bytes |
| `EQP_DATAGRAM_BUFFER` | 4800 | QUIC DATAGRAM queue bytes per direction, 1154–262144; 0 disables datagram mode |
| `EQP_PACKETS` | 40 | Sent-packet slots, 32–4096 |
| `EQP_UDP_RX` | 8 | UDP receive queue, in datagrams |
| `EQP_UDP_TX` | 4 | UDP transmit queue, in datagrams |
| `EQP_WIFI_HEAP_KIB` | 24 | Heap beyond the QUIC reservation, 16–64 |
| `EQP_CONGESTION` | `new-reno` | `new-reno` or `cubic` |
| `EQP_INTERVAL_MS` | 1000 | Progress interval |
| `EQP_IDENTITY_KEY` | random per boot | P-384 private key, 48 bytes of hex |

Set `EQP_IDENTITY_KEY` to keep the pin across resets. The key is stored in flash in the clear, so use a throwaway one:

```sh
export EQP_IDENTITY_KEY=$(openssl rand -hex 48)
```

## Memory

Wi-Fi, the RTOS and QUIC share one heap, made of 64 KiB of reclaimed bootloader RAM plus a static reservation of:

```text
EQP_WIFI_HEAP_KIB × 1024
  + 2 × (1 + 2 × EQP_MAX_STREAMS) × EQP_WINDOW
  + 2 × EQP_DATAGRAM_BUFFER
  + 160 × EQP_PACKETS
  + size_of::<Conn>()
```

The stack gets the remaining RAM. The link fails if that is under 96 KiB.

- **Link fails:** lower `EQP_WINDOW`, `EQP_MAX_STREAMS`, `EQP_PACKETS`, `EQP_DATAGRAM_BUFFER` or the UDP queues.
- **`connection buffers unavailable` in the log:** the heap ran out. Raise `EQP_WIFI_HEAP_KIB`, or lower the same settings.

The log reports heap use at startup, after the handshake and after each test. Stack high-water and CPU use are not measured.

## Tests

The build defaults to the RISC-V target, so name the host's:

```sh
cargo test --locked --lib --target "$(rustc -vV | sed -n 's/^host: //p')"
```
