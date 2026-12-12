# embedded-quic-perf

Measures the goodput of [`embedded-quic`](..) between two hosts over UDP.

## Usage

On the server:

```sh
cargo run --release -- server
```

It listens on `0.0.0.0:5201`, prints a `Server pin:`, runs one test and exits. The pin changes on every start.

On the client, pass the server's address and that pin:

```sh
cargo run --release -- client 192.0.2.1:5201 --pin <hex>
```

Use `--insecure` instead of `--pin` to skip server authentication.

```sh
# 30 s download over 4 parallel streams, CUBIC on the sending side
cargo run --release -- --congestion cubic server
cargo run --release -- client 192.0.2.1:5201 --pin <hex> -R -P 4 -t 30
```

## Options

| Option | Side | Default | |
|---|---|---|---|
| `-t, --time <s>` | client | 10 | Test duration (1–3600) |
| `-P, --parallel <n>` | client | 1 | Parallel streams (1–8) |
| `-R, --reverse` | client | off | Server sends, client receives |
| `--pin <hex>` | client | | Server pin to verify |
| `--insecure` | client | off | Don't verify the server |
| `-b, --bind <addr>` | server | `0.0.0.0:5201` | Listen address |
| `--congestion <cc>` | both | `new-reno` | `new-reno` or `cubic`; each side picks its own |
| `--interval-ms <ms>` | both | 1000 | Progress report interval |
| `--socket-buffer <bytes>` | both | 4 MiB | UDP socket buffer size |

Global options (`--congestion`, `--interval-ms`, `--socket-buffer`) may go before or after the subcommand.

## Output

```text
forward (client -> server) | 4 stream(s) | 3 s | local sender
[  queued]   0.000-  1.000 s   201328561 B   1610.621 Mbit/s  rtt=  0.754 ms cwnd=  5721865 B lost+0
      queued:    619463512 bytes /    3.000 s =   1651.839 Mbit/s
    receiver:    619463512 bytes /    3.003 s =   1650.432 Mbit/s
    stream 0:    169156185 bytes /    3.003 s =    450.682 Mbit/s
    stream 1:    150306264 bytes /    3.003 s =    400.460 Mbit/s
    stream 2:    150184231 bytes /    3.003 s =    400.135 Mbit/s
    stream 3:    149816832 bytes /    3.003 s =    399.156 Mbit/s
    fairness: 0.9972 (Jain's index; 1 = equal shares, 1/4 = one stream got everything)
  efficiency: 619463512 app bytes in 637991688 UDP payload bytes sent = 97.10 % (2.99 % overhead)
        loss: 0 of 532246 packets sent (0.000 %)
         cpu: 2.973 s user+sys over 3.003 s (99 % of one core) = 1667.1 Mbit per CPU-second
```

The `receiver` line is the result: the goodput, meaning bytes delivered to the receiving application divided by the time taken. Both sides print it. The `queued` line is what the sender handed to QUIC, so it can run ahead of goodput. With more than one stream, the `stream` lines split that goodput by stream over the same interval, and `fairness` is Jain's index over those shares: (Σx)² / (n·Σx²), which is 1 when every stream got the same and 1/n when one stream got everything. Progress lines show, per interval, goodput on the receiver (`[received]`) or the queued rate on the sender (`[  queued]`), along with RTT, congestion window and packets lost.

Every payload byte is derived from its stream and offset, and the receiver checks each one as it is read. The sender then checks the receiver's byte count for every stream against its own. This catches lost, duplicated, reordered, shifted or corrupted data, and data delivered on the wrong stream. The pattern repeats every 65,521 bytes (a prime), so a shift by an exact multiple of that would go unnoticed. The run exits non-zero, naming the stream and offset, if any byte or count is wrong, or if the transfer fails.

The last three lines show what moving that data cost this endpoint:

- `efficiency` divides application bytes by the UDP payload bytes this side sent (sender) or received (receiver) over the whole connection, handshake included. IP and UDP headers aren't counted. On the sender, the gap is QUIC framing, encryption overhead and retransmissions. The receiver can't see packets that were lost on the way, so its figure is a little higher when there is loss.
- `loss` is the packets this endpoint declared lost, out of those it sent. On the receiver these are mostly ACK packets.
- `cpu` is this process's user plus system CPU time from its first data byte until the transfer completed, and the goodput that time bought. It is not available on non-Unix platforms.

## Linux tuning

The kernel caps `--socket-buffer` at `net.core.rmem_max` and `net.core.wmem_max`, which many distributions set to 208 KiB. If the receive buffer is too small, datagrams are dropped before QUIC sees them, and those drops look like congestion. Raise both limits to at least the requested size, on both hosts:

```sh
sudo sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216
```

On startup the tool prints `UDP buffers: receive=… send=…`. Linux reports double the size it applied, so a 4 MiB request that took full effect shows as 8 MiB. A smaller figure means the cap is still too low.

At high packet rates the NIC can also fill its backlog queue before packets reach the socket. If that happens, raise `net.core.netdev_max_backlog` (default 1000):

```sh
sudo sysctl -w net.core.netdev_max_backlog=5000
```

To check where packets are dropped, compare `nstat -az UdpRcvbufErrors UdpSndbufErrors` before and after a run. If these counters grew, the socket buffers are too small. Drops counted in the second column of `/proc/net/softnet_stat` mean the backlog queue overflowed.

`sysctl -w` changes last until reboot. To keep them, put them in a file under `/etc/sysctl.d/` and run `sudo sysctl --system`.

## Tips

- Expect one CPU core at 100 % on each side while a test runs.
- Results reflect large buffers chosen for maximum goodput, not the small defaults a device would use. See [Sizing](../README.md#sizing).