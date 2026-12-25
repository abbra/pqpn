# Performance and tuning

## Recommendations

- **MTU (`mtu = 9000`):** the tunnel runs over a reliable stream, so a large
  inner MTU does not cause fragmentation and greatly reduces the cost per byte.
- **Parallel connections (`shards = 4`–`8`):** several flows at once in `--netns`,
  `--tun` or NetworkManager mode then use more CPU cores. A single flow does not
  get faster.
- **Build for the CPU:** on a dedicated gateway, a build with
  `RUSTFLAGS="-C target-cpu=native"` can use all its CPU features; see
  [Building from source](../development/building.md#workspace).

## Throughput

Typical single-host 2-hop `iperf3` throughput on a 12-core Ryzen AI 9 HX 370
(built with `RUSTFLAGS="-C target-cpu=native"`):

- `MTU=1380`, `SHARDS=1`: ~5.5 Gbps (1 stream) / ~5.9 Gbps (4 streams)
- `MTU=1380`, `SHARDS=8`: ~11.3 Gbps (4 streams)
- `MTU=9000`, `SHARDS=8`: ~14.7–15.1 Gbps (4 streams, 0 retransmits)

## Cost of single operations

Benchmarked in release mode on Linux with OpenSSL 4.0.3:

| Operation | Suite / Payload | Median Latency | Throughput / Rate |
|---|---|---:|---:|
| Full 3-msg PQ handshake (dual ML-KEM + mutual ML-DSA) | `ML-KEM-768 / ML-DSA-65` | 1.65 ms | ~608 handshakes/s |
| Full 3-msg PQ handshake (CNSA 2.0) | `ML-KEM-1024 / ML-DSA-87` | 2.05 ms | ~487 handshakes/s |
| In-band ML-KEM epoch rekey | `ML-KEM-768` | 108.5 µs | ~9,214 rekeys/s |
| Data-plane AEAD round-trip (`seal` + wire + `open`) | `1400 B` (MTU) | 1.10 µs | 1.18 GiB/s |
| Data-plane AEAD round-trip (`seal` + wire + `open`) | `64 KiB` | 11.91 µs | 5.13 GiB/s |
| End-to-end HTTP `CONNECT` → `h2` PQ tunnel → `Gateway` | `64 KiB` echo | 69.8 µs | 1.75 GiB/s |
| End-to-end HTTP `CONNECT` → `h2` PQ tunnel → `Gateway` | `1 MiB` echo | 819.6 µs | 2.38 GiB/s |

How these were measured, and how the data plane works, is described in
[Data plane internals and benchmarks](../development/dataplane.md).
