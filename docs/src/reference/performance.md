# Performance and tuning

PQPN is designed for high-throughput post-quantum tunneling without sacrificing
memory safety or unprivileged operation.

## Dataplane optimizations

- **Release profile:** `[profile.release]` enables thin LTO (`lto = "thin"`) and
  `codegen-units = 1` for cross-crate inlining across `pqpn-crypto`,
  `pqpn-proto`, and `pqpn-transport`.
- **Cached AEAD & in-place decryption:** `pqpn-crypto` caches the OpenSSL
  `AES-256-GCM` `CipherAlg` descriptor in a `OnceLock` and provides
  `open_in_place` / `open_wire_in_place` to decrypt frames directly inside the
  received `BytesMut` buffer without intermediate allocations.
- **Full-duplex session locking:** Active `Session` instances use a
  `tokio::sync::RwLock` with an `AtomicU64` send counter and per-window replay
  mutexes, allowing concurrent TX sealing and RX decryption without holding an
  exclusive session lock.
- **Zero-copy L3 batch routing:** `L3Router::route_batch` validates and routes
  `IpPacketBatch` frames under a single table read lock using zero-copy `Bytes`
  slices and a SplitMix64 word-sized 5-tuple flow hash.
- **HTTP/2 & WebSocket transport:** The gateway configures 8 MiB per-stream and
  16 MiB connection flow-control windows with a 128 KiB max frame size; RFC 6455
  WebSocket unmasking uses 32-byte chunked XOR so LLVM lowers bulk masking to
  native SIMD instructions.
- **Linux multi-queue TUN & TCP GSO:** In `--netns` and `--tun` modes, `pqpn`
  opens one `IFF_MULTI_QUEUE` TUN queue per shard (falling back to a single
  queue if unsupported), binds each shard's receive channel 1:1 to a TUN queue
  writer, and enables `IFF_VNET_HDR` (`TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6`)
  to accept 64 KiB kernel super-packets and segment TCPv4/TCPv6 in userspace.

## Microbenchmarks (`cargo bench`)

Run the Criterion microbenchmark suites in release mode:

```sh
# Protocol microbenchmarks (handshakes, epoch rekey, AEAD round-trip)
cargo bench -p pqpn-proto --bench protocol

# End-to-end HTTPS/2 + unprivileged proxy throughput
cargo bench -p pqpn-transport --bench transport
```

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

## End-to-end L3 throughput (`iperf3`)

`crates/pqpn-tun/tests/netperf_bench.sh` launches a local gateway and two
namespaced peers (`Peer A → TUN → PQPN/TLS → Gateway → PQPN/TLS → TUN → Peer B`):

```sh
BIN=target/release/pqpn QUICK=1 DURATION=5 MTU=9000 SHARDS=8 \
  sh crates/pqpn-tun/tests/netperf_bench.sh
```

Typical single-host 2-hop `iperf3` throughput on a 12-core Ryzen AI 9 HX 370
(built with `RUSTFLAGS="-C target-cpu=native"`):

- `MTU=1380`, `SHARDS=1`: ~5.5 Gbps (1 stream) / ~5.9 Gbps (4 streams)
- `MTU=1380`, `SHARDS=8`: ~11.3 Gbps (4 streams)
- `MTU=9000`, `SHARDS=8`: ~14.7–15.1 Gbps (4 streams, 0 retransmits)

## Android benchmark

To benchmark the Android `VpnService` tunnel inside the headless x86_64
emulator, run:

```sh
./contrib/ci/android-iperf.sh
```

See [Android app](../client/android.md) for details.

## Tuning recommendations

- **MTU (`mtu = 9000`):** Because the outer carrier is reliable HTTP/2 over TLS,
  jumbo inner MTUs (`9000`) avoid fragmentation and dramatically reduce per-packet
  framing and AEAD overhead.
- **Parallel shards (`shards = 4`–`8`):** Multi-flow workloads in `--netns`,
  `--tun`, or `NetworkManager` mode scale across CPU cores via 5-tuple flow
  pinning and Linux multi-queue TUN.
- **Host-native CPU codegen:** For dedicated gateway appliances, build with
  `RUSTFLAGS="-C target-cpu=native"` to unlock host-native AVX2/NEON codegen.

See also [Deploying a gateway](../gateway/deploy.md#scalability) and
[Rootless L3 mode](../client/netns.md).
