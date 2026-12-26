# Data plane internals and benchmarks

For settings and measured results, see
[Performance and tuning](../reference/performance.md).

## Optimizations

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
- **Batches from the egress TUN:** the gateway reads all waiting packets into one
  buffer, segments TCP super-packets there in place, and routes them under one
  table lock. Reads with fewer than 16 packets (large MTU) are delivered packet
  by packet, which is faster for them.
- **Routes of devices are hashed:** `RoutingTable` keeps single addresses in a hash
  table, so the number of connected devices does not slow down a lookup.
- **Buffers of the send path are reused:** they are freed when a connection has
  nothing to send for a second.
- **HTTP/2 & WebSocket transport:** The gateway configures 8 MiB per-stream and
  16 MiB connection flow-control windows with a 128 KiB max frame size; RFC 6455
  WebSocket unmasking uses 32-byte chunked XOR so LLVM lowers bulk masking to
  native SIMD instructions.
- **Linux multi-queue TUN & TCP GSO:** In `--netns` and `--tun` modes, `pqpn`
  opens one `IFF_MULTI_QUEUE` TUN queue per shard (falling back to a single
  queue if unsupported), binds each shard's receive channel 1:1 to a TUN queue
  writer, and enables `IFF_VNET_HDR` (`TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6`)
  to accept 64 KiB kernel super-packets and segment TCPv4/TCPv6 in userspace.
- **Session table:** `SessionTable` is sharded across 16 `RwLock` buckets keyed by
  `SessionId` to avoid global lock contention.
- **Shards:** extra connections join the primary session via `ShardJoin`. A word
  hash of the 5-tuple pins each flow to one shard, which avoids reordering.

## Rootless namespace (`--netns`)

The process inside the namespace creates the TUN interface and passes its file
descriptors back over a Unix socket to the unprivileged `pqpn` process. That
process bridges IP packets over the tunnel. If the kernel lacks `IFF_VNET_HDR` and
`TUNSETOFFLOAD`, `pqpn` falls back to plain `IFF_TUN`.

## Microbenchmarks (`cargo bench`)

Run the Criterion microbenchmark suites in release mode:

```sh
# Protocol microbenchmarks (handshakes, epoch rekey, AEAD round-trip)
cargo bench -p pqpn-proto --bench protocol

# End-to-end HTTPS/2 + unprivileged proxy throughput
cargo bench -p pqpn-transport --bench transport
```

## End-to-end L3 throughput (`iperf3`)

`crates/pqpn-tun/tests/netperf_bench.sh` launches a local gateway and two
namespaced peers (`Peer A → TUN → PQPN/TLS → Gateway → PQPN/TLS → TUN → Peer B`):

```sh
BIN=target/release/pqpn QUICK=1 DURATION=5 MTU=9000 SHARDS=8 \
  sh crates/pqpn-tun/tests/netperf_bench.sh
```

## Android benchmark

`./contrib/ci/android-iperf.sh` benchmarks the tunnel with iperf3 from the
emulator, next to a no-VPN run that shows the emulator's own network ceiling
(a few hundred Mbit/s); it needs a host `iperf3` as well. Throughput on a
real phone is not comparable with either.
