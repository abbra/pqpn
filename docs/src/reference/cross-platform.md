# Cross-platform and mobile integration

`pqpn-proto` has **zero OS or async runtime dependencies**, and
`pqpn-transport` exposes the platform-agnostic `PacketDevice` trait and
`TunnelMux::bridge_packet_device`.

## Platform support matrix

| Platform | Privilege model | Integration path |
|---|---|---|
| **Linux (Unprivileged)** | Zero root / zero `CAP_NET_ADMIN` | Built-in SOCKS5 & HTTP `CONNECT` proxy, or rootless `--netns` L3 namespace |
| **Linux Desktop** | System VPN via `NetworkManager` | `nm-pqpn-service` + `libnm` GTK3/GTK4 plugin + `pqpn-editor` |
| **Android** | Unprivileged app (`VpnService`) | [App](../client/android.md): `establish().detachFd()` bridged to `PacketDevice` via UniFFI |
| **iOS / macOS** | Sandboxed `NEPacketTunnelProvider` | `packetFlow.readPackets` / `writePackets` bridged to `PacketDevice` over C-FFI/Swift |
| **Windows** | Unprivileged proxy or Wintun | Built-in SOCKS5 / HTTP `CONNECT` proxy today; Wintun via `PacketDevice` |

## Android (`VpnService`)

Implemented: see [Android app](../client/android.md). The app is Kotlin and
Compose over a UniFFI wrapper (`pqpn-android`) around `pqpn-client`; the
tunnel fd from `VpnService.Builder.establish()` is bridged to `PacketDevice`.

## iOS and macOS (`NEPacketTunnelProvider`)

1. Compile `pqpn-proto` + `pqpn-transport` as a `staticlib` with a C-FFI shim
   for Swift.
2. Apply `RouteConfig` to `NEPacketTunnelNetworkSettings`
   (`NEIPv4Settings`, `NEDNSSettings`, `mtu`).
3. Bridge `packetFlow.readPackets` / `writePackets` to `TunnelMux`.

## Benchmarks

```sh
# Protocol microbenchmarks (handshakes, epoch rekey, AEAD round-trip)
cargo bench -p pqpn-proto --bench protocol

# End-to-end HTTPS/2 + unprivileged proxy throughput
cargo bench -p pqpn-transport --bench transport
```

See [Performance and tuning](performance.md) for measured results and tuning
guidance.
