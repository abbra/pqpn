# PQPN — Post-Quantum Private Network over HTTPS

`pqpn` is a modern, scalable post-quantum VPN written in idiomatic Rust that
runs completely as an **unprivileged user** over standard **HTTPS (HTTP/2 over
TLS 1.3)** connections.

All cryptography is provided by OpenSSL 3.5+/4.0 through
[`native-ossl`](https://crates.io/crates/native-ossl) and `rustls-native-ossl`
(FIPS 203 **ML-KEM**, FIPS 204 **ML-DSA**, **AES-256-GCM**, and **HKDF-SHA2**),
respecting the host's system crypto policy and FIPS provider with zero
RustCrypto or BoringSSL/`ring` dependencies.

## Key Features

- **Unprivileged by default**: No root or `CAP_NET_ADMIN` required. Clients
  expose a local loopback **SOCKS5 (RFC 1928) + HTTP `CONNECT`** proxy
  immediately usable by browsers, `curl`, `git`, and SSH.
- **Post-quantum end-to-end security**:
  - Mutual **ML-DSA-65/87** identity authentication pinned by SHA-256 `PeerId`.
  - Dual **ML-KEM-768/1024** key exchange resisting harvest-now-decrypt-later
    attacks even if outer TLS terminates at a CDN or reverse proxy.
  - In-band ML-KEM epoch rekeying with zero-drop previous-epoch grace window
    and 128-packet sliding anti-replay protection.
- **Compile-time protocol safety**: Built with sealed **typestate traits**
  (`Session<Role, State>` and `Tunnel<State>`) so sending traffic before
  authentication, overlapping rekeys, or reusing closed sessions are compile
  errors.
- **Full L3 & L4 routing**:
  - Gateway virtual IPv4 pool (`10.100.0.0/16` default), longest-prefix-match
    CIDR routing table, source anti-spoofing, and peer-to-peer L3 forwarding.
  - Gateway-pushed `RouteConfig` (virtual IP, routes, DNS, MTU) and client
    split-tunneling (`--route` / `--exclude-route`).
  - Anti-SSRF `DestinationAcl` enabled by default on gateway egress.
- **Rootless full-device L3 on Linux** (`pqpn connect --netns -- <cmd>`): like
  rootless Podman, the command runs in a private user+network namespace with a
  TUN interface and routes into the tunnel. No proxy awareness, no root.
- **Linux desktop NetworkManager integration** (`pqpn nm install`, `pqpn nm add`):
  native `NetworkManager` VPN plugin (`nm-pqpn-service`) exposing full OS-level
  L3 routing, DNS, and desktop VPN toggles (see [NetworkManager and desktop GUI](docs/src/client/networkmanager.md)).
- **FreeIPA & `kuipa` integration**: zero-restart client authorization via
  FreeIPA CA-signed ML-DSA-65/87 client certificates, `kuipa seal` in-RAM key
  unlock and dynamic seal/realm/device admission, live `SIGHUP`/`mtime` peer
  reloads, and zero-line-of-sight unenrolled host bootstrapping using `kuipa`
  enrollment strings (see [FreeIPA and kuipa integration](docs/src/kuipa/overview.md)).
- **Android app** (`android/`): join with a one-time invite link or QR code,
  several saved gateways, per-app split tunnel, Quick Settings tile (see
  [Android app](docs/src/client/android.md)).
- **Self-contained browser extension & optional native apps** (`browser/`):
  Chrome MV3 and Firefox extension using the gateway's authenticated HTTPS/2
  `CONNECT` proxy and RFC 8441 WebSocket (`pqpn/v1`) tunnel, Firefox
  container-tab profiles, and optional FreeIPA, LDAPv3, PQ SSH, and Gateway
  Management consoles (see [Browser integration](docs/src/client/browser.md)).
- **In-band gateway management & observability** (`pqpn manage`,
  `pqpn-mgmt/v1`): fail-closed `observer_peers` / `admin_peers` access over
  `@pqpn-mgmt` for live session, peer, router, and browser-token management
  (see [Gateway API and management](docs/src/reference/gateway-api.md)).
- **Formal verification** (`contrib/tamarin/`): Tamarin symbolic models
  verifying all 28 lemmas across `handshake.spthy`, `rekey.spthy`, and
  `replay.spthy` (`contrib/tamarin/prove.sh`).
- **Cross-platform & mobile ready**: Pure I/O-free protocol core (`pqpn-proto`)
  and `PacketDevice` abstraction for Linux TUN FDs, Android `VpnService`,
  iOS `NEPacketTunnelProvider`, Windows Wintun, and macOS `utun`.

## Quick Start

After building, the fastest path is the guided setup (details in
[Quick start](docs/src/quickstart.md) and [Configuration](docs/src/reference/configuration.md)):

```sh
pqpn init server --hostname vpn.example.com        # gateway: keys, cert, server.toml
pqpn init client --server vpn.example.com:8444 --server-peer-id <GATEWAY_ID>
pqpn authorize <CLIENT_ID> --name laptop           # live-reloaded by a running gateway
pqpn server                                        # gateway
pqpn connect                                       # client (or: pqpn connect -- ssh 10.100.0.7 with netns = true)
```

The manual, flag-by-flag setup follows.

### Requirements

- Rust **1.89+** (edition 2024)
- OpenSSL **3.5+** (or 4.0+) with development headers (`openssl-devel` / `libssl-dev`)
- C compiler, `libclang` (`clang-devel`), and `pkg-config`

### Build

```sh
cargo build --release
# Binary is at target/release/pqpn
```

### 1. Generate Post-Quantum Keys

```sh
# Server ML-DSA identity + ML-KEM static key
pqpn keygen --dir ./server-keys

# Client ML-DSA identity
pqpn keygen --dir ./client-keys
```

Note the `peer-id` printed for each side (or query it anytime with
`pqpn peer-id --identity ./client-keys/identity.json`).

### 2. Generate a TLS Certificate for the HTTPS/2 Gateway

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout ./server-keys/tls.key -out ./server-keys/tls.crt \
  -days 365 -nodes -subj "/CN=localhost"
```

### 3. Start the Unprivileged Gateway

```sh
pqpn server \
  --listen 127.0.0.1:8444 \
  --identity ./server-keys/identity.json \
  --kem ./server-keys/kem.json \
  --tls-cert ./server-keys/tls.crt \
  --tls-key ./server-keys/tls.key \
  --allow-peer <CLIENT_PEER_ID> \
  --subnet 10.100.0.0/16 \
  --push-route 0.0.0.0/0
```

### 4. Connect as an Unprivileged Client

```sh
pqpn connect \
  --server 127.0.0.1:8444 \
  --sni localhost \
  --server-peer-id <SERVER_PEER_ID> \
  --identity ./client-keys/identity.json \
  --proxy-listen 127.0.0.1:1080 \
  --exclude-route 192.168.0.0/16
```

### 5. Route Applications Through the Tunnel

```sh
# Using SOCKS5
curl --socks5-hostname 127.0.0.1:1080 https://example.com

# Using HTTP CONNECT
curl --proxy http://127.0.0.1:1080 https://example.com

# SSH over PQPN
ssh -o ProxyCommand="nc -X connect -x 127.0.0.1:1080 %h %p" user@host.example
```

## Measured Performance

Benchmarked in release mode on Linux with OpenSSL 4.0.3 (`cargo bench`):

| Operation | Suite / Payload | Median Latency | Throughput / Rate |
|---|---|---:|---:|
| Full 3-msg PQ handshake (dual ML-KEM + mutual ML-DSA) | `ML-KEM-768 / ML-DSA-65` | 1.65 ms | ~608 handshakes/s |
| Full 3-msg PQ handshake (CNSA 2.0) | `ML-KEM-1024 / ML-DSA-87` | 2.05 ms | ~487 handshakes/s |
| In-band ML-KEM epoch rekey | `ML-KEM-768` | 108.5 µs | ~9,214 rekeys/s |
| Data-plane AEAD round-trip (`seal` + wire + `open`) | `1400 B` (MTU) | 1.10 µs | 1.18 GiB/s |
| Data-plane AEAD round-trip (`seal` + wire + `open`) | `64 KiB` | 11.91 µs | 5.13 GiB/s |
| End-to-end HTTP `CONNECT` → `h2` PQ tunnel → `Gateway` | `64 KiB` echo | 69.8 µs | 1.75 GiB/s |
| End-to-end HTTP `CONNECT` → `h2` PQ tunnel → `Gateway` | `1 MiB` echo | 819.6 µs | 2.38 GiB/s |

## Documentation

The documentation is built as an [mdBook](https://rust-lang.github.io/mdBook/)
in `docs/` (with Mermaid diagrams):

```sh
mdbook build docs           # build static HTML into docs/book/
mdbook serve docs --open    # live preview in your browser
```

Key chapters (source in `docs/src/`):

- [Introduction & Quick Start](docs/src/quickstart.md) — Installation (COPR or
  source), setup, and troubleshooting
- [Gateway Administrators](docs/src/gateway/deploy.md) — Systemd deployment,
  zero-restart authorization, routing/ACLs, RPM packaging & SELinux (`pqpn_t`)
- [Client Users](docs/src/client/connect.md) — Proxy mode, rootless L3
  (`--netns`), browser extension (`browser/`), NetworkManager, and Android app
- [FreeIPA & `kuipa` Integration](docs/src/kuipa/overview.md) — Sealed client
  identities, ML-DSA client certificates, dynamic seal/realm admission, and
  unenrolled host bootstrapping
- [Reference & Protocol Design](docs/src/reference/commands.md) — Complete CLI
  flags, TOML configuration, [Gateway API and management](docs/src/reference/gateway-api.md),
  `pqpn/v1` handshake/typestate design, and cross-platform integration

## Workspace Crates

| Crate | Description |
|---|---|
| `crates/pqpn-crypto` | OpenSSL-backed ML-KEM, ML-DSA, HKDF, AES-256-GCM, `PeerId`, `ReplayWindow` |
| `crates/pqpn-proto` | I/O-free typestate protocol state machine, CIDR routing, ACLs, wire codec |
| `crates/pqpn-transport` | Async HTTPS/2 + WebSocket transport, typestate `Tunnel`, `Gateway`, `L3Router`, `@pqpn-mgmt`, SOCKS5/CONNECT & browser proxy |
| `crates/pqpn-client` | Shared client lifecycle, `kuipa` seal unlock, and multi-gateway failover |
| `crates/pqpn-tun` | Rootless Linux TUN (`IFF_MULTI_QUEUE` / `IFF_VNET_HDR` GSO) and user/netns dataplane |
| `crates/pqpn-android` | UniFFI bindings over `pqpn-client` for the Android `VpnService` app |
| `crates/pqpn-browser` | Protected-context browser TCP stream adapter with fail-closed address-space checks |
| `crates/pqpn-cli` | Unprivileged `pqpn` CLI (`server`, `connect`, `manage`, `init`, `nm`) |

## License

GPL-3.0-or-later.
