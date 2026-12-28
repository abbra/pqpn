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
  `pqpn connect --tun` gives host-wide routing (needs root / `CAP_NET_ADMIN`),
  also usable as a subnet router for a whole LAN, with `--on-demand` opening
  the tunnel on the first packet.
- **Cipher suites**: suite `768` (ML-KEM-768, ML-DSA-65, SHA-256) by default,
  suite `1024` (ML-KEM-1024, ML-DSA-87, SHA-384) for CNSA 2.0; both with
  AES-256-GCM, one suite per gateway.
- **Gateway resilience & deployment**: shared virtual-IP pool via lease files,
  dead-peer timeout, client `fallback_servers`, PROXY protocol for layer-4 load
  balancers, operation behind an Nginx/Apache/HAProxy/Envoy/Caddy fronting TLS
  proxy, and hardened Fedora/RHEL packaging (dedicated `pqpn` user, strict
  `systemd` sandbox, confined `pqpn_t` SELinux policy).
- **Interactive remote graphics** (`pqpn screenshare`): on-demand remote
  desktops and rootless Podman GNOME/Weston sandboxes running on the gateway or
  on any registered peer behind NAT, using a pure post-quantum `IronRDP`
  client ↔ server stack (`plain-in-e2e`, `MS-RDPEGFX` H.264 `AVC420`, 48 kHz
  Opus audio, `DisplayControl`, direct Mutter capture) inside mandatory nested
  E2E `pqpn/v1` encryption, with an integrated GTK4/GStreamer viewer in
  `pqpn-editor`, shared `kuipa` fleet seal attestation or TOFU trust, and
  `pqpn_screenshare_t` SELinux confinement (see
  [Interactive remote graphics](https://abbra.github.io/pqpn/client/screenshare.html)).
- **Linux desktop NetworkManager integration** (`pqpn nm install`, `pqpn nm add`):
  native `NetworkManager` VPN plugin (`nm-pqpn-service`) exposing full OS-level
  L3 routing, DNS, and desktop VPN toggles (see [The PQPN editor](https://abbra.github.io/pqpn/client/editor.html) and
  [NetworkManager](https://abbra.github.io/pqpn/client/networkmanager.html)).
- **FreeIPA & `kuipa` integration**: zero-restart client authorization via
  FreeIPA CA-signed ML-DSA-65/87 client certificates, `kuipa seal` in-RAM key
  unlock and dynamic seal/realm/device admission, live `SIGHUP`/`mtime` peer
  reloads, and zero-line-of-sight unenrolled host bootstrapping using `kuipa`
  enrollment strings (see [FreeIPA and kuipa integration](https://abbra.github.io/pqpn/kuipa/overview.html)).
- **One-time invites** (`pqpn invite` / `pqpn join`): a gateway mints a
  `pqpn://join` link or QR code; the device generates its own key and is
  authorized without hand-copying peer IDs.
- **Android app** (`android/`): join with a one-time invite link or QR code,
  several saved gateways, per-app split tunnel, Quick Settings tile (see
  [Android app](https://abbra.github.io/pqpn/client/android.html)).
- **OpenWrt router & LuCI integration** (`contrib/openwrt/`): static `aarch64`
  `.apk` (OpenWrt 25.12+) and `.ipk` (OpenWrt 21.02–24.10 / GL.iNet 4.x)
  packages for routers such as ASUS ZenWiFi BT8 and GL.iNet GL-AX1800, with
  multi-profile client, one-click `pqpn://` join, client-side SVG QR codes,
  role presets, and live logs (see [OpenWrt routers and LuCI](https://abbra.github.io/pqpn/gateway/openwrt.html)).
- **Onboarding, exit-node & diagnostics**: `pqpn init server --preset home-lan|cloud-exit`,
  `ca_sha256` compact QR invites (compatible with large ML-DSA CAs),
  `--exit-node` / `exit_node = true`, zero-downtime TLS cert hot-reload,
  `pqpn doctor`, live `pqpn status`, short fingerprints (`pqpn peer-id --short`),
  and `# <label>` peer names in management sessions.
- **Self-contained browser extension & optional native apps** (`browser/`):
  Chrome MV3 and Firefox extension using the gateway's authenticated HTTPS/2
  `CONNECT` proxy and RFC 8441 WebSocket (`pqpn/v1`) tunnel, Firefox
  container-tab profiles, and optional FreeIPA, LDAPv3, PQ SSH, and Gateway
  Management consoles (see [Browser extension](https://abbra.github.io/pqpn/client/browser.html)).
- **In-band gateway management & observability** (`pqpn manage`,
  `pqpn-mgmt/v1`): fail-closed `observer_peers` / `admin_peers` access over
  `@pqpn-mgmt` for live session, peer, router, and browser-token management
  (see [Gateway API and management](https://abbra.github.io/pqpn/reference/gateway-api.html)).
- **Formal verification** (`contrib/tamarin/`): Tamarin symbolic models
  verifying all 54 lemmas across `handshake.spthy`, `rekey.spthy`,
  `replay.spthy`, `join.spthy`, and `join_lifecycle.spthy` (`contrib/tamarin/prove.sh`).
- **Cross-platform core**: Pure I/O-free protocol core (`pqpn-proto`) and
  `PacketDevice` abstraction used by the Linux TUN dataplane and the Android
  `VpnService` app. iOS `NEPacketTunnelProvider`, Windows Wintun, and macOS
  `utun` integrations are designed but **not built yet**; use the SOCKS5 /
  `CONNECT` proxy or the browser extension there (see
  [Platform integration](https://abbra.github.io/pqpn/development/platforms.html)).

## Quick Start

After building, initialize and start the gateway with a preset:

```sh
# On the gateway
pqpn init server --preset home-lan --hostname vpn.example.com
pqpn server --check
pqpn server
```

In another gateway terminal, create a single-use invite and share it securely:

```sh
pqpn invite --server vpn.example.com:8444 --ca-cert ~/.config/pqpn/cert.pem --name laptop
```

On the client, paste the link when `pqpn join` asks for it, then connect:

```sh
pqpn join                  # add --nm to register with NetworkManager
pqpn connect
```

The invite can also be opened or scanned in the Android app. For manual or
air-gapped authorization, initialize the client with
`pqpn init client --server vpn.example.com:8444 --server-peer-id <GATEWAY_ID>`
and run `pqpn authorize <CLIENT_ID> --name laptop` on the gateway.

See [Quick start](https://abbra.github.io/pqpn/quickstart.html) and
[Configuration](https://abbra.github.io/pqpn/reference/configuration.html) for details. The manual,
flag-by-flag setup follows.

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

## Documentation

The documentation is built as an [mdBook](https://rust-lang.github.io/mdBook/)
in `docs/` (with Mermaid diagrams):

```sh
mdbook build docs           # build static HTML into docs/book/
mdbook serve docs --open    # live preview in your browser
```

Key chapters (source in `docs/src/`):

- [Introduction & Quick Start](https://abbra.github.io/pqpn/quickstart.html) — Installation (COPR or
  source), setup, and troubleshooting
- [Gateway Administrators](https://abbra.github.io/pqpn/gateway/deploy.html) — Systemd deployment,
  [OpenWrt routers and LuCI](https://abbra.github.io/pqpn/gateway/openwrt.html), zero-restart
  authorization, routing/ACLs, RPM packaging & SELinux (`pqpn_t`)
- [Client Users](https://abbra.github.io/pqpn/client/connect.html) — Proxy mode, rootless L3
  (`--netns`), browser extension (`browser/`), NetworkManager, and Android app
- [FreeIPA & `kuipa` Integration](https://abbra.github.io/pqpn/kuipa/overview.html) — Sealed client
  identities, ML-DSA client certificates, dynamic seal/realm admission, and
  unenrolled host bootstrapping
- [Reference & Protocol Design](https://abbra.github.io/pqpn/reference/commands.html) — Complete CLI
  flags, TOML configuration, [Gateway API and management](https://abbra.github.io/pqpn/reference/gateway-api.html),
  [Performance and tuning](https://abbra.github.io/pqpn/reference/performance.html),
  `pqpn/v1` handshake/typestate design, and cross-platform integration

## Workspace Crates

| Crate | Description |
|---|---|
| `crates/pqpn-crypto` | OpenSSL-backed ML-KEM, ML-DSA, HKDF, AES-256-GCM, `PeerId`, `ReplayWindow` |
| `crates/pqpn-proto` | I/O-free typestate protocol state machine, CIDR routing, ACLs, wire codec |
| `crates/pqpn-transport` | Async HTTPS/2 + WebSocket transport, typestate `Tunnel`, `Gateway`, `L3Router`, `@pqpn-mgmt`, SOCKS5/CONNECT & browser proxy |
| `crates/pqpn-client` | Shared client lifecycle, `kuipa` seal unlock, and multi-gateway failover |
| `crates/pqpn-screenshare` | Interactive remote graphics host agent, pure-PQC `IronRDP` server/client/DVC stack, `MutterDesktopBridge`, rootless Podman launcher, `kuipa` fleet seal attestation, and TOFU trust store |
| `crates/pqpn-tun` | Rootless Linux TUN (`IFF_MULTI_QUEUE` / `IFF_VNET_HDR` GSO) and user/netns dataplane |
| `crates/pqpn-android` | UniFFI bindings over `pqpn-client` for the Android `VpnService` app |
| `crates/pqpn-browser` | Protected-context browser TCP stream adapter with fail-closed address-space checks |
| `crates/pqpn-cli` | Unprivileged `pqpn` CLI (`server`, `connect`, `manage`, `init`, `nm`) |

## License

GPL-3.0-or-later.
