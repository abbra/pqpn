# PQPN — Post-Quantum Private Network over HTTPS

`pqpn` is a modern, scalable, post-quantum VPN designed to run completely as an
**unprivileged user** over standard **HTTPS (HTTP/2 over TLS 1.3)** connections.
It follows the cryptographic and engineering principles of `kuipa`:

- **OpenSSL-only cryptography** via [`native-ossl`](https://crates.io/crates/native-ossl)
  and `rustls-native-ossl` (FIPS 203 ML-KEM, FIPS 204 ML-DSA, AES-256-GCM,
  HKDF-SHA2-256/384). No RustCrypto or BoringSSL/`ring` in the dependency tree.
- **Compile-time protocol safety via typestate traits**: invalid handshake
  orderings, sending data before authentication, or reusing closed sessions are
  compile errors.
- **Zero-privilege operation by default**: clients run as ordinary users using
  an embedded SOCKS5 / HTTP `CONNECT` proxy or a pre-opened OS tunnel file
  descriptor (Android `VpnService`, iOS `NEPacketTunnelProvider`, systemd FD
  passing, or later Wintun/`utun`).

---

## 1. Architecture Overview

```text
+-----------------------------------------------------------------------+
|  Applications (Browser, SSH, Mobile Apps, OS Routing)                 |
+------------------------+----------------------------------------------+
                         |
         Unprivileged    |    Pre-opened Tunnel FD (Mobile / Desktop)
       SOCKS5 / CONNECT  |    (Android VpnService, iOS NEPacketTunnel,
         (127.0.0.1)     |     Linux TUN FD, macOS utun, Win Wintun)
                         v
+-----------------------------------------------------------------------+
|  pqpn-cli / Mobile FFI Host (thin platform shell)                     |
+-----------------------------------------------------------------------+
|  pqpn-transport (async HTTPS/2 via h2 + tokio-rustls + native-ossl)   |
|  - Tunnel<S: TunnelState> typestate over HTTP/2 multiplexed streams   |
|  - Session migration / mobile roaming (Wi-Fi <-> 5G)                  |
|  - Sharded Gateway session table + peer allowlist + IP pool           |
+-----------------------------------------------------------------------+
|  pqpn-proto (I/O-free state machine, embeddable everywhere)           |
|  - Session<R: Role, S: SessionState> typestate traits                 |
|  - 3-message mutual PQ handshake (ML-KEM + ML-DSA)                    |
|  - Framed AEAD data plane, replay window, epoch rekeying              |
+-----------------------------------------------------------------------+
|  pqpn-crypto (OpenSSL 3.5+/4.0 via native-ossl)                       |
|  - FIPS 203 ML-KEM-768 / ML-KEM-1024                                  |
|  - FIPS 204 ML-DSA-65 / ML-DSA-87                                     |
|  - Domain-separated HKDF, AES-256-GCM, SecretBuf zeroization          |
+-----------------------------------------------------------------------+
```

### Workspace Crates

| Crate | Purpose | I/O |
|---|---|---|
| `pqpn-crypto` | OpenSSL-backed ML-KEM, ML-DSA, HKDF, AES-256-GCM, `PeerId`, `ReplayWindow` | None |
| `pqpn-proto` | Pure typestate protocol state machine (`Session<R, S>`), wire codec, framing | None |
| `pqpn-transport` | HTTPS/2 (`h2` + `tokio-rustls` + `rustls-native-ossl`), `Tunnel<S>`, SOCKS5/CONNECT proxy, `Gateway` | Async Tokio |
| `pqpn-cli` | Unprivileged `pqpn` binary (`keygen`, `peer-id`, `server`, `connect`) | Async Tokio |

---

## 2. Cryptographic Protocol (`pqpn/v1`)

### Defense-in-Depth Layering

1. **Outer Transport (HTTPS / TLS 1.3 over TCP:443)**:
   Uses `rustls` with `rustls-native-ossl` (OpenSSL provider), negotiating TLS
   1.3 and `ALPN: h2`. This traverses NATs, enterprise proxies, and mobile
   carrier firewalls identically to normal HTTPS traffic.
2. **Inner End-to-End Post-Quantum Tunnel**:
   Even if outer TLS is terminated at a scalable L7 edge / CDN / reverse proxy,
   all VPN traffic remains end-to-end post-quantum authenticated and encrypted
   between the client and the `pqpn` gateway.

### Handshake (Mutual ML-DSA + Dual ML-KEM)

```text
Client (id_c, pinned server PeerId)                  Server (id_s, static kem_s, allowlist)
-----------------------------------                  -------------------------------------
(ek_ce, dk_ce) = ML-KEM.KeyGen()
r_c = Rand(32)
  ---- ClientHello(suite, pk_c, ek_ce, r_c) ---->
                                                     Verify pk_c in allowlist
                                                     (ct_se, ss_1) = ML-KEM.Encaps(ek_ce)
                                                     r_s = Rand(32); sid = Rand(16)
                                                     h_1 = H(domain || ClientHello || ct_se || r_s || sid || ek_s)
                                                     sig_s = ML-DSA.Sign(id_s, ctx="pqpn-shello", h_1)
  <--- ServerHello(pk_s, ek_s, ct_se, r_s, sid, sig_s) ----
Verify PeerId(pk_s) == pinned_server
Verify ML-DSA.Verify(pk_s, h_1, sig_s)
ss_1 = ML-KEM.Decaps(dk_ce, ct_se)
(ct_cs, ss_2) = ML-KEM.Encaps(ek_s)
h_2 = H(h_1 || ct_cs)
sig_c = ML-DSA.Sign(id_c, ctx="pqpn-cfin", h_2)
  ---- ClientFinish(ct_cs, sig_c) -------------->
                                                     ss_2 = ML-KEM.Decaps(dk_s, ct_cs)
                                                     Verify ML-DSA.Verify(pk_c, h_2, sig_c)

Both derive from (ss_1 || ss_2, h_2) via Domain("pqpn/v1") HKDF:
  - c2s_key (32B), c2s_iv_prefix (4B)
  - s2c_key (32B), s2c_iv_prefix (4B)
  - rekey_secret (32B)
```

### Security Properties

- **Quantum-resistant confidentiality (Harvest-Now-Decrypt-Later)**: Protected
  by two independent ML-KEM encapsulations (`ss_1` ephemeral-to-client, `ss_2`
  client-to-server static/ephemeral) combined in HKDF.
- **Mutual post-quantum authentication**: Both sides sign the running transcript
  with FIPS 204 ML-DSA using distinct FIPS 204 context strings (`pqpn-shello`,
  `pqpn-cfin`) to prevent cross-protocol or reflection attacks.
- **Forward secrecy & post-compromise security**: In-band epoch rekeying
  (`RekeyInit` / `RekeyAck`) performs a fresh ML-KEM exchange chained with
  `rekey_secret`, rotating traffic keys into `epoch + 1` and zeroizing old
  keys via `SecretBuf`.
- **Anti-replay**: Every data frame carries a strictly monotonic 64-bit counter
  authenticated in the AEAD nonce (`iv_prefix || counter_be`) and AAD
  (`sid || epoch || kind || stream_id || counter`). Receivers validate counters
  against a 128-packet sliding replay window.
- **System crypto policy**: All ML-KEM and ML-DSA operations respect OpenSSL's
  `SystemPolicy` (and FIPS provider when enabled).

---

## 3. Typestate Traits Design

Invalid protocol states are unrepresentable at compile time using **sealed
typestate traits**:

### Protocol Layer (`pqpn-proto`)

- `Role` (sealed): `Client`, `Server`
- `SessionState` (sealed):
  - `Init` — identity keys loaded, handshake not started
  - `HelloSent` (Client) — ephemeral ML-KEM keypair held, awaiting `ServerHello`
  - `AwaitingFinish` (Server) — `ServerHello` emitted, awaiting `ClientFinish`
  - `Established` — active data plane
  - `Rekeying` — in-flight ML-KEM rekey; retains previous epoch receiver key for
    in-flight packets while awaiting peer confirmation
  - `Closed` — terminal state; keys wiped on transition
- Capability traits:
  - `AuthenticatedState: SessionState` — exposes `session_id()`, `peer_id()`, `epoch()`
  - `TrafficState: AuthenticatedState` — implemented **only** for `Established`
    and `Rekeying`; unlocks `seal_frame()` and `open_frame()`
  - `RekeyableState: TrafficState` — implemented **only** for `Established`;
    prevents overlapping concurrent rekeys at compile time

### Transport Layer (`pqpn-transport`)

- `TunnelState` (sealed): `Disconnected`, `TlsReady`, `Active`, `Closed`
- `ActiveTunnel`: only `Tunnel<Active>` exposes `open_tcp_stream()`,
  `send_ip_packet()`, and `rekey()`, making it impossible to transmit user
  traffic before the PQ handshake succeeds.

---

## 4. Scalability & Cross-Platform Plan

### Server Scalability
- **Stateless L7 frontends**: HTTPS/2 connections can be load-balanced across
  stateless TLS terminators (or directly to `pqpn` gateways) with sticky
  routing by `SessionId` header (`x-pqpn-session`).
- **Sharded Session Table**: `Gateway` partitions active sessions across
  independent shards keyed by `SessionId`, minimizing lock contention under
  high peer counts.
- **HTTP/2 stream multiplexing**: A single persistent HTTPS/2 connection per
  device multiplexes hundreds of concurrent TCP/UDP flows without opening
  multiple TCP sockets or suffering cross-stream head-of-line blocking at the
  application layer.

### Platform Support Matrix

| Platform | Privilege Model | Integration Path |
|---|---|---|
| **Linux (Unprivileged)** | Zero root / zero `CAP_NET_ADMIN` | Built-in SOCKS5 & HTTP `CONNECT` proxy (`127.0.0.1`), or pre-opened TUN FD via systemd socket/FD passing |
| **Android** | Unprivileged app (`VpnService`) | `VpnService.Builder.establish().detachFd()` passed into `pqpn-proto` + `pqpn-transport` via JNI/UniFFI; `SessionId` roaming handles Wi-Fi ↔ 5G switches |
| **iOS** | Sandboxed `NEPacketTunnelProvider` | Packet flow bridged to `PacketSource`/`PacketSink` traits over C-FFI/Swift |
| **Windows (Later)** | Userspace Wintun or SOCKS5 proxy | Same `PacketSource`/`PacketSink` trait backed by Wintun |
| **macOS (Later)** | `NEPacketTunnelProvider` / `utun` / SOCKS5 | Same `PacketSource`/`PacketSink` trait |

---

## 5. Routing, Virtual IP Pool, Split-Tunneling, and ACLs

### Virtual IP Pool & Route Advertisement (`FrameKind::RouteConfig`)
- Immediately after the mutual post-quantum handshake completes, `Gateway`
  allocates a virtual IPv4 address from `IpPool` (default `10.100.0.0/16`,
  reserving `.0`, `.1` gateway, and broadcast) and installs a `/32` host route
  in `L3Router`.
- `Gateway` pushes an encrypted `FrameKind::RouteConfig` frame containing the
  assigned virtual IP, advertised CIDR `routes`, `dns_servers`, and `mtu`
  (default `1380`).

### L3 Peer-to-Peer Routing & Anti-Spoofing (`L3Router`)
- Incoming `FrameKind::IpPacket` frames are inspected by a zero-`unsafe`
  IPv4/IPv6 header parser (`inspect_ip_packet`).
- **Source anti-spoofing**: packets whose source IP does not match the sender's
  assigned virtual IP are dropped.
- **Longest-prefix-match**: `RoutingTable<PeerRouteHandle>` routes packets to
  the destination peer's encrypted session (re-encrypted under the destination
  peer's `TrafficKey` over its HTTPS/2 stream).
- Clients bridge any OS `PacketDevice` (Android `VpnService`, iOS
  `NEPacketTunnelProvider`, Linux TUN FD) via `TunnelMux::bridge_packet_device`.

### Split-Tunneling & Gateway Destination ACLs
- **Gateway `DestinationAcl`**: evaluated on both L3 `IpPacket` and L4
  `TcpOpen` (after DNS resolution). `DestinationAcl::default_secure()` denies
  loopback (`127.0.0.0/8`, `::1/128`) and link-local / cloud-metadata ranges
  (`169.254.0.0/16`, `fe80::/10`) by default to prevent SSRF.
- **Client `SplitTunnelPolicy`**: evaluated by `ProxyServer` on every SOCKS5 /
  HTTP `CONNECT` request using longest-prefix-match over gateway-pushed routes
  and local `--route` / `--exclude-route` overrides (`Tunnel`, `Direct`, or
  `Block`).
