# Routing, Split-Tunneling, and Security Guide

This guide explains how `pqpn` handles virtual IP addressing, L3 peer-to-peer
routing, client split-tunneling, gateway destination ACLs, and post-quantum
cryptographic policy.

---

## 1. Virtual IP Pool & Route Advertisement

When a client completes the mutual post-quantum handshake, the gateway:

1. Allocates a unique virtual IPv4 address from `--subnet` (default
   `10.100.0.0/16`).
   - `.0` (network), `.1` (gateway), and the subnet broadcast address are
     reserved automatically.
   - Example: on `10.100.0.0/16`, peers receive `10.100.0.2` through
     `10.100.255.254`.
2. Installs a `/32` host route for that peer in `L3Router`.
3. Sends an encrypted `FrameKind::RouteConfig` frame over the tunnel carrying:
   - `assigned_ipv4` (and optional `assigned_ipv6`)
   - `routes` (`--push-route`, defaulting to `--subnet`)
   - `dns_servers` (`--dns`)
   - `mtu` (`1380` bytes by default)
4. Releases the virtual IP and removes the `/32` host route when the peer
   disconnects.

---

## 2. L3 Peer-to-Peer Routing & Anti-Spoofing

When a peer transmits an L3 IPv4 or IPv6 packet (`FrameKind::IpPacket`), the
gateway's `L3Router` runs four checks before forwarding:

1. **Header validation** (`inspect_ip_packet`): bounds-checked parsing with
   zero `unsafe` code; malformed or truncated packets are dropped.
2. **Source anti-spoofing**: the packet's source IP **must** equal the
   sending peer's assigned virtual IP. Spoofed source packets are dropped and
   logged.
3. **Destination ACL check**: the packet's destination IP is checked against
   the gateway's `DestinationAcl`.
4. **Longest-prefix-match lookup**: `RoutingTable` matches the most specific
   CIDR route. If the destination belongs to another connected peer, the
   packet is queued to that peer's session, re-encrypted under the destination
   peer's `TrafficKey`, and delivered over its HTTP/2 stream.

---

## 3. Client Split-Tunneling

`pqpn connect` builds a `SplitTunnelPolicy` using **longest-prefix-match**
over:

- Gateway-pushed routes (`RouteConfig.routes`) → `SplitAction::Tunnel`
- Local `--route <CIDR>` overrides → `SplitAction::Tunnel`
- Local `--exclude-route <CIDR>` overrides → `SplitAction::Direct`

### Common Patterns

**Full-tunnel with local LAN bypass:**
- Gateway: `--push-route 0.0.0.0/0`
- Client: `--exclude-route 192.168.0.0/16 --exclude-route 10.0.0.0/8 --exclude-route 127.0.0.0/8`
- Result: Internet traffic goes through the post-quantum tunnel; local printers,
  NAS devices, and loopback services connect directly.

**Corporate / private-network split tunnel only:**
- Gateway: `--push-route 10.100.0.0/16 --push-route 172.16.0.0/12`
- Client: *(no extra flags needed)*
- Result: Only `10.100.0.0/16` and `172.16.0.0/12` traverse the VPN; all other
  traffic goes direct.

---

## 4. Gateway Destination ACLs (Anti-SSRF Protection)

Because an unprivileged proxy gateway forwards `TcpOpen` connections on behalf
of authenticated peers, `Gateway` enforces `DestinationAcl` on **every**
resolved IP address before dialing outbound TCP (and on every L3 `IpPacket`).

### Default Secure Policy (`DestinationAcl::default_secure()`)

Blocked by default to prevent Server-Side Request Forgery (SSRF):

| CIDR | Purpose |
|---|---|
| `127.0.0.0/8` | IPv4 loopback on the gateway host |
| `::1/128` | IPv6 loopback on the gateway host |
| `169.254.0.0/16` | IPv4 link-local & cloud instance metadata (`169.254.169.254`) |
| `fe80::/10` | IPv6 link-local |
| `0.0.0.0/8`, `::/128` | Unspecified addresses (reach the local host on Linux) |
| `64:ff9b::/96` | NAT64 (can encode arbitrary IPv4 targets) |

IPv4-mapped IPv6 destinations (`::ffff:a.b.c.d`) are canonicalized to IPv4
before matching, so IPv4 rules apply to them.

> **Note:** private ranges (RFC 1918, `100.64.0.0/10`, `fc00::/7`) are *not*
> denied by default, because peer-to-peer traffic uses the virtual subnet
> (`10.100.0.0/16`). If the gateway host can reach internal networks, add
> `--deny-cidr` rules for them (and `--allow-cidr` for exceptions). L3 packets
> carry no port, so port-scoped deny rules only apply to `TcpOpen`.

### Customizing ACLs

Rules are evaluated by **longest-prefix-match** (most specific CIDR wins):

```sh
# Block access to an internal management subnet while allowing one bastion IP
pqpn server ... \
  --deny-cidr 10.200.0.0/16 \
  --allow-cidr 10.200.0.10/32
```

---

## 5. Post-Quantum Cryptography & System Policy

### Cipher Suites

| Suite Flag | KEM (FIPS 203) | Signatures (FIPS 204) | Hash / HKDF | AEAD | Security Level |
|---|---|---|---|---|---|
| `--suite 768` *(default)* | ML-KEM-768 | ML-DSA-65 | SHA-256 | AES-256-GCM | NIST Category 3 |
| `--suite 1024` | ML-KEM-1024 | ML-DSA-87 | SHA-384 | AES-256-GCM | NIST Category 5 (CNSA 2.0) |

### Security Guarantees

- **Harvest-now-decrypt-later resistance**: Every session combines two
  independent ML-KEM shared secrets (`ss_1` ephemeral-to-client, `ss_2`
  client-to-server) in domain-separated HKDF (`Domain("pqpn/v1")`).
- **Mutual authentication & reflection resistance**: Server and client sign
  the running transcript with distinct FIPS 204 context strings
  (`pqpn/v1/server-hello` vs. `pqpn/v1/client-finish`).
- **Forward secrecy & post-compromise security**: In-band `RekeyInit` /
  `RekeyAck` exchanges ratchet keys into `epoch + 1` with fresh ML-KEM entropy
  and zeroize old keys via `SecretBuf`.
- **Anti-replay**: Strictly monotonic 64-bit packet counters bound into both
  the 96-bit AES-256-GCM nonce and AAD, checked against a 128-packet sliding
  window.
- **System crypto policy**: Every ML-KEM and ML-DSA operation queries
  OpenSSL's `SystemPolicy::current()` and fails closed if an algorithm is
  disabled by host policy.
