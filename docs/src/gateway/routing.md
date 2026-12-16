# Routing and ACLs

## Virtual IP pool and route advertisement

When a client completes the mutual post-quantum handshake, the gateway:

1. Allocates a unique virtual IPv4 address from `subnet` (default
   `10.100.0.0/16`). `.0` (network), `.1` (gateway), and the subnet broadcast
   address are reserved automatically.
2. Installs a `/32` host route for that peer in `L3Router`.
3. Sends an encrypted `FrameKind::RouteConfig` frame containing:
   - `assigned_ipv4`
   - `routes` (`push_routes`, defaulting to `[subnet]`)
   - `dns_servers` (`dns`)
   - `mtu` (`1380` default; `9000` recommended for high throughput over HTTP/2)
4. Releases the virtual IP and `/32` route when the peer disconnects.

## L3 peer-to-peer routing and anti-spoofing

Every incoming `FrameKind::IpPacket` goes through four checks in `L3Router`:

1. **Bounds-checked header validation** (`inspect_ip_packet`, zero `unsafe`).
2. **Source anti-spoofing:** source IP must equal the sender's assigned
   virtual IP; spoofed packets are dropped and logged.
3. **Destination ACL check:** destination IP is evaluated against
   `DestinationAcl`.
4. **Longest-prefix-match forwarding:** packets targeting another connected
   peer are queued to that peer's session, re-encrypted under its `TrafficKey`,
   and delivered over its HTTP/2 stream.

## Client split-tunneling

In proxy mode, `pqpn connect` builds a `SplitTunnelPolicy` using
longest-prefix-match over:

- Gateway-pushed routes (`RouteConfig.routes`) → `Tunnel`
- Local `--route <CIDR>` overrides → `Tunnel`
- Local `--exclude-route <CIDR>` overrides → `Direct`

### Common patterns

- **Full tunnel with local LAN bypass:**
  - Gateway: `push_routes = ["0.0.0.0/0"]`
  - Client: `exclude_routes = ["192.168.0.0/16", "10.0.0.0/8", "127.0.0.0/8"]`
- **Corporate split tunnel only:**
  - Gateway: `push_routes = ["10.100.0.0/16", "172.16.0.0/12"]`
  - Client: no extra flags needed.

## Gateway destination ACLs (anti-SSRF)

Because `Gateway` forwards `TcpOpen` connections on behalf of authenticated
peers, `DestinationAcl` is enforced on **every** resolved IP address before
dialing outbound TCP and on every L3 `IpPacket`.

### Default blocked ranges (`DestinationAcl::default_secure()`)

| CIDR | Reason |
|---|---|
| `127.0.0.0/8`, `::1/128` | Loopback on the gateway host |
| `169.254.0.0/16`, `fe80::/10` | Link-local and cloud metadata (`169.254.169.254`) |
| `0.0.0.0/8`, `::/128` | Unspecified addresses |
| `64:ff9b::/96` | NAT64 prefix |

IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are canonicalized to IPv4 before
matching.

### Customizing ACLs

Rules use longest-prefix-match (most specific CIDR wins):

```toml
# Block an internal management subnet except one bastion host
deny_cidrs = ["10.200.0.0/16"]
allow_cidrs = ["10.200.0.10/32"]
```
