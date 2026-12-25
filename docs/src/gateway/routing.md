# Routing and ACLs

## Virtual IP pool and route advertisement

When a client connects, the gateway:

1. Allocates a unique virtual IPv4 address from `subnet` (default
   `10.100.0.0/16`). `.0` (network), `.1` (gateway), and the subnet broadcast
   address are reserved automatically.
2. Routes that address to the client.
3. Sends the client its address and these settings from `server.toml`:
   - `push_routes` (default: `[subnet]`)
   - `dns`
   - `mtu` (`1380` default; `9000` recommended for high throughput over HTTP/2)
4. Releases the address when the peer disconnects.

## L3 peer-to-peer routing and anti-spoofing

Connected devices can reach each other through the gateway. It checks every packet:

1. The header must be valid.
2. The source must be the sender's own address, or a subnet it is authorized to
   route. Other packets are dropped and logged.
3. The destination must be allowed by the ACLs below.

The packet then goes to the device with the most specific matching route.

## Client split-tunneling

In proxy mode, `pqpn connect` decides by the most specific matching route:

- Routes pushed by the gateway and `--route <CIDR>` go through the tunnel.
- `--exclude-route <CIDR>` goes directly.

### Inspecting a route

`pqpn route get HOST_OR_IP` explains the predicted policy of an active local
client, including the matching rule and its source. Use `--pid PID` if more
than one session is active. The command performs a **host system resolver**
lookup for names; this can disclose the name to that resolver and may differ
from a namespace's or gateway's DNS. A proxy sent a hostname tunnels the name
without applying IP split rules; the gateway resolves it separately.

The result is a prediction from the session's configuration, not an observed
kernel route or a connectivity check. OS routes, gateway bypasses, firewall
rules and gateway ACLs may change the outcome. Old status snapshots without
policy details cannot provide a reliable prediction.

### Common patterns

- **Full tunnel with local LAN bypass:**
  - Gateway: `push_routes = ["0.0.0.0/0"]`
  - Client: `exclude_routes = ["192.168.0.0/16", "10.0.0.0/8", "127.0.0.0/8"]`
- **Corporate split tunnel only:**
  - Gateway: `push_routes = ["10.100.0.0/16", "172.16.0.0/12"]`
  - Client: no extra flags needed.

## Gateway destination ACLs (anti-SSRF)

The gateway opens connections on behalf of its clients, so it checks **every**
resolved address before connecting, and the destination of every forwarded packet.

### Ranges blocked by default

| CIDR | Reason |
|---|---|
| `127.0.0.0/8`, `::1/128` | Loopback on the gateway host |
| `169.254.0.0/16`, `fe80::/10` | Link-local and cloud metadata (`169.254.169.254`) |
| `0.0.0.0/8`, `::/128` | Unspecified addresses |
| `64:ff9b::/96` | NAT64 prefix |

IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are canonicalized to IPv4 before
matching.

### IPv6 (dual stack)

Set `ipv6_subnet = "fd64:100::/64"` (or `--ipv6-subnet`; prefix length at most
96) and every peer also gets an IPv6 address, which the gateway pushes as
`assigned_ipv6` along with the prefix as a route. There is no second pool: the
address is the prefix with the peer's IPv4 address in the low 32 bits
(`10.100.0.2` becomes `fd64:100::a64:2`), so pinned IPs, shared pools and
releases apply to both families, and the gateway TUN gets the `.1` equivalent.
The same anti-spoofing, ACLs and per-peer `allow_cidrs`/`deny_cidrs` apply.

Limits: only `--tun` and `--netns` clients configure the IPv6 address and
routes (the NetworkManager profile and proxy mode are IPv4 only); the gateway
does no NAT, so reaching the IPv6 internet needs your own NAT66 or routed
prefix; the gateway still needs an IPv4 pool. So far only the address and routes of
a `--netns` client were tested, not IPv6 traffic through a gateway's TUN.

### Customizing ACLs

Rules use longest-prefix-match (most specific CIDR wins):

```toml
# Block an internal management subnet except one bastion host
deny_cidrs = ["10.200.0.0/16"]
allow_cidrs = ["10.200.0.10/32"]
```
