# A pool of gateways behind a load balancer

One gateway is one machine and a single point of failure. To
scale out and survive a node loss, put several identical gateways behind a TCP
load balancer. It extends the [cloud IPA scenario](ipa-cloud.md); files are in
`contrib/examples/ipa-gateway-pool/`,
or in `/usr/share/doc/pqpn-doc/examples/ipa-gateway-pool/` with the `pqpn-doc` package.

```mermaid
flowchart LR
    C["Clients worldwide"] -->|"TCP 443"| LB["HAProxy (mode tcp)<br/>balance source"]
    LB --> G1["gw1 10.20.1.11<br/>slice 10.100.0.0/18"]
    LB --> G2["gw2 10.20.1.12<br/>slice 10.100.64.0/18"]
    G1 -->|"masquerade"| IPA["IPA 10.20.0.11 / .12"]
    G2 -->|"masquerade"| IPA
```

## Why these choices

| Constraint | Consequence |
|---|---|
| Sessions, virtual-IP pools and shard tables live in one gateway's memory. | Nodes share nothing, so each needs its **own non-overlapping `subnet` slice**. A client that reconnects to another node simply gets an address from that node's slice. |
| Extra `shards` connections join a session that only one gateway knows. | The balancer must send a client's connections to the **same node**: `balance source` with consistent hashing. |
| Kuipa admission (unlock, enrollment) is tied to the HTTPS/2 connection it happened on. | **Layer 4 only.** An L7 proxy that multiplexes several clients onto shared upstream connections would break admission; plain TCP forwarding cannot. |
| Clients pin one `server_peer_id`. | All nodes share the same `identity.json`, so the pool has **one PeerId**. `kem.json` and TLS cert/key may differ per node (the PeerId derives from the identity key only). |
| The kuipa rate limit keys on the socket peer address. | Set `proxy_protocol = true` on the gateways and `send-proxy-v2` on the HAProxy `server` lines: the limiter then sees the real client address. Set `proxy_protocol_from = ["<balancer CIDR>"]` so only the balancer may send the header (any other source is served as a direct client and cannot spoof its address). Plain `proxy_protocol = true` trusts every source and drops a connection without the header, so use it only when the port is reachable solely through the balancer. Without it, all clients look like one address: raise `rate_limit_per_min`, or use an address-preserving balancer. |

Everything else is as in the cloud scenario: shared-seal admission, IPA-only
routes, deny/allow ACL, and nftables with masquerade on `pqpn-gw0`. Use the same
`gateway-sysctl.conf` and `gateway-nft.conf` on every node; masquerade makes the
IPA servers see the node's address, so they need no route to any slice. Without
NAT, add one VPC route per slice pointing at its node.

## 1. Gateway nodes

```toml
{{#include ../../../contrib/examples/ipa-gateway-pool/gateway/server.toml.in}}
```

```sh
# gw1
pqpn init server --dir /etc/pqpn --hostname vpn.ipa.test
sed 's#@SLICE@#10.100.0.0/18#' server.toml.in > /etc/pqpn/server.toml
# gw2: render with 10.100.64.0/18, then take gw1's identity
sed 's#@SLICE@#10.100.64.0/18#' server.toml.in > /etc/pqpn/server.toml
```

```sh
{{#include ../../../contrib/examples/ipa-gateway-pool/gateway/sync-identity.sh:5:}}
```

(run `sync-identity.sh gw2` on gw1; the `pqpn init` identity on gw2 is
overwritten.) Note the PeerId once: `pqpn peer-id --identity /etc/pqpn/identity.json`.

## 2. Load balancer

```cfg
{{#include ../../../contrib/examples/ipa-gateway-pool/lb/haproxy.cfg}}
```

Point the `vpn.ipa.test` A record at the balancer. Run two balancers (keepalived
or the cloud's own L4 balancer) if the balancer itself must not be a single
point of failure.

## 3. Clients

```toml
{{#include ../../../contrib/examples/ipa-gateway-pool/clients/client.toml}}
```

Run it with `Restart=always` (see the `pqpn-client.service` of the cloud
scenario): when a node dies the tunnel drops, the client reconnects, and the
balancer chooses a healthy node.

## Operating the pool

- **Rolling upgrade:** `disable server gateways/gw1` through the HAProxy stats
  socket, wait for sessions to leave (or let them reconnect), upgrade, enable.
- **Adding a node:** pick the next free slice, render its `server.toml`, run
  `sync-identity.sh`, add a `server` line. `balance source` with consistent
  hashing moves only a fraction of clients.
- **Capacity:** each `/18` holds at most about 16,000 clients (the pool limit, not a measured gateway capacity); stay below that per
  node, with headroom for the clients of a failed node (they move to the others).

## Optional: one shared subnet

Instead of a slice per node, point every node at the same `subnet` and the same
lease directory:

```toml
subnet = "10.100.0.0/16"
shared_pool_dir = "/srv/pqpn-pool"   # storage every node can read and write
```

Each assigned address becomes a file in that directory, created exclusively
and refreshed every 10 s; a lease nobody refreshed for 30 s (a crashed node)
is reclaimed. Two nodes then never assign the same address, and no slice
planning is needed. It does not share sessions: a client that reconnects to
another node still gets whatever address is free, and traffic between clients
on different nodes is not routed (masquerade to IPA is unaffected). The
directory must support atomic exclusive file creation and keep clocks within
a few seconds across nodes; a local filesystem shared through a clustered
volume or NFSv3+ qualifies, an eventually consistent object-store mount does
not. A lease lost to a stalled node is logged but not enforced on the live
session.

## Limits

- **Untested.** The server and client configs pass `--check` (both slices);
  HAProxy and the whole flow were not run (no HAProxy available here).
- A failing node drops its tunnels. Clients reconnect, get a new virtual
  address, and lose open connections; there is no session handover.
- Clients behind one NAT share a hash and go to one node: load can skew.
- A pool shares one private key on every node, so compromise of any node
  compromises the gateway identity. Protect the files (for example `kuipa
  protect`) and rotate by re-pinning clients.
- `docs/src/gateway/deploy.md` also describes an L7 proxy front end. This page
  deliberately uses L4, because pqpn keys admission to the connection.
