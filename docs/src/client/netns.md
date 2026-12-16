# Rootless L3 mode (`--netns`)

On Linux, `pqpn connect --netns -- <command>` provides full OS-level L3
routing (TCP, UDP, ICMP — no proxy awareness required) **without root or
`CAP_NET_ADMIN`**, similar to rootless Podman.

## How it works

1. `pqpn` creates a private **user + network namespace** for `<command>`.
2. Inside the namespace, it creates a TUN interface (`pqpn0` by default),
   assigns the gateway-pushed `/32` virtual IPv4 address and MTU, installs
   the gateway-pushed (plus `--route`) IPv4 routes, and bind-mounts
   gateway-pushed DNS servers over `/etc/resolv.conf` inside the namespace
   only.
3. The TUN file descriptor is passed back over a Unix socket to the
   unprivileged `pqpn` process, which bridges IP packets over the
   post-quantum HTTPS/2 tunnel.

## Usage

```sh
# Open an interactive shell inside the tunneled namespace
pqpn connect work --netns

# Run a single command; pqpn exits with the command's exit status
pqpn connect work --netns -- ssh 10.100.0.7
pqpn connect work --netns -- ip -4 addr show pqpn0
```

## Multi-flow sharding (`--shards`)

When running multiple concurrent flows inside `--netns`, attach up to 16
parallel HTTPS/2 connections with `--shards N` (or `shards = 4` in
`client.toml`):

```sh
pqpn connect work --netns --shards 4 -- iperf3 -c 10.100.0.7 -P 4
```

Extra connections authenticate as the same peer and join the primary session
via `ShardJoin`; flows are pinned to a single shard by a 5-tuple hash so
multi-flow workloads scale across CPU cores without packet reordering.

## Notes

- Requirements: `/dev/net/tun` and unprivileged user namespaces.
- The namespace has no other uplink: destinations outside the tunnel's routes
  are unreachable, and `--exclude-route` is ignored (with a warning).
- Unprivileged `ping` may require `net.ipv4.ping_group_range` to include your
  group ID.
- The gateway's L3 router forwards between peers' virtual IPs and does not
  NAT to the Internet.
