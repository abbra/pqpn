# Rootless L3 mode (`--netns`)

On Linux, `pqpn connect --netns -- <command>` provides full OS-level L3
routing (TCP, UDP, ICMP — no proxy awareness required) **without root or
`CAP_NET_ADMIN`**, similar to rootless Podman.

## How it works

`pqpn` creates a private user and network namespace for the command, with its own
`pqpn0` interface. The address, routes, MTU and DNS servers pushed by the gateway
(and `--route`) apply only inside it. The rest of the computer is not affected.

## Usage

```sh
# Open an interactive shell inside the tunneled namespace
pqpn connect work --netns

# Run a single command; pqpn exits with the command's exit status
pqpn connect work --netns -- ssh 10.100.0.7
pqpn connect work --netns -- ip -4 addr show pqpn0
```

## Parallel connections (`--shards`)

When running multiple concurrent flows inside `--netns`, attach up to 16
parallel HTTPS/2 connections with `--shards N` (or `shards = 4` in
`client.toml`):

```sh
pqpn connect work --netns --shards 4 -- iperf3 -c 10.100.0.7 -P 4
```

Each flow stays on one connection, so this helps with several flows at once, not
with a single one. See [Performance and tuning](../reference/performance.md) for
measurements.

## Notes

- Requirements: `/dev/net/tun` and unprivileged user namespaces.
- The namespace has no other uplink: destinations outside the tunnel's routes
  are unreachable, and `--exclude-route` is ignored (with a warning).
- Unprivileged `ping` may require `net.ipv4.ping_group_range` to include your
  group ID.
- The gateway's L3 router forwards between peers' virtual IPs and does not
  NAT to the Internet.
