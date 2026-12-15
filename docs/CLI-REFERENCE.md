# PQPN CLI Reference

```text
pqpn <COMMAND> [OPTIONS]
```

## Global Environment Variables

| Variable | Default | Description |
|---|---|---|
| `RUST_LOG` | `info` | Structured `tracing` log filter (e.g., `RUST_LOG=debug`, `RUST_LOG=pqpn_transport=trace`). |

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Command completed cleanly |
| `1` | Configuration, cryptographic, TLS, or network error (printed to stderr) |

---

## `pqpn keygen`

Generate a post-quantum ML-DSA identity key pair (`identity.json`) and an
ML-KEM static key pair (`kem.json`), saving both in seed JSON form with `0600`
permissions on Unix.

```sh
pqpn keygen --dir <DIR> [--suite <768|1024>]
```

| Option | Required | Default | Description |
|---|---|---|---|
| `--dir <DIR>` | Yes | — | Output directory (created automatically if missing). |
| `--suite <768\|1024>` | No | `768` | `768`: ML-KEM-768 + ML-DSA-65 + AES-256-GCM (NIST Cat 3). `1024`: ML-KEM-1024 + ML-DSA-87 + AES-256-GCM (NIST Cat 5 / CNSA 2.0). |

### Key File Format

Keys are stored as FIPS 203 / FIPS 204 seeds in JSON (64-byte seed for ML-KEM,
32-byte seed for ML-DSA):

```json
{
  "alg": "ML-DSA-65",
  "seed_hex": "<64 lowercase hex characters>"
}
```

OpenSSL regenerates the full key pair and runs pairwise consistency checks on
load.

---

## `pqpn peer-id`

Compute and print the 64-character hex SHA-256 `PeerId` of an `identity.json`
file.

```sh
pqpn peer-id --identity <PATH>
```

| Option | Required | Description |
|---|---|---|
| `--identity <PATH>` | Yes | Path to an ML-DSA `identity.json` key file. |

---

## `pqpn server`

> Options marked *Required* may instead come from `server.toml` (see below).

Run the scalable HTTPS/2 post-quantum VPN gateway. Requires no root privileges
when binding a port `>= 1024`.

```sh
pqpn server \
  --identity <PATH> \
  --kem <PATH> \
  --tls-cert <PATH> \
  --tls-key <PATH> \
  [OPTIONS]
```

| Option | Required | Default | Description |
|---|---|---|---|
| `--listen <ADDR>` | No | `127.0.0.1:8443` | TCP bind address (`ip:port`). |
| `--identity <PATH>` | Yes | — | Server ML-DSA `identity.json`. |
| `--kem <PATH>` | Yes | — | Server ML-KEM `kem.json`. |
| `--tls-cert <PATH>` | Yes | — | PEM-encoded TLS certificate chain. |
| `--tls-key <PATH>` | Yes | — | PEM-encoded TLS private key. |
| `--allow-peer <PEER_ID>` | No | *(empty)* | Authorized client `PeerId`. Repeat for multiple clients. |
| `--allow-any` | No | `false` | Accept any cryptographically valid ML-DSA peer (lab/development only). |
| `--subnet <CIDR>` | No | `10.100.0.0/16` | Virtual IPv4 CIDR pool assigned to connected peers (must have prefix length `<= 29`). |
| `--mtu <N>` | No | `1380` | Tunnel MTU pushed to clients (576-65000). The outer transport is a reliable stream, so large values such as `9000` are safe and substantially raise throughput. |
| `--push-route <CIDR>` | No | `--subnet` | CIDR route pushed to clients in `RouteConfig`. Repeat for multiple routes (e.g., `--push-route 0.0.0.0/0` for full-tunnel). |
| `--dns <IP>` | No | *(none)* | DNS server IPv4/IPv6 address pushed to clients. Repeat for multiple resolvers. |
| `--deny-cidr <CIDR>` | No | *(anti-SSRF defaults)* | Additional CIDR destinations denied on gateway egress. Repeat for multiple rules. |
| `--allow-cidr <CIDR>` | No | *(none)* | Explicit CIDR destinations allowed on gateway egress (overrides broader deny rules via longest-prefix-match). |

---

## Configuration files and setup commands

Both `pqpn server` and `pqpn connect` read TOML config files, so every option
below can be set in a file (flags override it); see
[CONFIGURATION.md](CONFIGURATION.md) for keys and lookup rules. Extra
commands:

| Command | Purpose |
|---|---|
| `pqpn init server [--hostname H] [--listen A] [--mtu N] [--dir D]` | Create gateway keys, a self-signed certificate (needs `openssl`), `server.toml` and an empty `authorized_peers`. |
| `pqpn init client --server H:P --server-peer-id ID [--name N] [--netns]` | Create client keys and the profile `<name>.toml`. |
| `pqpn authorize <PEER_ID> [--name LABEL] [-c server.toml \| --file F]` | Append a client to the gateway's authorized-peers file. |
| `pqpn server --check` / `pqpn connect [PROFILE] --check` | Validate and print the effective configuration (with the origin of each value). |
| `pqpn nm install\|add\|keyfile\|list\|remove` | Linux desktop `NetworkManager` VPN plugin setup and connection management (see [NETWORKMANAGER.md](NETWORKMANAGER.md)). |
| `pqpn completions <shell>` | Shell completion script. |
| `-v` / `-vv` / `-q` | Log verbosity (any command). |

## `pqpn connect`

> Usage: `pqpn connect [PROFILE] [OPTIONS] [-- COMMAND...]`. Options marked *Required* may instead come from the profile.

Connect to a `pqpn` gateway over HTTPS/2, authenticate mutually with ML-DSA
and dual ML-KEM, receive the gateway's `RouteConfig`, and expose a local
unprivileged SOCKS5 + HTTP `CONNECT` proxy.

```sh
pqpn connect \
  --server <HOST:PORT> \
  --server-peer-id <PEER_ID> \
  --identity <PATH> \
  [OPTIONS]
```

| Option | Required | Default | Description |
|---|---|---|---|
| `--server <HOST:PORT>` | Yes | — | Gateway TCP address. |
| `--sni <HOSTNAME>` | No | `localhost` | TLS Server Name Indication (SNI) and HTTP/2 `:authority`. |
| `--server-peer-id <PEER_ID>` | Yes | — | Pinned SHA-256 `PeerId` of the gateway's ML-DSA identity. |
| `--identity <PATH>` | Yes | — | Client ML-DSA `identity.json`. |
| `--ca-cert <PATH>` | No | *(inner pin only)* | Optional PEM CA bundle to verify the outer TLS certificate. When omitted, outer TLS accepts any cert and relies on the inner ML-DSA `PeerId` pin. |
| `--proxy-listen <ADDR>` | No | `127.0.0.1:1080` | Local bind address for the SOCKS5 / HTTP `CONNECT` proxy. |
| `--suite <768\|1024>` | No | `768` | Post-quantum cipher suite (must match the key algorithm in `--identity`). |
| `--route <CIDR>` | No | *(none)* | Additional CIDRs to route through the tunnel (merged with gateway-pushed routes). Repeat for multiple routes. |
| `--exclude-route <CIDR>` | No | *(none)* | CIDRs that bypass the tunnel and connect directly (split-tunnel exclusions). Repeat for multiple exclusions. |
| `--netns` | No | off | Rootless full L3 mode (Linux), see below. |
| `--ifname <NAME>` | No | `pqpn0` | TUN interface name inside the namespace (`--netns` only). |
| `--shards <N>` | No | `1` | Parallel tunnel connections (1-16, `--netns` only). Extra connections authenticate as the same peer and join the session via `ShardJoin`; flows are pinned to one connection by a 5-tuple hash, so several flows scale across cores without reordering. |
| `-- <COMMAND...>` | No | `$SHELL` | Command to run inside the namespace (`--netns` only). |

### Rootless L3 mode (`--netns`, Linux)

Like rootless Podman, `pqpn connect --netns -- <command>` runs the command in a
private **user + network namespace**. Inside it, `pqpn` creates a TUN device
(`pqpn0`) with the gateway-assigned `/32` address and installs the
gateway-pushed (plus `--route`) IPv4 routes, so **any** program — TCP, UDP,
ICMP, no proxy support needed — is tunneled by normal OS routing. The TUN fd is
passed back to the unprivileged `pqpn` process, which bridges it to the
post-quantum tunnel. No root or `CAP_NET_ADMIN` is needed, only `/dev/net/tun`
and unprivileged user namespaces.

```sh
pqpn connect --server vpn.example.test:8443 --server-peer-id "$GW_ID" \
  --identity ~/.config/pqpn/laptop/identity.json --netns -- ssh 10.100.0.7
```

Notes:

- The namespace has no other uplink: destinations outside the tunnel's routes
  are unreachable, and `--exclude-route` is ignored (with a warning).
- Gateway-pushed DNS servers are bind-mounted over `/etc/resolv.conf` inside
  the namespace only; the host is untouched.
- The command keeps your uid/gid. IPv6 routes are skipped. Unprivileged `ping`
  needs `net.ipv4.ping_group_range` to include your gid.
- The gateway's L3 router forwards between peers' virtual IPs; it does not NAT
  to the Internet.
- `pqpn` exits with the command's exit status.
