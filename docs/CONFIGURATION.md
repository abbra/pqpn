# Configuration

`pqpn server` and `pqpn connect` can be driven entirely by TOML files, so the
day-to-day commands are just `pqpn server` and `pqpn connect`.

## Quick setup

```sh
# On the gateway: keys, self-signed certificate, server.toml, peer list
pqpn init server --hostname vpn.example.com
#   prints the gateway peer-id and the exact client command to run next

# On each client
pqpn init client --server vpn.example.com:8444 --server-peer-id <GATEWAY_ID>
#   prints the client's peer-id

# Back on the gateway
pqpn authorize <CLIENT_ID> --name laptop     # appends to authorized_peers
pqpn server                                  # restart to pick up new peers

# On the client
pqpn connect                                 # proxy mode, or: pqpn connect -- ssh 10.100.0.7
```

`pqpn init` never overwrites secret keys: re-running it reuses existing key
files. Existing config files are only replaced with `--force`.
`--check` validates a configuration without starting anything:

```sh
pqpn server --check
pqpn connect work --check
```

## Precedence and lookup

- **Settings**: command-line flag > config file > built-in default.
- **List settings** (peers, routes, DNS, CIDRs) are *concatenated*: the file's
  entries first, then any given on the command line.
- **Relative paths** in a config file are relative to that file; `~/` expands to
  `$HOME`. Unknown keys are rejected, so typos are caught.
- **Server**: `--config FILE`, else `$XDG_CONFIG_HOME/pqpn/server.toml`
  (`~/.config/pqpn/server.toml`), else `/etc/pqpn/server.toml`.
- **Client**: `pqpn connect [PROFILE]`. `PROFILE` is a name (looked up as
  `~/.config/pqpn/<name>.toml`) or a path; with no argument the profile
  `client` is used if it exists. A profile named explicitly must exist.
  `-c/--config FILE` is equivalent to giving a path.

## `server.toml`

| Key | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8444` | Address to listen on. |
| `identity`, `kem` | required | Gateway ML-DSA and ML-KEM key files. |
| `tls_cert`, `tls_key` | required | TLS certificate chain and key (PEM). |
| `allow_peers` | `[]` | Authorized client peer IDs. |
| `allow_peers_file` | none | File with one peer ID per line; `#` starts a comment. Managed by `pqpn authorize`. |
| `allow_any` | `false` | Accept any valid identity (development only). |
| `subnet` | `10.100.0.0/16` | Virtual IPv4 pool. |
| `push_routes` | `[subnet]` | Routes pushed to clients. |
| `dns` | `[]` | DNS servers pushed to clients. |
| `mtu` | `1380` | Tunnel MTU (576–65000); `pqpn init server` writes `9000`. |
| `deny_cidrs`, `allow_cidrs` | `[]` | Extra egress deny / allow rules (anti-SSRF defaults always apply). |

```toml
listen = "0.0.0.0:8444"
identity = "identity.json"
kem = "kem.json"
tls_cert = "cert.pem"
tls_key = "key.pem"
allow_peers_file = "authorized_peers"
subnet = "10.100.0.0/16"
dns = ["10.100.0.1"]
mtu = 9000
```

## Client profile (`client.toml`, `<name>.toml`)

| Key | Default | Meaning |
|---|---|---|
| `server` | required | Gateway `host:port`. |
| `server_peer_id` | required | Pinned gateway peer ID. |
| `identity` | required | Client ML-DSA key file. |
| `sni` | host part of `server` | TLS SNI / HTTP/2 authority. |
| `ca_cert` | none | CA bundle to verify the gateway's TLS certificate (recommended). |
| `suite` | `768` | `768` or `1024` (must match the keys). |
| `proxy_listen` | `127.0.0.1:1080` | Local SOCKS5 / HTTP CONNECT proxy address. |
| `netns` | `false` | Use rootless L3 namespace mode instead of the proxy. `--proxy` overrides. |
| `shards` | `1` | Parallel connections (1–16, `netns` mode). |
| `ifname` | `pqpn0` | TUN interface name (`netns` mode). |
| `command` | `$SHELL` | Command run in the namespace (`netns` mode); `-- cmd...` overrides. |
| `routes`, `exclude_routes` | `[]` | Extra tunneled CIDRs / bypass CIDRs (bypass is proxy mode only). |

```toml
server = "vpn.example.com:8444"
server_peer_id = "…"
identity = "work/identity.json"
ca_cert = "ca.pem"
netns = true
shards = 4
command = ["ssh", "10.100.0.7"]
```

## Other conveniences

- `pqpn -v …` / `-vv` raise log detail, `-q` shows warnings only (`RUST_LOG` wins).
- `pqpn completions bash|zsh|fish|…` prints a shell completion script.
- `pqpn init server|client --help` lists every setup option (suite, MTU, directory, profile name, …).
- On Linux desktops, `pqpn nm install` and `pqpn nm add [profile]` register the profile as a native `NetworkManager` VPN connection (see [NETWORKMANAGER.md](NETWORKMANAGER.md)).
- In `kuipa` deployments, `identity` can be a `kuipa`-sealed `.sealed` file unlocked through the gateway's pre-auth relay (see [KUIPA-INTEGRATION.md](KUIPA-INTEGRATION.md)).
