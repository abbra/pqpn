# Commands

```text
pqpn [-v|-vv|-q] <COMMAND> [OPTIONS]
```

## Global options & environment

- `-v` / `-vv` — increase log verbosity (`debug` / `trace`); `-q` shows warnings/errors only.
- `RUST_LOG` — structured `tracing` filter (takes precedence over `-v`/`-q`).
- Exit codes: `0` success, `1` configuration, cryptographic, TLS, or network error.

## Key and setup commands

| Command | Description |
|---|---|
| `pqpn init server [--dir D] [--hostname H] [--listen A] [--mtu N] [--dns IP]... [--suite 768\|1024]` | Bootstrap gateway keys, self-signed TLS cert, `server.toml`, and `authorized_peers`. Sets `pqpn:pqpn` ownership when targeting `/etc/pqpn`. |
| `pqpn init client --server H:P --server-peer-id ID [--name N] [--netns]` | Generate client ML-DSA identity and `<name>.toml` profile. |
| `pqpn keygen --dir <DIR> [--suite 768\|1024]` | Generate `identity.json` and `kem.json` (`0600`). |
| `pqpn peer-id --identity <PATH>` | Print the 64-hex-char SHA-256 `PeerId` of an `identity.json` or PKCS#8 PEM ML-DSA key. |
| `pqpn authorize <PEER_ID> [--name LABEL] [--principal P] [-c server.toml \| --file F]` | Append a peer (and optional `kuipa` principal binding) to `authorized_peers`. Live-reloaded by a running gateway. |
| `pqpn nm install\|add\|keyfile\|list\|remove` | Manage Linux `NetworkManager` VPN plugin installation and connections. |
| `pqpn completions <bash\|zsh\|fish\|...>` | Print shell completion script. |

## `pqpn server`

Run the post-quantum HTTPS/2 VPN gateway. All options can also be set in
`server.toml` (flags override config; list flags append).

| Option | Default | Description |
|---|---|---|
| `-c, --config <FILE>` | `~/.config/pqpn/server.toml` or `/etc/pqpn/server.toml` | TOML config file. |
| `--check` | `false` | Validate config, print effective values, and exit. |
| `--listen <ADDR>` | `127.0.0.1:8444` | TCP listen address. |
| `--identity`, `--kem` | required | Server ML-DSA and ML-KEM key files. |
| `--tls-cert`, `--tls-key` | required | Outer TLS certificate chain and private key (PEM). |
| `--allow-peer <PEER_ID>` | `[]` | Authorized client `PeerId` (repeatable). |
| `--allow-peers-file <PATH>` | none | Live-reloaded peer allowlist file (`SIGHUP` + 2 s `mtime` poll). |
| `--allow-any` | `false` | Allow any valid ML-DSA peer (development only). |
| `--client-ca <PATH>` | none | PEM CA bundle (e.g. `/etc/ipa/ca.crt`) for automatic ML-DSA client cert auth. |
| `--allow-san-suffix <SUFFIX>` | `[]` | Allowed DNS SAN / CN suffix for `--client-ca` certs (repeatable). |
| `--require-cert-kuipa-match` | `false` | Require `kuipa` unlocked principal to match verified client cert. |
| `--subnet <CIDR>` | `10.100.0.0/16` | Virtual IPv4 pool. |
| `--push-route <CIDR>` | `--subnet` | Routes pushed to clients (repeatable). |
| `--dns <IP>` | `[]` | DNS servers pushed to clients (repeatable). |
| `--mtu <N>` | `1380` | Tunnel MTU (`576`–`65000`; `9000` recommended). |
| `--deny-cidr`, `--allow-cidr` | anti-SSRF defaults | Egress destination ACL overrides (repeatable). |
| `--kuipa-server NAME=URL` | `[]` | Allowlisted upstream `kuipad` (`https://`, `http://`, or `unix:`). |
| `--kuipa-ca-cert <PATH>` | none | PEM CA bundle for upstream `https://` `kuipad`. |
| `--kuipa-require-fresh-unlock` | `false` | Require same-connection `200 OK` `kuipa` unlock. |
| `--kuipa-rate-limit <N>` | `30` | Per-client-IP relay requests per minute. |
| `--kuipa-fresh-ttl <SECS>` | `60` | Validity window for fresh unlock/enrollment records. |
| `--kuipa-allow-seal <HEX>` | `[]` | Dynamic admission for matching 16-byte `kuipa` `SealId` (repeatable). |
| `--kuipa-allow-realm <REALM>` | `[]` | Dynamic admission for matching Kerberos realm (repeatable). |
| `--kuipa-no-require-device` | `false` | Disable requiring a registered `device_id` in `IPEQ`. |
| `--kuipa-min-version <1\|2\|3>` | `1` | Minimum `IPEQ` version (`2` = approval, `3` = passkey). |
| `--kuipa-allow-enrollment-realm <REALM>` | `[]` | Bootstrap admission for `200 OK` `POST /ipa/ku/join/{kid}` in realm. |
| `--kuipa-allow-enrollment-suffix <SUFFIX>` | `[]` | Allowed FQDN suffix for enrollment bootstrap. |
| `--kuipa-allow-enrollment-auth <TYPE>` | `otp,voucher` | Allowed `IPJQ` auth types (`otp`, `voucher`, `kerberos`). |
| `--admin-peer <PEER_ID>` | `[]` | Peer ID granted full read/write `@pqpn-mgmt` administration (repeatable). |
| `--observer-peer <PEER_ID>` | `[]` | Peer ID granted read-only `@pqpn-mgmt` observability (repeatable). |
| `--allow-any-admin` | `false` | Allow any authenticated peer to use `@pqpn-mgmt` as admin (lab/demo only). |
| `--allow-any-observer` | `false` | Allow any authenticated peer to use `@pqpn-mgmt` as read-only observer (lab/demo only). |

## `pqpn connect`

```text
pqpn connect [PROFILE] [OPTIONS] [-- COMMAND...]
```

| Option | Default | Description |
|---|---|---|
| `PROFILE` / `-c, --config <FILE>` | `~/.config/pqpn/client.toml` | Profile name or config path. |
| `--check` | `false` | Validate profile and exit. |
| `--server <HOST:PORT>` | required | Gateway address. |
| `--sni <HOST>` | host of `--server` | TLS SNI / HTTP/2 `:authority`. |
| `--server-peer-id <PEER_ID>` | required | Pinned gateway ML-DSA `PeerId`. |
| `--identity <PATH>` | required (optional with `--kuipa-enrollment-file`) | Client `identity.json`, PKCS#8 PEM ML-DSA key, or `.sealed` file. |
| `--client-cert <PATH>` | none | PEM X.509 ML-DSA client certificate chain. |
| `--ca-cert <PATH>` | inner pin only | Outer TLS CA bundle. |
| `--suite <768\|1024>` | `768` | Post-quantum cipher suite. |
| `--proxy-listen <ADDR>` | `127.0.0.1:1080` | Local SOCKS5 / HTTP `CONNECT` proxy address. |
| `--route`, `--exclude-route` | `[]` | Extra tunneled or direct-bypass CIDRs. |
| `--netns` / `--proxy` | proxy | Rootless L3 namespace mode (`--netns`) or force proxy mode (`--proxy`). |
| `--on-demand`, `--address <IPV4>` | off | With `--tun`: create the interface and routes now, open the tunnel on the first IPv4 packet, reopen it after it drops. Needs `--address` (the `ip=` the gateway pins for this peer), at least one `--route`, and no command. The packet that triggered the connect is delivered. Routes the gateway pushes are added once connected. |
| `--ifname <NAME>` | `pqpn0` | TUN interface name (`--netns`). |
| `--shards <1..16>` | `1` | Parallel tunnel connections (`--netns`). |
| `--kuipa-bin`, `--kuipa-passphrase-file`, `--kuipa-passkey-pin-file`, `--kuipa-request` | — | Options forwarded to `kuipa seal open`. |
| `--kuipa-enrollment-file <PATH>` | none | Bootstrap an unenrolled host with a `kuipa` enrollment string file. |
| `--kuipa-enroll-server <NAME>` | auto-discovered | Explicit gateway `kuipa` server name for enrollment. |
| `--kuipa-enroll-hostname <FQDN>` | system hostname | Hostname override for `kuipa enroll --hostname`. |
| `--kuipa-voucher-file <PATH>` | none | ML-DSA enrollment voucher file (`ipa-ku-voucher1:...`). |

## `pqpn manage`

Query or administer a running gateway over `@pqpn-mgmt` (`pqpn-mgmt/v1`).
Read-only subcommands require the client's ML-DSA `PeerId` to be listed in
`observer_peers` or `admin_peers` on the gateway; mutating subcommands require
`admin_peers`. See [Gateway API and management](gateway-api.md) for the wire
protocol and method reference.

```text
pqpn manage [OPTIONS] <SUBCOMMAND>
```

| Option | Default | Description |
|---|---|---|
| `-p, --profile <PROFILE>` / `-c, --config <FILE>` | `~/.config/pqpn/client.toml` | Client profile name or TOML config path. |
| `--server <HOST:PORT>` | from profile | Gateway address. |
| `--sni <HOST>` | host of `--server` | TLS SNI / HTTP/2 `:authority`. |
| `--server-peer-id <PEER_ID>` | from profile | Pinned gateway ML-DSA `PeerId`. |
| `--identity <PATH>` | from profile | Client `identity.json`, PKCS#8 PEM key, or `.sealed` file. |
| `--client-cert <PATH>` | none | PEM X.509 ML-DSA client certificate chain. |
| `--ca-cert <PATH>` | inner pin only | Outer TLS CA bundle. |
| `--suite <768\|1024>` | `768` | Post-quantum cipher suite. |
| `--timeout <SECS>` | `10` | Management RPC timeout in seconds (`1`–`300`). |
| `--json` | `false` | Print raw pretty-printed JSON from the gateway. |

| Subcommand | Role | Description |
|---|---|---|
| `info` | observer | Show gateway overview, role, uptime, and configuration. |
| `sessions list` | observer | List active authenticated sessions. |
| `sessions kick --session-id <HEX> \| --peer-id <PEER_ID>` | admin | Disconnect matching active session(s). |
| `peers list` | observer | List allowlist mode, authorized peers, and per-peer routes. |
| `peers add <PEER_ID>` | admin | Add a peer ID to the gateway's dynamic allowlist. |
| `peers remove <PEER_ID>` | admin | Remove a peer ID from the gateway's dynamic allowlist. |
| `router` | observer | Show L3 router subnet, active leases, and pushed routes. |
| `tokens list` | observer | List registered browser-proxy token SHA-256 digests (`browser-tokens` alias). |
| `tokens create` | admin | Mint a new browser-proxy bearer token on the running gateway. |
| `tokens revoke <DIGEST>` | admin | Revoke a browser-proxy token by SHA-256 digest (optional `sha256:` prefix). |
| `raw <METHOD> [KEY=VALUE]...` | varies | Send a raw `pqpn-mgmt/v1` RPC call and print pretty JSON. |
