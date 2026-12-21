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
| `pqpn init server [--dir D] [--preset home-lan\|cloud-exit] [--hostname H] [--listen A] [--mtu N] [--dns IP]... [--suite 768\|1024]` | Bootstrap gateway keys, self-signed TLS cert, `server.toml`, and `authorized_peers`. `--preset` enables `join_dir`, `tun_ifname = "pqpn-gw0"`, and (for `cloud-exit`) port `443` + anti-SSRF `deny_cidrs`. Sets `pqpn:pqpn` ownership when targeting `/etc/pqpn`. |
| `pqpn init client --server H:P --server-peer-id ID [--name N] [--netns]` | Generate client ML-DSA identity and `<name>.toml` profile. |
| `pqpn keygen --dir <DIR> [--suite 768\|1024]` | Generate `identity.json` and `kem.json` (`0600`). |
| `pqpn peer-id --identity <PATH> [--short]` | Print the 64-hex-char SHA-256 `PeerId` (or 14-char `XXXX-XXXX-XXXX` Crockford Base32 fingerprint with `--short` / `--fingerprint`). |
| `pqpn authorize <PEER_ID> [--name LABEL] [--principal P] [-c server.toml \| --file F]` | Append a peer (and optional `kuipa` principal binding) to `authorized_peers`. Live-reloaded by a running gateway. |
| `pqpn invite [-c server.toml \| --server H:P --server-peer-id ID] [--ca-cert PEM] [--ca-pin] [--ttl MIN] [--name LABEL]` | Mint a one-time invite link (and QR code). `--ca-pin` embeds a 32-byte `ca_sha256` pin instead of the full CA PEM (automatic when CA PEM > 1 KiB, e.g. ML-DSA CAs). |
| `pqpn join <INVITE_URL> [--name N] [--nm]` | Redeem a one-time invite link (including `ca_sha256`-pinned invites via `GET /pqpn/v1/ca.pem`), write a client profile, and optionally register it in `NetworkManager` (`--nm`). |
| `pqpn doctor [server\|client] [--json]` | Run diagnostic self-checks (OpenSSL PQ probe, config, identity/cert/capabilities, TUN/forwarding, and 5 s TCP reachability). |
| `pqpn status [--json]` | Show currently active local `pqpn connect` tunnels. |
| `pqpn browser-token` | Generate a bearer token and `sha256:` digest for the PQPN browser extension. |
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
| `--proxy-protocol` | `false` | Expect a PROXY protocol v1/v2 header before TLS (behind a load balancer). |
| `--dead-peer-timeout-secs <SECS>` | `90` | Drop a peer that sends nothing for this many seconds (`3`–`86400`). |
| `--shared-pool-dir <PATH>` | none | Directory shared with other gateways serving the same `--subnet` for virtual-IP leases. |
| `--client-ca <PATH>` | none | PEM CA bundle (e.g. `/etc/ipa/ca.crt`) for automatic ML-DSA client cert auth. |
| `--client-crl <PATH>` | none | CRL (PEM or DER) for `--client-ca` certificates; fail closed, live-reloaded. |
| `--allow-san-suffix <SUFFIX>` | `[]` | Allowed DNS SAN / CN suffix for `--client-ca` certs (repeatable). |
| `--require-cert-kuipa-match` | `false` | Require `kuipa` unlocked principal to match verified client cert. |
| `--subnet <CIDR>` | `10.100.0.0/16` | Virtual IPv4 pool. |
| `--ipv6-subnet <CIDR>` | none | Optional IPv6 CIDR (`<= /96`) for dual-stack virtual addresses. |
| `--push-route <CIDR>` | `--subnet` | Routes pushed to clients (repeatable). |
| `--dns <IP>` | `[]` | DNS servers pushed to clients (repeatable). |
| `--mtu <N>` | `1380` | Tunnel MTU (`576`–`65000`; `9000` recommended). |
| `--deny-cidr`, `--allow-cidr` | anti-SSRF defaults | Egress destination ACL overrides (repeatable). |
| `--tun-ifname <NAME>` | none | Optional Linux L3 egress TUN interface (e.g. `pqpn-gw0`). |
| `--browser-proxy-token <TOKEN\|sha256:HEX>` | `[]` | Accepted browser-proxy token or `sha256:<hex>` digest (repeatable). |
| `--browser-proxy-tokens-file <PATH>` | none | File of accepted browser-proxy tokens or `sha256:<hex>` digests (live-reloaded). |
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
| `--fallback-server <HOST:PORT>` | `[]` | Fallback gateway(s) tried in order when `--server` fails (repeatable; shares pinned `PeerId`). |
| `--sni <HOST>` | host of `--server` | TLS SNI / HTTP/2 `:authority`. |
| `--server-peer-id <PEER_ID>` | required | Pinned gateway ML-DSA `PeerId`. |
| `--identity <PATH>` | required (optional with `--kuipa-enrollment-file`) | Client `identity.json`, PKCS#8 PEM ML-DSA key, or `.sealed` file. |
| `--client-cert <PATH>` | none | PEM X.509 ML-DSA client certificate chain. |
| `--ca-cert <PATH>` | inner pin only | Outer TLS CA bundle. |
| `--suite <768\|1024>` | `768` | Post-quantum cipher suite. |
| `--proxy-listen <ADDR>` | `127.0.0.1:1080` | Local SOCKS5 / HTTP `CONNECT` proxy address. |
| `--route`, `--exclude-route` | `[]` | Extra tunneled or direct-bypass CIDRs. |
| `--netns` / `--tun` / `--proxy` | proxy | Rootless L3 namespace mode (`--netns`), host-wide L3 TUN (`--tun`, needs root/`CAP_NET_ADMIN`), or force proxy mode (`--proxy`). |
| `--on-demand`, `--address <IPV4>` | off | With `--tun`: create the interface and routes now, open the tunnel on the first IPv4 packet, reopen it after it drops. Needs `--address` (the `ip=` the gateway pins for this peer), at least one `--route`, and no command. The packet that triggered the connect is delivered. Routes the gateway pushes are added once connected. |
| `--exit-node` | `false` | Route all IPv4 internet traffic (`0.0.0.0/0`) through the gateway. In `--tun` mode, automatically pins a `/32` bypass route to the gateway's outer IP via the current default gateway and removes it on exit. |
| `--ifname <NAME>` | `pqpn0` | TUN interface name (`--netns` / `--tun`). |
| `--shards <1..16>` | `1` | Parallel tunnel connections (`--netns` / `--tun`). |
| `--kuipa-bin`, `--kuipa-passphrase-file`, `--kuipa-passkey-pin-file`, `--kuipa-request`, `--kuipa-host-keytab` | — | Options forwarded to `kuipa seal open` (including host keytab for shared host seals). |
| `--kuipa-enrollment-file <PATH>` | none | Bootstrap an unenrolled host with a `kuipa` enrollment string file. |
| `--kuipa-enroll-server <NAME>` | auto-discovered | Explicit gateway `kuipa` server name for enrollment. |
| `--kuipa-enroll-hostname <FQDN>` | system hostname | Hostname override for `kuipa enroll --hostname`. |
| `--kuipa-voucher-file <PATH>` | none | ML-DSA enrollment voucher file (`ipa-ku-voucher1:...`). |
| `--kuipa-ephemeral-key <PATH>` | none | Ephemeral key from `kuipa voucher-key` (binds voucher to this host key). |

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
| `stats` | observer | Show live traffic, handshake, rekey and address-pool counters. |
| `invites list` | observer | List pending one-time device invites (needs `join_dir`). |
| `invites create [--name LABEL] [--ttl MIN]` | admin | Mint a one-time invite on the running gateway (TTL 1–43200 minutes, default 60). |
| `invites revoke <HASH>` | admin | Revoke a pending invite by SHA-256 hash (optional `sha256:` prefix). |
| `raw <METHOD> [KEY=VALUE]...` | varies | Send a raw `pqpn-mgmt/v1` RPC call and print pretty JSON. |
