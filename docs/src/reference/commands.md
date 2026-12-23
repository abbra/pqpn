# Commands

```text
pqpn [-v|-vv|-q] <COMMAND> [OPTIONS]
```

## Global options & environment

- `-v` / `-vv` — increase log verbosity (`debug` / `trace`); `-q` shows warnings/errors only.
- `RUST_LOG` — structured `tracing` filter (takes precedence over `-v`/`-q`).
- Exit codes: `0` success, `1` configuration, cryptographic, TLS, or network error; commands run in a namespace return their own exit status.

## Key and setup commands

| Command | Description |
|---|---|
| `pqpn setup [--dir D]` | Interactive gateway setup for home, IPv4 internet exit, branch office, selected services or FreeIPA. Shows the proposed configuration and required routing/firewall work before confirmation; does not change host routing or firewall rules. |
| `pqpn init server [--dir D] [--preset home-lan\|cloud-exit] [--hostname H] [--listen A] [--mtu N] [--dns IP]... [--suite 768\|1024]` | Bootstrap gateway keys, self-signed TLS cert, `server.toml`, and `authorized_peers`. `--preset` enables `join_dir`, `tun_ifname = "pqpn-gw0"`, and (for `cloud-exit`) port `443` + anti-SSRF `deny_cidrs`. Sets `pqpn:pqpn` ownership when targeting `/etc/pqpn`. |
| `pqpn init client --server H:P --server-peer-id ID [--name N] [--netns]` | Generate client ML-DSA identity and `<name>.toml` profile. |
| `pqpn keygen --dir <DIR> [--suite 768\|1024]` | Generate `identity.json` and `kem.json` (`0600`). |
| `pqpn peer-id --identity <PATH> [--short]` | Print the 64-hex-char SHA-256 `PeerId` (or 14-char `XXXX-XXXX-XXXX` Crockford Base32 fingerprint with `--short` / `--fingerprint`). |
| `pqpn authorize <PEER_ID> [--name LABEL] [--principal P] [-c server.toml \| --file F]` | Append a peer (and optional `kuipa` principal binding) to `authorized_peers`. Live-reloaded by a running gateway. |
| `pqpn invite [-c server.toml \| --server H:P --server-peer-id ID] [--ca-cert PEM] [--ca-pin] [--ttl MIN] [--name LABEL]` | Mint a one-time invite link (and QR code). `--ca-pin` embeds a 32-byte `ca_sha256` pin instead of the full CA PEM (automatic when CA PEM > 1 KiB, e.g. ML-DSA CAs). |
| `pqpn join <INVITE_URL> [--name N] [--nm]` | Preview the gateway address and peer ID and confirm before redeeming a one-time invite, writing a profile, or optionally registering it in `NetworkManager` (`--nm`). The address and peer ID come from the invite, not a connection: verify the peer ID with the operator. Before the token is sent, the gateway proves that identity by signing a fresh challenge and lists the routes and DNS servers it pushes; a join fails if the proof is missing or wrong (gateways without this endpoint cannot be joined). A default route needs a typed `yes` or `--accept-default-route`. The listed scope is the gateway's configured routes; per-peer overrides can differ. `--scope` prints that signed scope as JSON without sending the token (the desktop editors use it to show a confirmation before joining). `--preview` is offline and prints only the unauthenticated address and peer ID. `--expect-scope ID` refuses the join if the signed scope no longer matches the `scope_id` printed by `--scope`; GUIs and LuCI use it. |
| `pqpn doctor [server\|client] [--json]` | Run diagnostic self-checks; client mode also supports opt-in internal DNS and destination checks through an active host TUN. |
| `pqpn status [--json]` | Show currently active local `pqpn connect` tunnels. |
| `pqpn support [--output FILE]` | Preview a redacted local support snapshot; optionally save it after confirmation. |
| `pqpn route get HOST_OR_IP [--pid PID]` | Explain predicted client policy for each host-resolved address using an active session; this is not an observed OS route. |
| `pqpn up PROFILE`, `pqpn down PROFILE`, `pqpn switch PROFILE` | Linux: connect, disconnect, or move to a saved profile through its `NetworkManager` connection (`pqpn-<name>`). See [`pqpn list`](#pqpn-list). |
| `pqpn list` | List readable saved client profiles in the user config directory with their NetworkManager state (Linux). |
| `pqpn browser-token` | Generate a bearer token and `sha256:` digest for the PQPN browser extension. |
| `pqpn nm install\|add\|keyfile\|list\|remove` | Manage Linux `NetworkManager` VPN plugin installation and connections. |
| `pqpn completions <bash\|zsh\|fish\|...>` | Print shell completion script. |

## `pqpn support`

`pqpn support` prints a JSON preview and writes nothing. To save that exact
snapshot, run `pqpn support --output FILE`, review the preview, and type `yes`
when prompted. Use a private directory: the destination must not already exist
and, on Unix, the new file is created with permissions no broader than `0600`.
Existing files and final-component symlinks are never overwritten. Saving is
unavailable on platforms where these permissions cannot be enforced. An I/O
error can leave a partial file; delete it before retrying.

The snapshot contains the PQPN version, operating system and architecture, plus
mode, MTU, shard count, exit-node flag and available traffic/latency counters
for active local CLI clients. It also includes the last on-demand TUN reconnect
reason and local Unix timestamps, including the last failed retry if available.
Reasons identify the first observed timeout, gateway close, stream EOF, tunnel
or packet-device failure where available; they do not infer an underlying
network or gateway cause. Older or unobserved bridge endings may be reported
as `packet_bridge_ended`.
It does not include hostnames, addresses, routes, DNS servers, peer/session
identifiers, credentials, invite URLs, private keys, configuration files or
logs. It does not collect gateway or NetworkManager sessions or historical
failures from previous processes. On-demand clients have no active snapshot while
waiting or retrying; other CLI modes do not automatically reconnect. Status discovery can omit
unreadable or stale records, so an empty list is not proof that no client is
running. Review the preview before sharing: even redacted operational details
may be sensitive.

## `pqpn list`

Lists readable client TOML files with a `server` setting in the user config
directory (`$XDG_CONFIG_HOME/pqpn`, or `~/.config/pqpn`). Invalid files and
profiles in other directories are not listed. On Linux the state column shows
whether the profile's default NetworkManager connection (`pqpn-<name>`) is
active, inactive or missing. A connection renamed with `pqpn nm add --name` is
reported as missing. A running `pqpn connect` (connected or on-demand idle)
is reported with its PID when it was started from the profile file
(`pqpn connect PROFILE` or `--config`) by this version; sessions started with
flags only, or by an older version, are not found. Use `pqpn status` for those
and `pqpn nm list` for NetworkManager connections.

`pqpn up`, `down` and `switch` act only on the profile's `NetworkManager`
connection, and refuse with a pointer to `pqpn nm add` if there is none.
`switch` first disconnects every other active PQPN NetworkManager connection
and stops at the first failure. They never start or stop a `pqpn connect`
session; `up` and `switch` refuse while one started from the same profile file
is running.

## `pqpn doctor client`

The normal checks do not probe destinations through the tunnel. To opt in,
select the active host TUN interface shown by `pqpn status` and provide an
internal DNS server and name, a TCP destination, or both:

```text
pqpn doctor client --tunnel-iface pqpn0 --dns-server 10.0.0.53:53 --dns-name host.internal --destination 10.0.0.10:443
```

Both endpoints must be IP addresses with ports; destination hostnames are not
resolved by the host. DNS sends an IPv4 (A) query over UDP and requires an A
answer. Each probe has a five-second timeout and reports its stage and a next
action on failure. Probes bind to the selected interface and reject local
addresses to avoid silently testing the host network. These checks support
Linux host TUN connections only; proxy and network-namespace connections
are reported as unsupported rather than tested outside their tunnel.

For proxy, namespace and TUN connections alike, `--probe HOST:PORT` opens a
new session from the profile and asks the gateway to connect to the target,
sending no data to it:

```text
pqpn doctor client --probe wiki.internal:443
```

The gateway resolves the name with its own resolver and applies its egress
policy, so this tests the gateway's view, not the client's DNS or the active
connection. Results are `ok` (the gateway acknowledged the connection),
`fail` and `warn` (no answer in 10 seconds: slow or filtered, or a gateway
that predates acknowledgements). A `fail` names the stage the gateway
reported: the name did not resolve, the egress policy denied the destination,
the destination refused or could not be reached, or it timed out. A gateway
that predates failure reasons gives none, and the check says so.

## `pqpn setup`

The wizard writes a new gateway configuration only after an explicit `yes`;
it refuses to overwrite an existing `server.toml`. It uses the home-LAN or
cloud-exit preset and prints the proposed routes, destination policy and manual
network changes. Configure forwarding, return routes, NAT and firewall rules
separately as appropriate. For a branch, it also authorizes the supplied router
peer and subnet; configure the router and return path separately. Selected
services are restricted by destination IP/CIDR, not port: enforce port-level
rules in the firewall. FreeIPA setup configures its DNS address and optional
kuipa relay; it does not enroll hosts or configure IPA itself. Exit routing is
IPv4 and must be explicitly enabled by clients (`--exit-node`). The wizard
accepts IPv4 destination and branch routes and IPv4 DNS only.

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
| `--member-peer <PEER_ID>` | `[]` | Peer ID that may only mint short-lived one-time device invites (repeatable). |
| `--observer-peer <PEER_ID>` | `[]` | Peer ID granted read-only `@pqpn-mgmt` observability (repeatable). |
| `--allow-any-admin` | `false` | Allow any authenticated peer to use `@pqpn-mgmt` as admin (lab/demo only). |
| `--allow-any-observer` | `false` | Allow any authenticated peer to use `@pqpn-mgmt` as read-only observer (lab/demo only). |

## `pqpn run` and `pqpn shell`

```text
pqpn run PROFILE -- COMMAND [ARG...]
pqpn shell PROFILE
```

Run a command or `$SHELL` (falling back to `/bin/sh`) in a rootless Linux
user and network namespace using the named profile or config path. These
shortcuts force namespace mode, ignoring a profile's host TUN or proxy mode
and on-demand setting. They return the command's exit status. Linux user
namespaces and `/dev/net/tun` are required; traffic outside the configured
tunnel routes has no direct network access. See [Connecting](../client/connect.md).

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
| `--kuipa-ephemeral-key <PATH>` | none | Ephemeral key from `kuipa voucher-key` (binds the voucher to this host key). |

## `pqpn manage`

Query or administer a running gateway over `@pqpn-mgmt` (`pqpn-mgmt/v1`).
Read-only subcommands require the client's ML-DSA `PeerId` to be listed in
`observer_peers` or `admin_peers` on the gateway; mutating subcommands require
`admin_peers`, except `invites create`, which `member_peers` may run with a TTL up to 24 hours. See [Gateway API and management](gateway-api.md) for the wire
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
| `invites create [--name LABEL] [--ttl MIN]` | admin or member (members: TTL up to 1440 minutes) | Mint a one-time invite on the running gateway (TTL 1–43200 minutes, default 60). |
| `invites revoke <HASH>` | admin | Revoke a pending invite by SHA-256 hash (optional `sha256:` prefix). |
| `raw <METHOD> [KEY=VALUE]...` | varies | Send a raw `pqpn-mgmt/v1` RPC call and print pretty JSON. |
