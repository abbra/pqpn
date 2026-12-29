# Commands

Manual pages are installed with the packages (`docs/man/*.scd`: `pqpn(1)`,
`pqpn-server(8)`, `pqpn-screenshare-host(8)`, and `pqpn-editor(1)`).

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
| `pqpn protect [PROFILE] [--with tpm\|security-key\|passphrase] [--seal NAME] [--secret-stdin]` | Protect the profile's identity key with a `kuipa` seal and delete the plain key, once the gateway has accepted the sealed one. `--check [--json]` only tells whether that is possible. See [Sealed client identities](../kuipa/sealed-identities.md). |
| `pqpn authorize <PEER_ID> [--name LABEL] [--principal P] [--expires 7d] [-c server.toml \| --file F]` | Append a peer (and optional `kuipa` principal binding) to `authorized_peers`. Live-reloaded by a running gateway. `--expires` (`90m`, `12h`, `7d`, `2w`) writes a time-limited entry for a contractor. For a peer already in the file, `--expires 7d` sets a new deadline from now and `--no-expiry` removes the limit (use `--file JOIN_DIR/peers` for invite-joined devices); the gateway applies it to live tunnels on reload. |
| `pqpn invite [-c server.toml \| --server H:P --server-peer-id ID] [--ca-cert PEM] [--ca-pin] [--ttl MIN] [--name LABEL]` | Mint a one-time invite link (and QR code). `--ca-pin` embeds a 32-byte `ca_sha256` pin instead of the full CA PEM (automatic when CA PEM > 1 KiB, e.g. ML-DSA CAs). `--access-for 7d` ends the device's access that long after it joins (for contractors; with `join_approval` it starts at approval). |
| `pqpn join [--name N] [--nm]` | Asks for the invite link, or reads it from the first line of standard input (answers follow on the next lines); it is refused as an argument, which other users could see. Preview the gateway address and peer ID and confirm before redeeming a one-time invite, writing a profile, or optionally registering it in `NetworkManager` (`--nm`). The address and peer ID come from the invite, not a connection: verify the peer ID with the operator. Before the token is sent, the gateway proves that identity by signing a fresh challenge and lists the routes and DNS servers it pushes; a join fails if the proof is missing or wrong (gateways without this endpoint cannot be joined). A default route needs a typed `yes` or `--accept-default-route`. The listed scope is the gateway's configured routes; per-peer overrides can differ. `--scope` prints that signed scope as JSON without sending the token (the desktop editors use it to show a confirmation before joining). `--preview` is offline and prints only the unauthenticated address and peer ID. `--expect-scope ID` refuses the join if the signed scope no longer matches the `scope_id` printed by `--scope`; GUIs and LuCI use it. |
| `pqpn manage fleet create NAME… [--names-file F] --out DIR [--ttl MIN]` / `fleet status DIR/fleet.json` | Enroll many devices without sharing keys: mints one one-time invite per name (default 24 h, admin or member) and writes `DIR/NAME.invite` and `DIR/fleet.json` (0600, directory 0700; hashes only, no tokens). Hand each device only its own file; it generates its own key with `pqpn join`. If any invite fails, those already minted are revoked and nothing is left behind. `fleet status` reports per device: enrolled, waiting for approval, denied, revoked, not used yet, or expired. Needs `join_dir` on the gateway. |
| `pqpn doctor [server\|client] [--json]` | Run diagnostic self-checks; client mode also supports opt-in internal DNS and destination checks through an active host TUN. |
| `pqpn status [--json]` | Show currently active local `pqpn connect` tunnels, followed by route and DNS conflicts between device-wide tunnels that are connected at once (identical routes and unscoped DNS are marked `CONFLICT`; a more specific route inside a broader one, or one split-DNS scope next to a catch-all, is a `note`). Isolated-command and proxy sessions never conflict. Text output only. |
| `pqpn support [--output FILE]` | Preview a redacted local support snapshot; optionally save it after confirmation. |
| `pqpn route get HOST_OR_IP [--pid PID]` | Explain predicted client policy for each host-resolved address using an active session; this is not an observed OS route. |
| `pqpn up PROFILE`, `pqpn down PROFILE`, `pqpn switch PROFILE` | Linux: connect, disconnect, or move to a saved profile through its `NetworkManager` connection (`pqpn-<name>`); `down` also stops a `pqpn connect` session started from that profile file. See [`pqpn list`](#pqpn-list). |
| `pqpn up PROFILE --proxy` | Linux, no root, no `NetworkManager`: start `pqpn connect --config PROFILE --proxy` in the background (own process group; log in the runtime status directory as `up-PROFILE.log`) and wait up to 15 s for it to connect. Refused if the profile already has a CLI session or an active `NetworkManager` connection. Stop it with `pqpn down PROFILE`. `pqpn switch PROFILE --proxy` first stops the `pqpn connect` sessions of every other profile, then does the same (`NetworkManager` connections are left alone). |
| `pqpn list` | List readable saved client profiles in the user config directory with their NetworkManager state (Linux). |
| `pqpn browser-token` | Generate a bearer token and `sha256:` digest for the PQPN browser extension. |
| `pqpn nm install\|add\|keyfile\|list\|shares\|remove` | Manage Linux `NetworkManager` VPN plugin installation and connections. |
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
| `--dns-suffix <SUFFIX>` | none | Resolve `<device>.<SUFFIX>` and `service_aliases` on the gateway when a client connects to them by name. A device name is its `authorized_peers` label lowercased with other characters as `-`; it resolves only while online, only for devices the caller may see, and not at all when two devices share a name. |
| `--dns-stub` | off | Answer DNS in the tunnel: clients get the gateway's tunnel address (`.1` of `subnet`) as their only DNS server. The stub resolves `--dns-suffix` names and `service_aliases` itself (`NXDOMAIN` for anything else under the suffix), sends `dns_zones` to their resolvers, and everything else to `dns_upstream` (`REFUSED` if none). Needs UDP/53 over IPv4; replies larger than the tunnel MTU are truncated (TC), and there is no TCP/53. Cannot be combined with `--dns`. Without `--dns-upstream` the gateway also pushes the suffix and zone names as split-DNS domains, so clients send only those names to the stub; with it, all names go to the stub. |
| `--dns-upstream <IP>` | none | Resolver (port 53) for names no other DNS rule claims; repeatable. Needs `--dns-stub`. |
| `--directory-file <PATH>` | none | File keeping device last-seen times across restarts (device directory); in-memory only when unset. |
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
| `--fail-closed` | `false` | With `--tun --exit-node` (Linux, root): install `unreachable` routes for `0.0.0.0/1` and `128.0.0.0/1` at metric 8000 before the tunnel's own routes. While the tunnel is up its routes win. If the tunnel drops unexpectedly, `pqpn connect` exits with an error and the block stays, so IPv4 internet traffic is refused instead of leaving through the normal network. Ctrl-C, SIGTERM or the `--tun` command exiting lifts it; so does `pqpn unblock`. See "Fail-closed behavior" below. |
| `--allow-conflicts` | `false` | With `--tun`: start even if another running `pqpn connect --tun` session routes the same prefixes or is also an exit node. By default such a start is refused with the same CONFLICT lines `pqpn status` shows (nested routes and DNS notes do not block). |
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
| `whoami` | any peer | Show the device, owner and role the gateway sees (also `pqpn whoami`). |
| `devices` | any peer | List the devices you may see: name, owner, online state, last seen. Observers and admins see all; others see their own (same `principal=`). |
| `ping <NAME>` | any peer | Report whether a device (name or unique peer-ID prefix) is online or when it was last seen, and says when an online device's address is outside your own access policy (`allow_cidrs`/`deny_cidrs`); exits non-zero if offline, unknown or hidden (also `pqpn ping`). |
| `info` | observer | Show gateway overview, role, uptime, and configuration. |
| `sessions list` | observer | List active authenticated sessions. |
| `sessions kick --session-id <HEX> \| --peer-id <PEER_ID>` | admin | Disconnect matching active session(s). |
| `peers list` | observer | List allowlist mode, authorized peers, and per-peer routes. |
| `peers add <PEER_ID>` | admin | Add a peer ID to the gateway's dynamic allowlist. |
| `peers remove <PEER_ID>` | admin | Remove a peer ID from the gateway's dynamic allowlist. |
| `router` | observer | Show L3 router subnet, active leases, and pushed routes. |
| `tokens list` | observer | List browser-proxy tokens with label, expiry, last use and SHA-256 digest (`browser-tokens` alias). |
| `dns NAME` | peer | Show which resolver handles NAME on the DNS stub (device, alias, zone, upstream, private-name miss or refused) and the addresses for local answers. Visibility follows the directory rules. |
| `tokens create [--label TEXT] [--ttl MINUTES] [--group NAME]...` | admin | Mint a new browser-proxy bearer token on the running gateway, optionally labelled, expiring, and in access groups that decide what it may reach. |
| `tokens revoke <DIGEST>` | admin | Revoke a browser-proxy token by SHA-256 digest (optional `sha256:` prefix). |
| `stats` | observer | Show live traffic, handshake, rekey and address-pool counters. |
| `sessions kick --peer-id ID` / `--session-id SID` | admin | Disconnect only. Nothing changes in admission, and the reply says whether the device may reconnect and through which source (allowlist, or certificate/kuipa). |
| `peers revoke <PEER_ID>` | admin | Like `suspend`, but for good: also deletes the device's join entry and cancels pending invites that it created or that were to replace it. Needs `join_dir` or `revoked_file`. Cannot revoke the calling device. See [Block a lost or stolen device](../gateway/managing.md#block-a-lost-or-stolen-device). |
| `peers suspend <PEER_ID>` | admin | Close the device's sessions and refuse it at every admission source (allowlist, client certificate, kuipa) until resumed. Lasts until restart unless `suspended_file` or `join_dir` is set. Cannot suspend the calling device. |
| `peers resume <PEER_ID>` | admin | Lift a suspension. |
| `peers remove <PEER_ID>` | admin | Live removal from the running allowlist only; a reload of `authorized_peers` or the join store restores it. To keep a device out for good use `peers revoke`. |
| `invites list` | observer | List pending one-time device invites (needs `join_dir`). |
| `invites create [--name LABEL] [--ttl MIN]` | admin or member (members: TTL up to 1440 minutes) | Mint a one-time invite on the running gateway (TTL 1–43200 minutes, default 60). |
| `invites create ... --replaces PEER_ID` | admin | The new device takes over the entry (label, principal, options) of a device that joined with an invite; the old identity is removed from the allowlist and its sessions are closed when the invite is redeemed (or approved). |
| `invites history [--limit N]` | observer | Newest invite events (minted, redeemed, pending, approved, denied, replaced, revoked, device-revoked) with the device, invite hash and acting admin. |
| `enrollments list` | observer | Devices that redeemed an invite and wait for approval (`join_approval = true`). |
| `enrollments approve\|deny <PEER_ID>` | admin | Let a waiting device connect, or turn it away. `pqpn join` tells the invitee when approval is pending. |
| `invites revoke <HASH>` | admin | Revoke a pending invite by SHA-256 hash (optional `sha256:` prefix). |
| `screenshare hosts` | observer | List online screenshare host agents, profiles, and session counts. |
| `screenshare sessions` | observer | List active and detached screenshare sessions across the gateway. |
| `screenshare kick <SESSION_ID>` | admin | Force-terminate a screenshare session and abort its active splice. |
| `raw <METHOD> [KEY=VALUE]...` | varies | Send a raw `pqpn-mgmt/v1` RPC call and print pretty JSON. |

## `pqpn screenshare`

Start, attach to, list, trust, or host interactive remote graphical sessions
over mandatory nested E2E `pqpn/v1` tunnels (`IronRDP` `plain-in-e2e` with
integrated GTK4/GStreamer viewer, or legacy `backend = "rdp"` bridge). See
[Interactive remote graphics](../client/screenshare.md).

```text
pqpn screenshare host [--host-config FILE] [--file-transfer disabled|to-host|from-host|bidirectional] [--transfer-dir DIR] [--check] [PROFILE_OPTS]
pqpn screenshare list [--json] [PROFILE_OPTS]
pqpn screenshare connect <HOST> [--session-profile NAME] [--geometry WxH] [--dpi N] [--view-only] [--no-audio] [--viewer auto|integrated|pipe|embedded|freerdp|connections|none] [--snapshot FILE.ppm] [--listen ADDR] [--trust MODE] [--accept-new] [PROFILE_OPTS]
pqpn screenshare attach <SESSION_ID> [--takeover] [--shadow] [--view-only] [--viewer ...] [--snapshot FILE.ppm] [PROFILE_OPTS]
pqpn screenshare stop <SESSION_ID> [PROFILE_OPTS]
pqpn screenshare serve-desktop --socket PATH [--geometry WxH] [--capture primary|virtual|CONNECTOR] [--no-audio] [--file-transfer POLICY] [--transfer-dir DIR]
pqpn screenshare trust list | add-seal --name NAME --seal-id HEX32 --pubkey KEY | remove <HOST>
```

`pqpn-editor --viewer-stdio` runs the integrated GTK4/Libadwaita + GStreamer
`IronRDP` viewer attached to `pqpn screenshare connect --viewer pipe` over
anonymous stdin/stdout pipes (invoked automatically by `--viewer integrated`
and by default `--viewer auto` on `plain-in-e2e` hosts).

## `pqpn send` and `pqpn receive`

Transfer files directly between VPN devices over nested post-quantum E2E
`pqpn/v1` (`pqpn-file-transfer/v1`) with SHA-256 verification and `kuipa` fleet
seal / TOFU receiver verification:

```text
pqpn send --list [--json] [PROFILE_OPTS]
pqpn send <TARGET> <FILE>... [--trust MODE] [--accept-new] [PROFILE_OPTS]
pqpn receive [--dir PATH] [--auto-accept] [--allow-peer PEER_ID]... [--max-file-mb N] [--fleet-attest-key FILE --fleet-seal-id HEX32] [PROFILE_OPTS]
```

## `pqpn access check`

`pqpn access check (--peer DEVICE | --principal USER@REALM | --group NAME) (--dest IP [--port PORT] | --screenshare HOST [--profile NAME]) [--config server.toml]`
says whether a device, a person, or a browser token in a group may reach an address or
screenshare host/profile, and which rule decides:

```console
$ pqpn access check --principal alice@CORP.EXAMPLE --dest 10.0.5.10 --port 5432
ALLOWED: group dba may reach db (10.0.5.10/32 tcp/5432)
```

`PORT` is `5432` or `tcp/5432` for TCP, `udp/53` for UDP. Without it, the answer names the ports
that are allowed.

It covers the gateway-wide ACL, the device's own limits and the
[group rules](configuration.md#access-rules-by-group), and decides with the same code as the
gateway. `DEVICE` is a name, a peer ID or the start of one, from `allow_peers_file` or
`join_dir`. The command reads files only: it does not check whether the device may connect,
and does not see live sessions.

### Topology, usage and events

`pqpn manage routes` lists each routed prefix with its owner (the gateway, or the device behind which a subnet sits, and whether it is online). `pqpn manage usage` shows received and sent bytes per device since the gateway started. `pqpn manage events [--limit N]` shows recent administrative actions, newest first. `pqpn manage info` also reports when the gateway's TLS certificate expires.

`pqpn manage shares` (any authorized device) lists services other devices published to you with `pqpn share --to <device>`: name, the owner's VPN address and port, owner and time left. The gateway only advertises; the owner's forwarder still enforces the audience. A share is listed only while the owner's session holding the advertised address is up, ends at expiry or when `pqpn share` stops, and is kept in gateway memory (a gateway restart drops it). Shares for IP/CIDR audiences are not advertised.

The event log keeps the newest `events_keep` entries (default 1000); set `events_file` to keep them across restarts. Usage totals and the in-memory counters reset on restart.

## `pqpn gateway-config`

Offline checks and backups for a gateway config; none of them talks to a running gateway.

```text
pqpn gateway-config preview [-c server.toml]
pqpn gateway-config backup ARCHIVE [-c server.toml] [--no-secrets]
pqpn gateway-config restore ARCHIVE [--dry-run] [--force]
```

`preview` parses the config (unknown keys are errors), checks that the referenced files exist and the access rules are consistent, and summarises who may connect, the network settings, access rules and monitoring. Browser token values are never printed. Problems are listed at the end.

`backup` writes a tar archive (mode 0600, never overwrites) of the config and every file or directory it references by path: identity, KEM and TLS keys, `allow_peers_file`, `join_dir`, `client_ca`, CRL, suspension, directory and event files, the browser token file and the `kuipa` CA. The archive contains private keys; store it like them. With `--no-secrets` the identity, KEM and TLS keys and the browser token file are left out, so the archive can live with ordinary config backups and the keys can be stored separately (inline `browser_proxy_tokens` stay in the config file). Files shared with other gateways (`shared_pool_dir`) are not.

`restore` writes the files back to their original absolute paths with their modes. It refuses to overwrite existing files unless `--force` is given; `--dry-run` lists what would be restored. Stop the gateway first; it does not need a restart signal beyond starting it again. Needs the `tar` command.

## `pqpn snippet`

```text
pqpn snippet <ssh|git|podman|devcontainer|ci> [PROFILE] [--host PATTERN] [--user USER]
```

Prints settings to paste; it writes and runs nothing. They point at the profile's `proxy_listen` (default `127.0.0.1:1080`) and use SOCKS5 with remote name resolution (`socks5h`, `nc -X 5`), so private names under `dns_suffix` are resolved by the gateway. `ssh` needs `--host` (for example `'*.corp.internal'`) and prints a `Host` block with a `ProxyCommand` (OpenBSD netcat, with the `ncat` variant in a comment). `git` prints per-repository `git config` commands and how to undo them. `podman` and `devcontainer` use the host network so the container can reach the loopback proxy; `ci` shows a job that joins with a one-time invite stored as a secret instead of copying a developer's identity. Each snippet also names the rootless alternative `pqpn run PROFILE -- COMMAND`, which needs no proxy settings.

## `pqpn open` and `pqpn launcher`

```text
pqpn open PROFILE [--force] -- APP [ARGS...]
pqpn launcher PROFILE APP [--install]
```

`pqpn open` is `pqpn run` for desktop applications: the application starts in the profile's private network namespace. Before starting, it looks for a process of the same executable already running as your user. Single-instance applications (browsers, editors, chat clients) hand a second launch to that process and exit, so the window that appears would be outside the tunnel; `open` refuses and says why. Close the running instance, start a separate one (for example a new browser profile), or pass `--force`. The check matches by executable and `argv[0]` file name on Linux; it cannot see applications activated through D-Bus or a Flatpak/Snap service that start outside your processes' names, and it does not look inside other namespaces.

`pqpn launcher` reads an installed `.desktop` entry (by id such as `firefox`, or by path) and prints a copy named "NAME (via PROFILE)" whose `Exec` is `pqpn open PROFILE -- ...`. Entry actions, `DBusActivatable`, `TryExec`, `StartupWMClass` and translated names are dropped, since they would start the original application outside the tunnel or no longer match. `--install` writes `~/.local/share/applications/pqpn-PROFILE-ID.desktop`, which GNOME and KDE show in their menus; right-click "Open with" for a file type requires the entry's `MimeType`, which is kept.

### `pqpn doctor client --perf [--probe HOST:PORT]`

Opt-in measurements; they open a session and download about 2 MiB from the gateway. Results are reported as separate checks so a slow gateway can be told from a slow destination:

- `perf_latency`: ten round trips between this client and the gateway (minimum, median, maximum). No destination is involved.
- `perf_throughput`: download rate over one stream from the gateway (`perf.payload`). A lower bound for a single connection, limited by the gateway and the path to it. Upload is not measured. An older gateway without `perf.payload` gives a warning.
- `perf_path_mtu`: the path MTU the kernel learned for a plain TCP connection to the gateway (Linux). It describes the outer path, not the tunnel MTU; warns below 1280.
- `perf_destination` (with `--probe`): how long the gateway took to connect to the destination, five attempts, with the client-gateway round trip subtracted to show what the destination adds. Failures here are destination problems, not gateway speed.

### Fail-closed behavior (`--fail-closed`)

| Moment | What happens |
|---|---|
| Startup | The gateway session opens first. Then the block is installed, then the tunnel's routes. A connect that fails leaves nothing behind. |
| Tunnel drops (gateway down, network lost) | The process exits with an error. The TUN device and its routes disappear; the block and the pinned gateway `/32` route stay. IPv4 internet traffic gets "network unreachable". |
| Reconnect | Run `pqpn connect` again; the block is kept, and the gateway stays reachable through its pinned `/32` route. A gateway named by hostname can only be re-resolved if the system resolver is reachable (DNS to the internet is blocked too), so use an IP address or an `/etc/hosts` entry for the server. |
| Intentional disconnect | Ctrl-C, SIGTERM, or the command given after `--` exiting removes the block. |
| Escape hatch | `pqpn unblock` (root) removes it; a reboot also clears it. |

Limits: IPv4 only (the exit node does not carry IPv6, so IPv6 is not blocked, with or without this flag); `kill -9` of `pqpn connect` leaves the block; local-network traffic matched by more specific routes is unaffected; this is a routing-table block, not a firewall, so a process that binds to a specific interface can still bypass it.

## `pqpn share`

```sh
pqpn share 8080 --name demo --to laptop --to 10.100.0.7 \
    --bind 10.100.0.4 --expires 2h
```

Publishes one local TCP service to chosen devices on the VPN. When the audience names devices, the share is also advertised through the gateway so they can find it with `pqpn manage shares`; if advertising fails, a warning is printed and the share still works by address. A forwarder
listens on `--bind` (this device's VPN address, shown by `pqpn status`; wildcard
addresses are refused) and passes connections to `--target` (default
`127.0.0.1`) on the given port. Nothing listens outside the VPN address.

| Option | Meaning |
|---|---|
| `--to DEVICE\|IP\|CIDR` | Required, repeatable. A device name or peer-ID prefix is resolved through the gateway directory to its current VPN address and re-checked every 30 s; an address or CIDR is fixed. |
| `--expires DUR` | `90s`, `30m`, `2h`, `1d`; default `1h`, at most `30d`. |
| `--listen-port PORT` | Listen on another port than the service's. |

The gateway anti-spoofs source addresses, so the source IP of a connection
identifies the sending device; connections from anywhere else are refused (and
reported on stderr). Ctrl-C, SIGTERM or expiry end the share and close its
connections. The share is a foreground process: there is no separate revoke
command, and no record is kept after it ends.

Limits: it needs a connection that gives this device a VPN address (TUN or a
namespace with a tunnel) and a gateway that forwards between devices (not
`deny_cidrs` for the VPN subnet). Without a device-wide tunnel the audience
cannot reach it. Device names only resolve for devices you may see in the
directory (your own, unless you are an administrator). A device that reconnects
with a new address is refused until the next refresh; an address that was
reassigned to another device within that window would be accepted, so pin
addresses with `ip=` for sensitive shares. IPv4 only. There is no discovery by
other users yet.
