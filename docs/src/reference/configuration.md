# Configuration

## Precedence and lookup

- **Scalar settings:** CLI flag > config file > built-in default.
- **List settings** (peers, routes, DNS, CIDRs, realms, suffixes): concatenated
  (config file first, then CLI flags, deduplicated).
- **Relative paths** resolve against the directory containing the config file;
  `~/` expands to `$HOME`. Unknown TOML keys are rejected to catch typos.
- **Gateway config:** `--config FILE`, else `$XDG_CONFIG_HOME/pqpn/server.toml`
  (`~/.config/pqpn/server.toml`), else `/etc/pqpn/server.toml`.
- **Client profile:** `pqpn connect [PROFILE]` looks up
  `~/.config/pqpn/<PROFILE>.toml` (default `client.toml`) or a file path.

## `server.toml`

```toml
listen = "0.0.0.0:8444"   # or "unix:/run/pqpn/gateway.sock": plain HTTP/2 for a local TLS-terminating proxy
identity = "/etc/pqpn/identity.json"
kem = "/etc/pqpn/kem.json"
tls_cert = "/etc/pqpn/cert.pem"
tls_key = "/etc/pqpn/key.pem"

allow_peers = []
allow_peers_file = "/etc/pqpn/authorized_peers"
admin_peers = []
observer_peers = []
member_peers = []
browser_proxy_tokens = []
# browser_proxy_tokens_file = "/etc/pqpn/browser_tokens"
# join_dir = "/var/lib/pqpn/invites"
# join_approval = true   # hold redeemed invites until `pqpn manage enrollments approve`
# tun_ifname = "pqpn-gw0"

# FreeIPA CA-signed ML-DSA client certificate authorization:
client_ca = "/etc/ipa/ca.crt"
allowed_san_suffixes = [".ipa.test"]
client_crl = "/etc/pqpn/ipa.crl"   # optional; fail closed, see Authorization
require_cert_kuipa_match = false

subnet = "10.100.0.0/16"
# ipv6_subnet = "fd64:100::/64"   # optional dual stack; prefix length <= 96
push_routes = ["10.100.0.0/16"]
dns = ["10.100.0.1"]
mtu = 9000

deny_cidrs = []
allow_cidrs = []
proxy_protocol = false   # expect a PROXY v1/v2 header before TLS (behind a balancer only)
proxy_protocol_from = []   # CIDRs allowed to send it (implies proxy_protocol); others are served as direct clients
forwarded_from = []        # CIDRs whose X-Forwarded-For is trusted as the client address (Unix sockets always)
# dns_suffix = "pqpn.internal"   # `laptop.pqpn.internal` in a proxy/isolated-mode connection resolves to that device
# service_aliases = { db = "10.0.0.5" }   # `db.pqpn.internal`; needs dns_suffix, beats device names
# dns_stub = true                  # answer DNS for device-wide clients; pushes the gateway's tunnel address as their only DNS
# dns_upstream = ["9.9.9.9"]       # names no rule claims (with dns_stub; REFUSED when empty)
# dns_zones = { "ipa.test" = ["10.0.0.2"] }   # zone -> resolvers, longest zone wins (with dns_stub)
# suspended_file = "/var/lib/pqpn/suspended"   # keeps `peers suspend` across restarts (default: join_dir/suspended)
# revoked_file = "/var/lib/pqpn/revoked"   # devices refused for good by `peers revoke` (default: join_dir/revoked)
# directory_file = "/var/lib/pqpn/directory"   # keeps device last-seen times across restarts
# events_file = "/var/lib/pqpn/events"         # keeps the admin event log across restarts
# events_keep = 1000                            # newest N admin events are retained (memory and file)
# metrics_listen = "127.0.0.1:9464"             # Prometheus GET /metrics; plain HTTP, loopback only
# Who may reach what; see "Access rules by group" below.
# [access]
# default = "deny"           # for devices in no group; "deny" if unset and there are rules
# [access.resources]
# db = ["10.0.5.0/24"]
# [access.groups]
# dba = ["alice@CORP.EXAMPLE"]
# [access.allow]
# dba = ["db"]
# shared_pool_dir = "/srv/pqpn-pool"   # set on gateways sharing one `subnet`: virtual-IP leases live here
dead_peer_timeout_secs = 90   # drop a tunnel silent for this long (3-86400)

[kuipa]
ca_cert = "/etc/ipa/ca.crt"
require_fresh_unlock = true
rate_limit_per_min = 30
fresh_unlock_ttl_secs = 60
allow_seals = []
allow_realms = ["IPA.TEST"]
require_device = true
min_ipeq_version = 1
allow_enrollment_realms = ["IPA.TEST"]
allow_enrollment_suffixes = [".ipa.test"]
allow_enrollment_auth_types = ["otp", "voucher"]

[kuipa.servers]
"master1.ipa.test" = "https://master1.ipa.test"
```

`kuipa.ca_cert` verifies the TLS certificates of `https://` upstreams. When it
is omitted, they are verified against the system trust store as resolved by
OpenSSL (a bundle file or a hashed CA directory), and the connection fails if
the certificate does not validate. Set `ca_cert` for upstreams that use a
private CA such as the FreeIPA CA.

`rate_limit_per_min` applies per client address; IPv6 clients share one limit
per /64 prefix. The gateway also closes HTTP/2 connections that stay idle with
no open stream for 30 seconds.

`authorized_peers` lines are `<peer-id> [name] [principal=..] [routes=CIDR,..]
[allow_cidrs=CIDR,..] [deny_cidrs=CIDR,..] [ip=A.B.C.D] [expires=UNIX_SECONDS]`. `allow_cidrs`/`deny_cidrs`
limit that peer's destinations (deny wins; both apply on top of the global ACL),
`ip` pins its virtual address. `expires` ends the device's access at that time: a live tunnel closes, and the device is refused until the line is changed or removed. Removing a line closes the peer's tunnel on
reload. The gateway drops a tunnel that sends nothing for `dead_peer_timeout_secs` (default 90).

`admin_peers` and `observer_peers` gate access to the in-band `@pqpn-mgmt`
management stream (`pqpn-mgmt/v1`); see
[Gateway API and management](gateway-api.md) for the protocol and method list.
`--allow-any-admin` and `--allow-any-observer` are CLI-only flags on
`pqpn server` for lab and demo use.

### Access rules by group

```toml
[access]
default = "deny"

[access.resources]
web = ["10.0.6.0/24"]                                       # every port
db = { nets = ["10.0.5.10/32"], ports = ["tcp/5432"] }
voip = { nets = ["10.0.7.0/24"], ports = ["tcp/5061", "udp/10000-20000"] }

[access.groups]
dba = ["alice@CORP.EXAMPLE"]
staff = ["alice@CORP.EXAMPLE", "bob@CORP.EXAMPLE", "host/kiosk.corp.example@CORP.EXAMPLE"]

[access.allow]
dba = ["db"]
staff = ["web", "voip"]
```

1. The gateway-wide `deny_cidrs`/`allow_cidrs` and the device's own `deny_cidrs` always apply.
2. A device with its own `allow_cidrs` is limited to those, whatever its groups.
3. Otherwise a device reaches what any of its groups may reach. If its groups grant nothing,
   it reaches nothing.
4. A device in no group gets `default`: `"deny"` is nothing, `"allow"` is everything. Without
   `default`, it is `"deny"` as soon as there is a group or an `allow` entry.

With `"deny"`, a device that was admitted only by its peer ID, for example through an invite,
reaches nothing until its `authorized_peers` (or `join_dir/peers`) line has `principal=` or
`allow_cidrs=`. `principal=` makes the gateway ask for a `kuipa` unlock.

Groups are decided by how the device was admitted:

| Admitted by | A member is |
|---|---|
| Peers file | the `principal=` of the line |
| `kuipa` unlock | the principal that unlocked |
| `kuipa` host enrollment | `host/NAME@REALM` |
| Client certificate | an email address in it, `host/NAME@REALM` for a DNS name in it, or its common name without a realm (`alice`); also the principal of the unlock if one is required |

A common name does not say which realm it belongs to, so `CN=alice` is not a member that is
written as `alice@CORP.EXAMPLE`. Any realm matches for a DNS name.

Ports apply to TCP and UDP. `ping` and other ICMP is allowed to every address of a resource. A
packet whose port cannot be read, such as a later fragment, a packet with IPv6 extension headers
or one of another protocol, passes only for resources without `ports`.

Limits are about opening connections. A device may always answer TCP and UDP connections and
pings that reach it from other devices or from hosts behind the gateway, so limiting a device does
not stop others from using it. An unused UDP flow or ping can be answered for 3 minutes and an
idle TCP connection for 3 hours, of up to 4096 connections per device. Only `deny_cidrs`, the
device's own and the gateway-wide ones, stop answers too.

When a rule refuses something, the gateway log says to whom, what, and why:

```text
WARN dropped L3 packet … device="laptop" user="alice@CORP.EXAMPLE" dest=10.0.5.10 traffic=tcp/22 reason="not allowed for access group dba" repeated=0 outcome=DeniedByAcl
```

The same destination and port is logged once a minute for each session, and `repeated` counts
what was left out. A session that tries more than 64 destinations in a minute is not logged
further until some of them are a minute old. The metric `pqpn_dropped_packets_total` counts every
dropped packet.

Changing `[access]` needs a restart; changes
in a peers file apply to connected devices at once. `pqpn access check` previews a decision.

### Direct peer paths (`[direct_paths]`)

Off by default (`enabled = false`). When opted in on both the gateway and both peers,
the gateway issues short-lived ML-DSA-signed pairwise capability grants (`pqpn-direct/v1`)
after sustained peer-to-peer volume, allowing new L3 flows to bypass the gateway while
preserving per-packet policy, anti-spoofing, no-transit, and push/dead-man's-switch
revocation. Inspect active grants with `pqpn manage direct`.

```toml
[direct_paths]
enabled = true
scope = "lan"              # "off" | "lan" (default, RFC 1918/ULA/link-local only) | "any"
grant_ttl_secs = 180       # 1..=300 seconds
trigger_bytes = 1048576    # gateway-forwarded pair bytes before auto-offer (0 disables)
allow_groups = ["staff"]   # optional: both peers must belong to at least one group here
deny_groups = ["contractors"] # optional: wins over allow_groups
```

Peers are only given addresses of each other that can be right: private (LAN)
addresses, and with `scope = "any"` also the address from which the gateway sees
the device connect. Loopback, VPN and multicast addresses and ports below 1024
are ignored. Behind a proxy that does not pass on client addresses, only LAN
addresses work. Traffic that the grant does not allow goes to the gateway, which
decides and logs as usual.

## Client profile (`client.toml`, `<name>.toml`)

```toml
server = "vpn.ipa.test:8444"
fallback_servers = ["vpn2.ipa.test:8444"]   # tried in configured order if `server` fails; gateways that do not answer a 3 s TCP probe go last
sni = "vpn.ipa.test"
server_peer_id = "<64-hex-char-gateway-peer-id>"
identity = "work/identity.json.sealed"   # or identity.json, or host.key (PKCS#8 PEM)
client_cert = "work/host.crt"            # optional ML-DSA X.509 cert chain
ca_cert = "/etc/ipa/ca.crt"
suite = 768                              # 768 or 1024

proxy_listen = "127.0.0.1:1080"
routes = []
exclude_routes = ["192.168.0.0/16", "127.0.0.0/8"]

netns = false
shards = 4
ifname = "pqpn0"
# tun = true
# exit_node = true            # route 0.0.0.0/0 through the gateway (pins /32 bypass in tun mode)
# fail_closed = true          # with tun + exit_node: keep blocking internet traffic if the tunnel drops
# on_demand = true            # connect on the first packet; needs tun, address, routes
# address = "10.100.0.50"     # must match `ip=` in the gateway authorized_peers
command = ["ssh", "10.100.0.7"]

# Optional kuipa seal / enrollment bootstrap settings:
# kuipa_bin = "/usr/bin/kuipa"
# kuipa_passphrase_file = "/run/user/1000/pqpn.pw"
# kuipa_passkey_pin_file = "/run/user/1000/fido.pin"
# kuipa_request = "<approval-request-id>"
# kuipa_host_keytab = "/etc/krb5.keytab"   # host ticket for a shared host seal (see kuipa/host-seal)
# kuipa_enrollment_file = "/root/enroll.txt"
# kuipa_enroll_server = "master1.ipa.test"
# kuipa_enroll_hostname = "host1.ipa.test"
# kuipa_voucher_file = "/root/voucher.txt"
# kuipa_ephemeral_key = "/root/voucher-key.pem"   # passed as `kuipa enroll --ephemeral-key`

# Interactive remote graphics viewer trust mode:
# screenshare_host_trust = "kuipa-seal-or-tofu"   # "kuipa-seal-or-tofu" | "kuipa-seal" | "tofu"

# Optional direct peer-to-peer L3 path opt-in (`--tun` / `--netns`, off by default):
# direct_paths = "lan"       # "off" | "lan" | "any"
# direct_listen_port = 0     # 0 = ephemeral TCP port, otherwise 1024 or higher
```

## Screenshare host configuration (`host.toml`)

See [Remote graphics hosting](../gateway/screenshare.md),
[Interactive remote graphics](../client/screenshare.md), and
`contrib/screenshare/host.toml.example` for the full host agent configuration
(`/etc/pqpn-screenshare/host.toml`), including `fleet_attest_key`,
`fleet_seal_id`, `allow_peers` / `allow_principals` / `allow_any_gateway_viewer`,
`max_shadow_viewers`, local capability ceilings (`view_only`, `clipboard`,
`audio`, `max_session_secs`), and `[profiles.<name>]` definitions across
`mode = "console"`, `"container"`, `"ironrdp"`, or `"local"` with
`backend = "ironrdp"` (native pure-PQC `plain-in-e2e`, optional
`capture = "mutter" | "virtual" | "test-pattern"`, `console_prompt`) or legacy
`backend = "rdp"`.
