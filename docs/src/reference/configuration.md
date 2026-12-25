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
# Named resources and group rules (restrict a device to what its person's groups allow).
# A device whose `principal=` is in a group is limited to that group's resources, unless
# its authorized_peers line has its own allow_cidrs. Devices no rule mentions are unrestricted.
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
```
