PQPN-SERVER(8) "pqpn" "System Administration"

# NAME

pqpn-server - post-quantum HTTPS/2 VPN gateway daemon

# SYNOPSIS

*pqpn server* [_options_]

*/usr/libexec/pqpn-server* [_options_]

# DESCRIPTION

*pqpn-server* is the post-quantum HTTPS/2 VPN gateway daemon provided by
*pqpn*(1).  It terminates outer TLS, authenticates peers with ML-DSA and
negotiates ML-KEM + AES-256-GCM tunnel sessions, routes L3 packets and TCP
CONNECT streams, optionally runs an in-tunnel DNS stub and *kuipa*(1) pre-auth
recovery/enrollment relay, exposes the *@pqpn-mgmt* administration stream, and
brokers rendezvous splices for interactive remote graphics (*screenshare*) and
standalone peer-to-peer file drops (*pqpn send* / *pqpn receive*) without ever
observing nested end-to-end encrypted payloads.

In packaged systemd deployments, *pqpn-server.service* executes
*/usr/libexec/pqpn-server* (a thin wrapper around */usr/bin/pqpn server* that
transitions into the confined *pqpn_t* SELinux domain) as the unprivileged
*pqpn* service account with only *CAP_NET_BIND_SERVICE* and *CAP_NET_ADMIN*.

All options can be set in *server.toml*.  Scalar command-line flags override
values from the configuration file; list flags append to the configured lists.

# OPTIONS

*-c*, *--config* _FILE_
	TOML gateway configuration file.  Defaults to
	*$XDG_CONFIG_HOME/pqpn/server.toml* (*~/.config/pqpn/server.toml*) if
	present, otherwise */etc/pqpn/server.toml*.

*--check*
	Validate the configuration, print the effective settings, and exit
	without starting the listener.

*--listen* _ADDR_
	TCP listen address (default: *127.0.0.1:8444*) or *unix:/path* for
	plain HTTP/2 behind a local TLS-terminating reverse proxy.

*--identity* _PATH_, *--kem* _PATH_
	Paths to the gateway's ML-DSA *identity.json* and ML-KEM *kem.json*
	key files.

*--tls-cert* _PATH_, *--tls-key* _PATH_
	Paths to the outer TLS certificate chain and private key (PEM).

*--allow-peer* _PEER_ID_
	Authorized client 64-hex *PeerId* (repeatable).

*--allow-peers-file* _PATH_
	Live-reloaded file of authorized peer entries (reloaded on *SIGHUP*
	and on *mtime* change).

*--allow-any*
	Allow any valid ML-DSA peer (development and testing only).

*--proxy-protocol*, *--proxy-protocol-from* _CIDR_
	Expect a PROXY protocol v1/v2 header before TLS on every connection, or
	only from the specified load-balancer CIDRs (repeatable).

*--forwarded-from* _CIDR_
	Trust *X-Forwarded-For* from the specified CIDRs as the client IP
	address (repeatable; Unix sockets always trust it).

*--subnet* _CIDR_, *--ipv6-subnet* _CIDR_
	Virtual IPv4 pool (default: *10.100.0.0/16*) and optional dual-stack
	IPv6 pool (prefix length <= */96*).

*--push-route* _CIDR_, *--dns* _IP_, *--mtu* _N_
	Routes (default: *--subnet*), DNS servers, and tunnel MTU (*576*–*65000*,
	default: *1380*; *9000* recommended) pushed to clients.

*--deny-cidr* _CIDR_, *--allow-cidr* _CIDR_
	Gateway-wide egress destination ACL overrides (repeatable; anti-SSRF
	defaults apply unless overridden).

*--tun-ifname* _NAME_
	Optional Linux L3 egress TUN interface (for example *pqpn-gw0*) for
	forwarding non-peer traffic through the gateway host kernel.

*--dead-peer-timeout-secs* _SECS_
	Drop a peer that sends no traffic for this many seconds (*3*–*86400*,
	default: *90*).

*--shared-pool-dir* _PATH_
	Shared directory for virtual-IP lease coordination across multiple
	gateways serving the same *--subnet*.

*--dns-suffix* _SUFFIX_, *--dns-stub*, *--dns-upstream* _IP_
	Enable private device/alias resolution under _SUFFIX_ and optionally
	serve DNS inside the tunnel on the gateway's *.1* tunnel address.

*--directory-file* _PATH_, *--suspended-file* _PATH_, *--revoked-file* _PATH_
	Persistent state files for device last-seen times, suspended peers, and
	revoked peers.

*--browser-proxy-token* _TOKEN|sha256:HEX_, *--browser-proxy-tokens-file* _PATH_
	Accepted bearer tokens or *sha256:* digests for the PQPN browser
	extension (live-reloaded when using a file).

*--admin-peer* _PEER_ID_, *--observer-peer* _PEER_ID_, *--member-peer* _PEER_ID_
	Grant full administration, read-only observability, or short-lived
	invite minting over *@pqpn-mgmt* (repeatable).

*--allow-any-admin*, *--allow-any-observer*
	Allow any authenticated peer to use *@pqpn-mgmt* as admin or observer
	(lab and demo use only).

*--client-ca* _PATH_, *--client-crl* _PATH_, *--allow-san-suffix* _SUFFIX_, *--require-cert-kuipa-match*
	PEM CA bundle, fail-closed live-reloaded CRL, allowed DNS SAN / CN
	suffixes, and optional *kuipa* principal match requirement for ML-DSA
	X.509 client certificate admission.

*--kuipa-server* _NAME=URL_, *--kuipa-ca-cert* _PATH_, *--kuipa-require-fresh-unlock*, *--kuipa-rate-limit* _N_, *--kuipa-fresh-ttl* _SECS_
	Allowlisted upstream *kuipad*(8) relay endpoints, CA bundle, fresh
	unlock enforcement, rate limit, and freshness TTL.

*--kuipa-allow-seal* _HEX_, *--kuipa-allow-realm* _REALM_, *--kuipa-no-require-device*, *--kuipa-min-version* *1*|*2*|*3*
	Dynamic admission rules for fresh *kuipa* seal recoveries.

*--kuipa-allow-enrollment-realm* _REALM_, *--kuipa-allow-enrollment-suffix* _SUFFIX_, *--kuipa-allow-enrollment-auth* _TYPE_
	Dynamic bootstrap admission rules for unenrolled hosts completing
	*kuipa* enrollment through the relay (*otp*, *voucher*, *kerberos*).

*-v*, *--verbose*, *-q*, *--quiet*
	Control logging verbosity (*$RUST_LOG* takes precedence).

# CONFIGURATION

## server.toml

Relative paths in *server.toml* resolve against the directory containing the
configuration file; unknown keys are rejected.  In addition to the scalar and
list keys matching the flags above, *server.toml* supports:

- *join_dir* and *join_approval* for one-time device invite onboarding.
- *service_aliases* and *dns_zones* for the in-tunnel DNS stub.
- *events_file*, *events_keep*, and *metrics_listen* (loopback Prometheus
  */metrics*).
- *[access]* (*default*, *[access.resources]*, *[access.groups]*,
  *[access.allow]*, *[access.screenshare]*, and *[access.file_transfer]*) for
  group-based network, remote graphics, and standalone file-drop authorization.
- *[screenshare]* (*host_peers*, *host_groups*, *host_seals*,
  *default_file_transfer*, *max_file_bytes*, capability ceilings) for
  brokered interactive remote graphics hosts.
- *[direct_paths]* (*enabled*, *scope*, *grant_ttl_secs*, *trigger_bytes*,
  *allow_groups*, *deny_groups*) for opt-in gateway-signed direct peer-to-peer
  L3 paths (*pqpn-direct/v1*, off by default); active grants are inspected via
  *pqpn manage direct*.
- *[kuipa]* and *[kuipa.servers]* for the FreeIPA / *kuipa* pre-auth relay.

## authorized_peers

Each non-comment line in *authorized_peers* has the form:

```
<peer-id> [name] [principal=USER@REALM] [routes=CIDR,..] [allow_cidrs=CIDR,..] [deny_cidrs=CIDR,..] [ip=A.B.C.D] [expires=UNIX_SECS]
```

Removing a line or letting *expires* pass closes the peer's live tunnel on
reload.

# SIGNALS

*SIGHUP*
	Reload *allow_peers_file*, *client_crl*, and
	*browser_proxy_tokens_file*, disconnecting peers that are no longer
	authorized.

*SIGINT*, *SIGTERM*
	Gracefully shut down the gateway and close active tunnels.

# FILES

*/etc/pqpn/server.toml*
	Default system gateway configuration.

*/etc/pqpn/server.toml.example*
	Annotated example configuration installed by *pqpn-server*.

*/etc/pqpn/authorized_peers*
	Authorized client peer list.

*/var/lib/pqpn/*
	Persistent gateway state (*invites/*, *suspended*, *revoked*,
	*directory*, *events*).

*/usr/lib/systemd/system/pqpn-server.service*
	Systemd service unit.

# EXAMPLES

Validate a gateway configuration before starting or reloading the service:

```
pqpn server --check -c /etc/pqpn/server.toml
```

Start and enable the systemd gateway service:

```
systemctl enable --now pqpn-server.service
```

Reload the peer allowlist and CRL without dropping unrelated tunnels:

```
systemctl reload pqpn-server.service
```

# SEE ALSO

*pqpn*(1), *pqpn-screenshare-host*(8), *pqpn-editor*(1), *kuipad*(8),
*systemctl*(1)

# AUTHORS

The pqpn project contributors.
