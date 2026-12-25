# Connecting

`pqpn connect` reads a client profile from `~/.config/pqpn/<name>.toml`
(defaulting to `client.toml`) and overrides any setting with CLI flags.

```sh
pqpn connect              # uses ~/.config/pqpn/client.toml
pqpn connect work         # uses ~/.config/pqpn/work.toml
pqpn connect work --check # validate without connecting
pqpn connect --tun --exit-node   # route 0.0.0.0/0 with automatic /32 bypass
pqpn status               # inspect active local client tunnels
pqpn doctor client        # verify profile, identity, TUN, TCP reachability, and the outer TLS + HTTP/2 connection (catches a fronting proxy that breaks ALPN or the certificate)
```

## Inspect connection status

`pqpn status` lists local active client sessions; `pqpn status --json` emits
the same snapshots as a JSON array. Routing is identified as application proxy,
isolated command namespace, or device-wide TUN routes. Device-wide routes do
not necessarily include all destinations unless an exit node is enabled.

`shares` in the JSON lists the services other devices share with you, as the
gateway last reported them, or is `null` if the gateway does not report them.

Sent and received totals count tunnel TCP data or IP packet payload bytes across
all shards, excluding protocol overhead; they are not operating-system interface
or wire totals. Latency is the latest round-trip time of a tunnel keepalive,
available after a reply (normally within 30 seconds). Unavailable measurements
are shown as such and represented by `null` in JSON. Snapshots update about once
per second.

For an isolated command, DNS lists nameservers read from its namespace's
`resolv.conf` at connection time when accessible. For device-wide TUN it lists
the host's `resolv.conf`; PQPN does not change it. These can be local resolver
stubs rather than upstream servers, and applications can use different
resolvers. In proxy mode no resolver is listed: names sent to the proxy (SOCKS5h, HTTP
CONNECT) are resolved by the gateway, while applications that resolve names
themselves use their own resolver. An on-demand TUN with no open tunnel is listed
as waiting for traffic or opening the tunnel, with the reason and time its last
tunnel ended and its last failed attempt, if any. In `--json` output such
entries follow the connected ones and are recognised by a `state` key.
Both kinds carry a `profile` key: the canonical path of the profile file the session was started from, or `null` when it was started with flags only (`pqpn list`, `up` and `switch` use it).

Only on-demand TUN reconnects automatically. After a previously open tunnel
ends and opens again, its active status reports `last_reconnect`: the first
observed termination reason and time, reconnection time, and the most recent
failed retry time if any. Reasons distinguish gateway silence, gateway close,
stream EOF, tunnel read or write failure, outgoing frame failure, packet-device
EOF or read/write failure, and packet-send failure. If no cause was observed,
the reason is `packet_bridge_ended`; an EOF does not identify why the stream
ended. Times are Unix seconds from the local system clock, not gateway times.
An initial connection or a failed initial attempt is not a reconnection.
Bridge endings and connection failures are also reported on stderr with timestamps.
Other CLI modes do not automatically reconnect. This history is in memory only
and is lost when the process exits.

## Run an isolated application or shell

On Linux, use a client profile to run an application in a rootless user and
network namespace, without configuring an application proxy or changing the
host's routes:

```sh
pqpn run work -- curl https://internal.example/
pqpn shell work
```

`run` requires `--` before the executable and its arguments. `shell` starts
`$SHELL`, or `/bin/sh` if it is unset. These commands force namespace mode
even if the profile selects host-wide TUN or proxy mode; an on-demand TUN
setting does not apply. They use the profile's routes and the gateway's pushed
routes and DNS servers, and return the command's exit status. Destinations outside the namespace's
tunnel routes have no direct network access. The namespace requires Linux
user-namespace support and access to `/dev/net/tun`.

## Proxy mode (SOCKS5 + HTTP `CONNECT`)

By default, `pqpn connect` starts an unprivileged local proxy on
`127.0.0.1:1080` that speaks **both** SOCKS5 (RFC 1928) and HTTP `CONNECT` on
the same port:

```sh
pqpn connect \
  --server vpn.example.test:8444 \
  --server-peer-id "$GW_ID" \
  --identity ~/.config/pqpn/laptop/identity.json \
  --exclude-route 192.168.0.0/16 \
  --exclude-route 127.0.0.0/8
```

### Configuring applications

- **Shell (`curl`, `git`, `pip`, `cargo`):**
  ```sh
  export HTTP_PROXY=http://127.0.0.1:1080
  export HTTPS_PROXY=http://127.0.0.1:1080
  export ALL_PROXY=socks5h://127.0.0.1:1080
  export NO_PROXY=localhost,127.0.0.1,::1
  ```
- **Firefox:** *Settings → Network Settings → Manual proxy configuration →
  SOCKS Host `127.0.0.1`, Port `1080`, SOCKS v5*, enable *Proxy DNS when
  using SOCKS v5*.
- **Chromium:**
  ```sh
  chromium --proxy-server="socks5://127.0.0.1:1080"
  ```
  For embedding PQPN into a Chromium-based engine (the `pqpn-browser`
  adapter and its `ConnectJobFactory` / `HttpStreamPool` integration), see
  [Browser integration](browser.md).
- **Browser extension (Chrome / Firefox):** the PQPN extension in `browser/`
  is self-contained: it connects straight to the gateway's HTTPS/2 `CONNECT`
  proxy and needs no local `pqpn connect` process. See
  [Browser integration](browser.md).
- **SSH (`~/.ssh/config`):**
  ```sshconfig
  Host *.internal.example
      ProxyCommand nc -X 5 -x 127.0.0.1:1080 %h %p
  ```

## Unprivileged `systemd --user` service

Create `~/.config/systemd/user/pqpn.service`:

```ini
[Unit]
Description=PQPN Post-Quantum VPN Client
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/pqpn connect work
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
```

Enable without root:

```sh
systemctl --user daemon-reload
systemctl --user enable --now pqpn.service
```
