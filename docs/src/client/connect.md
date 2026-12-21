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
