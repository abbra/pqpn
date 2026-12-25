# Deploying a gateway

`pqpn server` is an unprivileged, asynchronous HTTPS/2 post-quantum VPN
gateway. It listens on TCP port `8444` by default (avoiding conflicts with
FreeIPA's `ipacta`/Dogtag on `8443`), and can also bind directly to TCP port
`443` via `CAP_NET_BIND_SERVICE` or sit behind an L7 reverse proxy.

## System service setup (`pqpn-server.service`)

When installed from the `pqpn-server` RPM, a dedicated `pqpn` system user,
`systemd` unit, and confined `pqpn_t` SELinux policy are pre-installed.

Bootstrap `/etc/pqpn` as root:

```sh
sudo pqpn init server --dir /etc/pqpn --hostname vpn.example.com --listen 0.0.0.0:8444
sudo pqpn server --config /etc/pqpn/server.toml --check
sudo systemctl enable --now pqpn-server.service
```

When targeting `/etc/pqpn`, `pqpn init server` automatically sets `pqpn:pqpn`
ownership on the generated keys, certificate, and `server.toml` so the
unprivileged service user can read them immediately.

The generated `server.toml` pushes `dns = ["1.1.1.1"]` to clients (override with
`--dns`, repeatable). That address is outside the pushed routes, so clients
query it directly over their own network, not through the tunnel. To keep DNS
inside the tunnel, point `dns` at a resolver in the tunnel subnet and route it.

To reload `authorized_peers` or rotated TLS certificates (`cert.pem` / `key.pem`)
without dropping active tunnels:

```sh
sudo systemctl reload pqpn-server.service
```

The gateway also polls `authorized_peers` and `tls_cert`/`tls_key` mtimes
automatically (and `pqpn doctor server` checks config, permissions, TUN, and
`ip_forward` readiness).

### Binding to port 443

`pqpn-server.service` grants `AmbientCapabilities=CAP_NET_BIND_SERVICE` and
the `pqpn_t` SELinux policy permits binding `http_port_t` (`443/tcp`) as well
as `pqpn_port_t` (`8444/tcp`). Simply change `listen = "0.0.0.0:443"` in
`/etc/pqpn/server.toml` and restart the service.

## Placing behind an HTTPS/2 reverse proxy or L7 load balancer

Because `pqpn` uses standard HTTP/2 (`POST /pqpn/v1/tunnel` and
`/pqpn/v1/kuipa/*`), you can front a fleet of gateways behind Nginx, HAProxy,
Envoy, or a CDN edge on TCP port `443`:

- **End-to-end security is preserved:** even if the edge terminates outer
  TLS 1.3, all VPN traffic inside `/pqpn/v1/tunnel` remains mutually
  authenticated and encrypted end-to-end with ML-DSA + dual ML-KEM +
  AES-256-GCM.
- **Required proxy settings:**
  - Enable HTTP/2 upstream (`proxy_http_version 2`, Nginx 1.29.4+, or an h2 backend).
  - Disable request and response buffering (`proxy_request_buffering off; proxy_buffering off;`).
  - Set long idle read/send timeouts (for example, `3600s`).
  - TLS-terminating proxies support allowlist and `client_ca` admission; kuipa
    needs TCP passthrough. See
    [Behind a fronting TLS proxy](../scenarios/fronting-proxy.md) for
    Nginx, HAProxy, Envoy and Caddy configurations.

## Protecting gateway keys with `kuipa`

On a FreeIPA-enrolled gateway host, you can seal `/etc/pqpn/identity.json`,
`kem.json`, and `key.pem` with `kuipa protect` and unseal them at service
start via `ExecStartPre` / `LoadCredential`, avoiding plaintext private keys
on disk.

## Scalability

One gateway serves many clients concurrently, and a client carries all its traffic
over one connection by default. Clients in `--netns`, `--tun` or NetworkManager
mode can open up to 16 (`shards`) to use more CPU cores. See
[Performance and tuning](../reference/performance.md) for settings and results.
