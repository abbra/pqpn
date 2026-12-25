# Behind a fronting TLS proxy

Many sites already own port 443 on a shared edge: Nginx, Apache, HAProxy,
Envoy or Caddy terminate TLS for several services, and the PQPN gateway has to
sit behind that. Layer-3 routing (`--tun`, `--netns`, Android, NetworkManager)
makes this stricter than ordinary web proxying, because the tunnel is not a
request/response exchange. Files are in `contrib/examples/fronting-proxy/`,
or in `/usr/share/doc/pqpn-doc/examples/fronting-proxy/` with the `pqpn-doc` package.

```mermaid
flowchart LR
    C["pqpn clients"] -->|"TCP 443<br/>TLS 1.3 + h2"| P["fronting proxy"]
    W["web browsers"] -->|"TCP 443"| P
    P -->|"L4 passthrough or<br/>L7 re-encrypted h2"| G["pqpn-server<br/>:8444"]
    P --> S["ordinary web site"]
```

## What the gateway requires of a proxy

These are requirements, not recommendations:

| Gateway behavior | What the proxy must do |
|---|---|
| The gateway only offers ALPN `h2` and answers `POST /pqpn/v1/tunnel` as one endless, full-duplex HTTP/2 stream. | Speak **HTTP/2 to the gateway** (not HTTP/1.1), over TLS. **Never buffer** the request or response body, and set idle/read/write timeouts to hours. |
| Extra `shards` connections join their primary's session in one gateway's memory. | With several gateways, pin a client address to one node (`hash $remote_addr consistent`, `balance source`, `RING_HASH`). |
| A connection with no stream for 30 s is closed by the gateway. | Nothing: clients open a stream immediately. Do not add health checks that open and idle on the TLS port; use TCP checks. |
| `client_ca` admission verifies the client's ML-DSA certificate chain sent *inside* the tunnel handshake, not in the outer TLS. | Nothing: it works behind L4 and L7 alike. |
| kuipa unlock and enrollment bind to the HTTPS/2 **connection** that carried them, and the `/pqpn/v1/tunnel` stream must arrive on that same connection. | Use **L4 passthrough**. L7 proxies pool upstream connections and give no such guarantee. |
| The client address (logs, kuipa rate limiter) is the socket peer. | L4: `proxy_protocol_from = ["<proxy address>/32"]` and a PROXY header from the proxy. L7: `forwarded_from` (see below), or a Unix socket, and the proxy sets `X-Forwarded-For` to the peer address, overwriting any incoming value. |
| Browser-extension traffic uses HTTP/2 `CONNECT` and RFC 8441 Extended `CONNECT` (`/pqpn/v1/ws`). | These are not ordinary requests; most proxies cannot forward them. Use **L4 passthrough** if browsers connect to this gateway. |

Choose from that:

| Admission | Browser extension | Pick |
|---|---|---|
| `authorized_peers` allowlist only, L3 clients only | no | **L4 or L7**, whichever your edge already is |
| `client_ca` | no | **L4 or L7** |
| kuipa seals, kuipa enrollment | any | **L4 only** |
| anything | yes | **L4 only** |

An allowlisted peer is authenticated by the ML-DSA handshake *inside* the
tunnel, so a TLS-terminating proxy does not weaken it: it sees only ciphertext
frames (see [deploy](../gateway/deploy.md#placing-behind-an-https2-reverse-proxy-or-l7-load-balancer)).
Terminating the outer TLS does mean the proxy, not the gateway, picks the outer
TLS key exchange: configure a hybrid group (X25519MLKEM768, OpenSSL 3.5 or
newer) there too, or the *outer* layer is no longer post-quantum even though the
inner session still is.

## Gateway configuration

L7, gateway on loopback (the proxy is the only way in):

```toml
{{#include ../../../contrib/examples/fronting-proxy/gateway/server.toml}}
```

L4, gateway on a private address that only the proxy reaches:

```toml
{{#include ../../../contrib/examples/fronting-proxy/gateway/server-l4.toml}}
```

`proxy_protocol_from` trusts by source address, so it is only as strong as who
can open a connection from that address. Do not trust `127.0.0.1/32` on a
multi-user host: any local process could then forge the client address. Give the
proxy its own address (a second loopback address such as `127.0.0.2`, or a
private interface), bind `listen` to the gateway's own address, and trust only
the proxy's.

Clients keep pinning `server_peer_id` and, with an L7 proxy, validate the
**proxy's** certificate: set `server`/`sni` to the public name, and `ca_cert`
only if that certificate is not from a CA in the system store.

## Layer 4 (TLS passthrough)

### Nginx

`ngx_stream_ssl_preread` routes on SNI without terminating, so the same port
can also serve a web site. Any nginx with the stream module works.

```nginx
{{#include ../../../contrib/examples/fronting-proxy/proxy/nginx-l4.conf}}
```

### HAProxy

```cfg
{{#include ../../../contrib/examples/fronting-proxy/proxy/haproxy-l4.cfg}}
```

### Envoy

`tls_inspector` plus a `server_names` match routes on SNI and `tcp_proxy`
forwards the bytes. `RING_HASH` with a `source_ip` hash policy keeps a client
on one gateway; the upstream transport socket adds the PROXY v2 header.

```yaml
{{#include ../../../contrib/examples/fronting-proxy/proxy/envoy-l4.yaml}}
```

### Apache, Caddy

Apache httpd cannot pass TLS through (`mod_proxy_connect` is a forward-proxy
feature, not SNI routing); Caddy needs the third-party `caddy-l4` plugin, which this page does not
cover. If the edge is one of these and you need L4, put Nginx or HAProxy on 443 and forward your web site to
Apache/Caddy on another port, as in the SNI example above.

## Layer 7 (TLS-terminating)

Every example does the same four things: terminates TLS 1.3 with a hybrid
group; proxies only `/pqpn/v1/` and answers 404 to everything else; speaks h2 to
the gateway and **verifies the gateway certificate** (even on loopback); and
disables buffering with hour-long timeouts. Allowlist admission only.

### Nginx (1.29.4 or newer)

Earlier releases cannot speak HTTP/2 upstream (`proxy_pass` is HTTP/1.x), and
the gateway rejects HTTP/1.1. `grpc_pass` works for the tunnel `POST` (see the
Unix-socket variant below) but cannot carry the WebSocket carrier, which needs
HTTP/2 Extended CONNECT.

```nginx
{{#include ../../../contrib/examples/fronting-proxy/proxy/nginx-l7.conf}}
```

#### Client address behind L7

Set `forwarded_from = ["<proxy address>/32"]` (or `--forwarded-from`) and the
gateway takes the last `X-Forwarded-For` entry from connections of those
sources as the client address, for logs (`client_ip` on "client authenticated")
and the kuipa rate limiter. A Unix-socket listener always trusts the header.
The proxy must **overwrite** the header (`proxy_set_header X-Forwarded-For
$remote_addr;`; every L7 example sets it), never append. The address is
advisory: it is not an admission input, and `allow_cidrs` is a destination
filter.

#### Over a Unix socket

Set `listen = "unix:/run/pqpn/gateway.sock"` and the gateway serves cleartext
HTTP/2 on that socket (mode `0660`, no TLS, no PROXY header) instead of a TCP
port. Access control is the filesystem: put the socket in a directory owned by
the proxy's group and closed to everyone else, and only the proxy can connect.
That removes the forgeable loopback source address and the second TLS hop.
Without `X-Forwarded-For` peers appear as `127.0.0.1`; use it with allowlist admission,
as for any L7 proxy. This variant uses `grpc_pass`, so it works on nginx 1.13.10
and later:

```nginx
{{#include ../../../contrib/examples/fronting-proxy/proxy/nginx-l7-unix.conf}}
```

This initial Nginx implementation does not multiplex requests onto an upstream
connection; each tunnel (and each shard) takes its own, which is the behavior
the gateway wants.

### Apache httpd

Not usable at layer 7. `mod_proxy_http2` (httpd 2.4.72) does not stream a
bidirectional HTTP/2 `POST`: it holds the response headers until the request
body ends, while the client waits for them before it sends the handshake, so
the stream stalls and the gateway resets it (the client sees `gateway rejected
tunnel HTTP/2 stream`). Keep Apache on its own port and put Nginx, HAProxy,
Envoy or Caddy on 443, as in the SNI example above. The gateway's WebSocket
carrier (`/pqpn/v1/ws`) does not help: it needs HTTP/2 Extended CONNECT, which
Apache's `mod_proxy_wstunnel` (HTTP/1.1 Upgrade only) cannot speak, and the CLI
client does not use it.

### HAProxy

```cfg
{{#include ../../../contrib/examples/fronting-proxy/proxy/haproxy-l7.cfg}}
```

### Envoy

```yaml
{{#include ../../../contrib/examples/fronting-proxy/proxy/envoy.yaml}}
```

### Caddy

```caddyfile
{{#include ../../../contrib/examples/fronting-proxy/proxy/Caddyfile}}
```

## Cloud and platform front ends

These are not covered by the podman tests; treat them as starting points.

- **AWS Network Load Balancer:** a TCP listener on 443 passes TLS through. Turn
  on `proxy_protocol_v2.enabled` on the target group and set
  `proxy_protocol_from` to the NLB's subnet CIDRs (the header carries the real
  client; the socket peer is the NLB). Check the NLB's TCP idle timeout (350 s)
  against the tunnel's keepalive interval.
- **Application load balancers and CDNs:** layer 7 only, and most buffer or
  re-frame request bodies, so the full-duplex `POST` stalls. Use a layer-4
  service instead; if you must, run the L7 checks in "Checking it" first.
- **Kubernetes:** an HTTP ingress controller is the L7 case and usually cannot
  speak HTTP/2 to a backend. Expose the gateway with a `Service` of type
  `LoadBalancer` (TCP passthrough), or a Gateway API `TLSRoute` in passthrough
  mode, and trust the load balancer's address in `proxy_protocol_from` if it
  sends PROXY.
- **SELinux:** a confined Nginx or HAProxy may not connect to the gateway port.
  Either label the port (`semanage port -a -t http_port_t -p tcp 8444`) or set
  the boolean: `setsebool -P httpd_can_network_connect 1` for Nginx and
  Apache, `setsebool -P haproxy_connect_any 1` for HAProxy.

## Checking it

```sh
pqpn server --config /etc/pqpn/server.toml --check
curl -sS --http2 -o /dev/null -w '%{http_version} %{http_code}\n' \
     https://vpn.example.com/pqpn/v1/proxy/status     # prints "2 <status>": h2 reached the gateway
pqpn connect work --check
pqpn connect work --netns -- ip -4 addr show pqpn0
```

`pqpn doctor client` opens the outer TLS + HTTP/2 connection through the proxy and reports ALPN, h2 and certificate failures.

A tunnel that connects but stalls after a minute or two, or never moves data
until it is closed, means the proxy is buffering or has an idle timeout: look at
the first lines of each example. A `502` on the first request usually means the
proxy spoke HTTP/1.1 to the gateway, or did not trust its certificate.

## Limits

- **Tested** by an [automated test](../development/ci.md#unit-and-integration-tests): each example
  runs in podman (Nginx 1.31 mainline, HAProxy, Envoy 1.34, Caddy) in front of a
  real `pqpn server`, with an L3 handshake, a 20 MiB download and upload, and for
  L7 a check that only `/pqpn/v1/` is proxied and the outer TLS negotiates
  X25519MLKEM768. Apache fails (see above); the rest pass.
- `client_ca` admission works behind L7 (also
  tested, including that the same key without a certificate is refused). kuipa seals and enrollment still need L4.
- Behind an L7 proxy the gateway logs the proxy's address unless you set
  `forwarded_from` (below).
