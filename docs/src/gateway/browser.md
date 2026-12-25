# Browser access

The [browser extension](../client/browser.md) uses an HTTPS proxy built into the
gateway. It is off until you configure an access token.

## Requirements

- **Browser-trusted TLS certificate:** The gateway must use a TLS certificate
  trusted by the browser (WebPKI or enterprise CA).
- **L4 passthrough (preventing CDN inspection):** Browser `proxy` APIs only
  support single-hop standard proxies, so an L7 TLS-terminating CDN in front
  of the gateway would see `CONNECT` targets and `Proxy-Authorization` headers.
  Deploy any front-end load balancer in **L4 TCP/SNI passthrough** mode (with
  `proxy_protocol = true` on the gateway if client IPs are needed) so TLS
  terminates directly on the PQPN Gateway.

## Enable the proxy

Generate a bearer token and its `sha256:` digest for the HTTPS/2 `CONNECT`
proxy:

```sh
pqpn browser-token
```

Configure the gateway in `server.toml` (or via `--browser-proxy-token` /
`--browser-proxy-tokens-file`):

```toml
browser_proxy_tokens = ["sha256:<digest>"]
# Or a file reloaded on SIGHUP / mtime change:
# browser_proxy_tokens_file = "/etc/pqpn/browser-tokens"
```

If the gateway has [access rules](../reference/configuration.md#access-rules-by-group), a
token without groups gets `access.default`, which is normally to reach nothing. Put it into
groups:

```toml
browser_proxy_tokens = ["sha256:<digest> groups=web"]
```

Lines of the tokens file take `groups=` too, and so does
`pqpn manage tokens create --group web`, until the gateway restarts.

## Invite a browser

With `join_dir` and the browser proxy enabled, users can join without being
handed a reusable token:

```sh
pqpn invite --browser --server vpn.example.com:8444 --name laptop
```

Send the invite privately. The user pastes it into **Options → Join with a
browser invite**. It works once and expires after 60 minutes (`--ttl` changes
this). The extension creates the access token itself, and the gateway stores only
its digest, in `join_dir/browser-tokens`. Do not edit that file: to put the token into access
groups, add `sha256:<digest> groups=web` to `browser_proxy_tokens_file`. If joining fails after the invite was
used, issue a new one. A browser invite cannot install a CA, so the browser must
already trust the gateway's certificate.

## Allow the built-in tools

If you use the built-in **LDAP**, **SSH**, or **Gateway Management**
apps (`/pqpn/v1/ws`), the extension generates an **ML-DSA-65 identity** per
profile (displayed in **Options** and in the **Gateway Management** header
bar). Authorize that `PeerId` on the gateway:

- Add it to `authorized_peers` (or `allow_peers`) so `/pqpn/v1/ws` admits the
  `pqpn/v1` handshake.
- Add it to `observer_peers` or `admin_peers` if the profile should access
  `@pqpn-mgmt` (see [Gateway API and management](../reference/gateway-api.md)).
- If LDAP or SSH targets internal/private RFC 1918 addresses, add those
  destinations to `allow_cidrs` in `server.toml` so the gateway permits
  them.
