# Gateway API and management (`pqpn-mgmt/v1`)

This page documents the gateway's HTTP endpoints and the in-band
`pqpn-mgmt/v1` management and observability protocol. For `pqpn manage` CLI
flags, see [Commands](commands.md#pqpn-manage). For browser extension usage, see
[Browser integration](../client/browser.md).

## 1. HTTP endpoints

All HTTP endpoints are served on the gateway's TLS 1.3 HTTP/2 listener
(including RFC 8441 Extended `CONNECT` for `/pqpn/v1/ws`).

| Endpoint | Carrier / Auth | Purpose |
| --- | --- | --- |
| `POST /pqpn/v1/tunnel` | HTTP/2 (`application/octet-stream`) | Primary `pqpn/v1` binary tunnel (`u32be`-framed handshake and encrypted frames) |
| `CONNECT /pqpn/v1/ws` | HTTP/2 RFC 8441 (`:protocol = websocket`) | WebSocket carrier carrying the same `pqpn/v1` binary messages inside RFC 6455 frames |
| `GET /pqpn/v1/proxy/status` | HTTP/2 (`Authorization: Bearer` or `Basic`) | Browser-proxy status and identity probe |
| `CONNECT <host>:<port>` | HTTP/2 (`Proxy-Authorization: Basic` or `Bearer`) | Authenticated HTTPS/2 `CONNECT` proxy for browser traffic |
| `GET /pqpn/v1/ca.pem` | HTTP/2 (unauthenticated, public cert) | Returns the gateway's PEM certificate when `join_dir` is enabled; used with `ca_sha256` pinned invites |
| `POST /pqpn/v1/join` | HTTP/2 (UTF-8 `token\npeer_id`) | Optional one-time invite redemption (`204 No Content` when `join_dir` is configured) |
| `/pqpn/v1/kuipa/{server}/...` | HTTP/2 | Optional pre-authentication `kuipa` relay (`GET /pqpn/v1/kuipa/servers`, `GET .../adv`, `POST .../rec/{kid}`, `POST .../join/{kid}`) |

### Browser proxy endpoints

When `browser_proxy_tokens` or `browser_proxy_tokens_file` is configured:

- **`GET /pqpn/v1/proxy/status`**: Requires `Authorization: Bearer <token>` or
  `Basic` credentials. On success it returns `200 OK` (`Content-Type: application/json`,
  `Cache-Control: no-store`):
  ```json
  {
    "status": "ok",
    "gateway_peer_id": "<64-hex-char-peer-id>",
    "tls_cert_sha256": "<64-hex-char-sha256-or-null>",
    "proxy_protocol": false
  }
  ```
  Missing or invalid credentials return `401 Unauthorized` with
  `WWW-Authenticate: Bearer realm="PQPN"`.
- **`CONNECT <host>:<port>`**: Requires `Proxy-Authorization: Basic` or
  `Bearer`. The gateway enforces its global egress ACLs before dialing,
  caps concurrent streams (default `256`), and returns `407` on auth failure,
  `400` on missing/invalid authority port, or `503` when the stream cap is
  reached.
- **Token hashing**: Tokens are hashed with domain-separated SHA-256
  (`SHA-256("pqpn-browser-proxy/v1" || token)`). Configuration files and CLI
  flags accept either raw tokens or pre-hashed `sha256:<64-hex-chars>` entries.

## 2. In-band management protocol (`pqpn-mgmt/v1`)

### Transport and authorization

An authenticated `pqpn/v1` client (over either `/pqpn/v1/tunnel` or
`/pqpn/v1/ws`) opens a virtual `TcpOpen` stream targeting `@pqpn-mgmt` (port `0`
or ignored).

Access is **fail-closed** and determined by the client's authenticated ML-DSA
`PeerId`:

- **`admin` role** (`admin_peers` in `server.toml`, `--admin-peer`, or
  CLI-only `--allow-any-admin` for lab/demo use): full read/write
  administration. Automatically includes all read-only `observer` methods.
- **`observer` role** (`observer_peers` in `server.toml`, `--observer-peer`, or
  CLI-only `--allow-any-observer` for lab/demo use): read-only observability
  only.
- **`member` role** (`member_peers` in `server.toml` or `--member-peer`): may
  only call `invites.create`, with a TTL of at most 24 hours, so an authorized
  user can connect another device (`pqpn mgmt invites create`). Members cannot
  list or revoke invites or see anything else.
- **Unauthorized peers**: If the peer is in neither set, the gateway closes the
  `@pqpn-mgmt` stream immediately.

### Wire framing

Over the `@pqpn-mgmt` stream, the client and gateway exchange newline-delimited
JSON (`\n` or `\r\n`). The maximum request line length is `16384` bytes
(16 KiB).

- **Request**:
  ```json
  {"id": 1, "method": "<name>", "params": {"key": "value"}}
  ```
  `id` is an unsigned integer (defaults to `0` if omitted). `params` is
  optional; all parameter values must be JSON strings or unsigned integers.
- **Success response**:
  ```json
  {"id": 1, "ok": true, "result": <json>}
  ```
- **Error response**:
  ```json
  {"id": 1, "ok": false, "error": "<message>"}
  ```

### Observer methods (read-only)

Available to both `observer` and `admin` roles:

| Method | Params | `result` fields |
| --- | --- | --- |
| `gateway.info` | none | `peer_id`, `role` (`"observer"` or `"admin"`), `version`, `uptime_secs`, `mtu`, `subnet`, `ipv6_subnet` (string or `null`), `pushed_routes` (string array), `dns_servers` (string array), `dead_peer_timeout_secs`, `proxy_protocol`, `proxy_protocol_from` (string array), `browser_proxy_enabled`, `kuipa_relay_enabled`, `join_enabled`, `active_sessions` |
| `sessions.list` | none | Array of `{session_id, peer_id, label (optional), assigned_ipv4, assigned_ipv6, epoch, connected_secs}` |
| `peers.list` | none | `{mode ("allow_any" \| "static" \| "dynamic"), peers, unverifiable_peers, peer_routes, peer_labels}` |
| `router.status` | none | `{subnet, ipv6_subnet, active_leases, pushed_routes}` |
| `browser_tokens.list` | none | `{enabled, count, digests}` (64-hex SHA-256 digests) |
| `gateway.stats` | none | `{uptime_secs, active_sessions, active_tcp_streams, active_leases, pool_capacity, rx_bytes, tx_bytes, rx_packets, tx_packets, dropped_packets, handshakes_ok, handshakes_failed, rekeys}` |
| `invites.list` | none | `{enabled, count, invites}`; each invite is `{hash, expiry_unix, expires_in_secs, label, created_by}`; `created_by` is the minting caller's peer ID, or `null` for invites made locally with `pqpn invite` (`enabled` is `false` without `join_dir`) |

### Admin methods (mutating)

Require the `admin` role; calling them with an `observer` role returns
`{"id": ..., "ok": false, "error": "forbidden: admin role required"}`.

| Method | Params | Behavior & `result` fields |
| --- | --- | --- |
| `sessions.kick` | `session_id` (32-hex) or `peer_id` (64-hex) | Disconnects matching active session(s); returns `{kicked}` |
| `peers.add` | `peer_id` (64-hex) | Adds peer to the dynamic allowlist (`allow_peers_file` mode); returns `{added, peer_id}` |
| `peers.remove` | `peer_id` (64-hex) | Removes peer from the dynamic allowlist; returns `{removed, peer_id}` |
| `browser_tokens.create` | none | Requires browser proxy enabled; generates a 32-byte random token and returns `{token, digest}` (raw token is shown only once) |
| `browser_tokens.revoke` | `digest` (64-hex SHA-256) | Requires browser proxy enabled; revokes the token by digest and returns `{revoked, digest}` |
| `invites.create` | `label` (optional, default `device`), `ttl_secs` (optional, `1`–`2592000`, default `3600`) | Requires `join_dir`; mints a one-time invite and returns `{token, hash, expiry_unix, label}` (raw token is shown only once) |
| `invites.revoke` | `hash` (64-hex SHA-256, optional `sha256:` prefix) | Requires `join_dir`; returns `{revoked, hash}` |

## 3. Managing a gateway with `pqpn manage`

Configure `observer_peers` and/or `admin_peers` in `server.toml`:

```toml
observer_peers = [
    "<64-hex-char-monitoring-peer-id>",
]
admin_peers = [
    "<64-hex-char-admin-peer-id>",
]
```

Then run `pqpn manage` using a client profile (`~/.config/pqpn/client.toml` or
`-p <profile>`):

```sh
# Read-only observability (observer or admin)
pqpn manage info
pqpn manage sessions list
pqpn manage peers list
pqpn manage --json router
pqpn manage tokens list
pqpn manage stats
pqpn manage invites list

# Live administration (admin only)
pqpn manage sessions kick --peer-id <64-hex-char-peer-id>
pqpn manage peers add <64-hex-char-peer-id>
pqpn manage tokens create
pqpn manage tokens revoke <64-hex-char-digest>
pqpn manage invites create --name alice-phone --ttl 15
pqpn manage invites revoke <64-hex-char-hash>

# Raw RPC call
pqpn manage raw gateway.info
```
