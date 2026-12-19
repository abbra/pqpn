# Browser integration

PQPN meets browsers at two layers:

- **Self-contained browser extension** (`browser/`) — connects directly to a
  PQPN Gateway over **HTTPS/2 (`CONNECT`)** using a bearer token, with no local
  `pqpn connect` process required. See `browser/README.md`.
- **`pqpn-browser` crate** (`crates/pqpn-browser`) — a protected-context TCP
  stream adapter for embedding PQPN into a Chromium-based browser engine. It
  verifies the destination address space and drives a fail-closed stream
  lifecycle before any data flows.

This page documents both layers: the self-contained extension and how it pairs
with the gateway's `CONNECT` proxy, and the adapter crate and how it maps onto
Chromium's network stack (`ConnectJobFactory` and `HttpStreamPool`).

## Browser extension

The extension (`browser/`) is a self-contained browser client for PQPN. It
points the browser's proxy API directly at a PQPN Gateway's authenticated
**HTTPS/2 `CONNECT`** endpoint (`BrowserProxyConfig` in
`crates/pqpn-transport/src/browser_proxy.rs`), while modern Chrome and Firefox
negotiate post-quantum **TLS 1.3 (`X25519MLKEM768`)** with the OpenSSL-backed
gateway.

### Architecture

```mermaid
flowchart LR
    subgraph Browser["Browser (Chrome MV3 / Firefox)"]
        Popup["Popup<br/>connect · disconnect · status"]
        Options["Options<br/>gateway profiles"]
        SW["Background worker<br/>background.js"]
        DNR["declarativeNetRequest<br/>HTTPS-only upgrade"]
        Store[("storage.local<br/>profiles + tokens")]
    end
    Popup -->|"runtime.sendMessage"| SW
    Options -->|"store.js"| Store
    SW -->|"proxy.settings / proxy.onRequest"| ProxyAPI["Browser proxy API"]
    SW -->|"onAuthRequired / proxyAuthorizationHeader"| ProxyAPI
    SW -->|"updateDynamicRules"| DNR
    SW -->|"GET /pqpn/v1/proxy/status"| GW["PQPN Gateway<br/>(TLS 1.3 X25519MLKEM768 + H2)"]
    ProxyAPI -->|"HTTPS/2 CONNECT"| GW
    GW -->|"DestinationAcl"| Net["Destinations"]
```

### Gateway configuration and CDN protection

Generate a bearer token and its `sha256:` digest with:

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

- **Browser-trusted TLS certificate:** The gateway must use a TLS certificate
  trusted by the browser (WebPKI or enterprise CA).
- **L4 passthrough (preventing CDN inspection):** Browser `proxy` APIs only
  support single-hop standard proxies, so an L7 TLS-terminating CDN in front
  of the gateway would see `CONNECT` targets and `Proxy-Authorization` headers.
  Deploy any front-end load balancer in **L4 TCP/SNI passthrough** mode (with
  `proxy_protocol = true` on the gateway if client IPs are needed) so TLS
  terminates directly on the PQPN Gateway.
- **Firefox leaf-cert verification:** On Firefox, the extension inspects the
  gateway's TLS leaf certificate via `webRequest.getSecurityInfo()` during
  status probes and fails closed if it mismatches a pinned fingerprint or the
  gateway's advertised `tls_cert_sha256`.
- **HTTPS-only enforcement:** When enabled per profile, `declarativeNetRequest`
  upgrades `http://` requests to `https://` before they leave the browser.

### Connect flow

```mermaid
sequenceDiagram
    participant U as User
    participant P as Popup
    participant B as Background worker
    participant A as Proxy API
    participant G as PQPN Gateway

    U->>P: Click Connect
    P->>B: {type: "connect", profileId}
    B->>B: Validate host, port, token, optional cert SHA-256
    B->>B: saveSession(wanted, profileId) + syncHttpsOnlyRule
    B->>A: Configure HTTPS proxy (bypassing gateway probe)
    B->>G: GET /pqpn/v1/proxy/status (Authorization: Bearer)
    G-->>B: 200 OK {status, gateway_peer_id, tls_cert_sha256}
    B->>B: Verify cert SHA-256 (Firefox), state = connected
    B-->>P: {ok, state, profile, gatewayPeerId}
    loop every 1 s while connected
        B->>G: GET /pqpn/v1/proxy/status
    end
```

Disconnect clears the session, removes the `declarativeNetRequest` rule, and
clears the proxy setting.

### Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Disconnected
    Disconnected --> Connecting: connect
    Connecting --> Connected: status probe returns 200 OK
    Connecting --> Failed: probe fails or token/cert rejected
    Connected --> Failed: probe fails (outage)
    Failed --> Connected: probe succeeds (retry)
    Connected --> Disconnected: disconnect
    Failed --> Disconnected: disconnect
```

| State | Meaning |
| --- | --- |
| `disconnected` | No proxy set; session not wanted. |
| `connecting` | Proxy applied; waiting for the first successful status probe. |
| `connected` | Gateway reachable and token accepted; polling every second. |
| `failed` | Probe, auth, cert-pin, or proxy-setting error; retries with `min(2^attempt, 30)` s backoff, reset on success. |

The session is persisted before the proxy is applied, so a service-worker
restart (MV3 workers can be killed while idle) rebuilds state from storage and
resumes polling if a connection was wanted. On Firefox, connection state and
proxy routing are keyed by `cookieStoreId` (`pqpn-sessions`), allowing
different container tabs to connect to different gateway profiles
simultaneously and opening native app tabs in the active container.

### Files

| File | Role |
| --- | --- |
| `manifest.json` | Chrome MV3 base (`proxy`, `webRequestAuthProvider`, `declarativeNetRequest`) |
| `manifest.firefox.json` | Firefox overlay (gecko id, `background.scripts`, Firefox permissions) |
| `background.js` | Proxy config, auth handler, cert check, DNR HTTPS-only, status poll |
| `lib/features.js` | Feature flags for optional native apps (generated by `build.sh --apps`) |
| `lib/store.js` | Local-only profile storage (`storage.local`) |
| `lib/pqpn-proto.js` | JS `pqpn/v1` handshake, AEAD framing, and rekey using `webpqc` |
| `lib/pqpn-ws.js` | WebSocket carrier (`/pqpn/v1/ws`) and virtual `TcpOpen` stream muxer |
| `lib/freeipa.js` | FreeIPA JSON-RPC client (`/ipa/session/*`) (optional: `ipa`) |
| `lib/ldap.js` | Pure-JS ASN.1 BER + LDAPv3 client over `pqpn/v1` `TcpOpen` (optional: `ldap`) |
| `lib/ssh-client.js` | Pure-JS WebCrypto SSH2 client (`mlkem768x25519-sha256`, `curve25519-sha256`, `publickey`, `aes256-gcm@openssh.com`) (optional: `ssh`) |
| `lib/mgmt.js` | NDJSON `pqpn-mgmt/v1` RPC client for `@pqpn-mgmt` (optional: `mgmt`) |
| `ipa/` | Extension-native FreeIPA Management Console (optional: `ipa`) |
| `ldap/` | Extension-native FreeIPA LDAPv3 Directory Browser (optional: `ldap`) |
| `ssh/` | Extension-native `xterm.js` SSH Terminal (optional: `ssh`) |
| `mgmt/` | Extension-native Gateway Management & Observability console (optional: `mgmt`) |
| `popup/` | Connect/disconnect/status UI |
| `options/` | Gateway profile editor |
| `build.sh` | Stage Firefox or Chrome build with `--apps all\|none\|ipa,ldap,ssh,mgmt` |
| `demo.sh` | Spin up a local demo gateway with Demo CA, admin/normal profiles, and Firefox launcher |

### Extension-native FreeIPA console & RFC 8441 WebSocket carrier

- **FreeIPA Management Console (`browser/ipa/`):** An extension-owned tab
  providing cluster overview (`ping`, `server_find`, `topologysegment_find`,
  `ca_find`), user lifecycle (`user_find`/`user_add`/`user_enable`/`user_disable`),
  host enrollment (`host_find`/`host_add` with random OTP/`host_del`),
  groups/HBAC/DNS views, and a raw JSON-RPC console. `background.js` installs a
  scoped `declarativeNetRequest` `Referer` rule for the configured FreeIPA
  origin so `/ipa/session/*` CSRF checks pass cleanly.
- **RFC 8441 WebSocket carrier (`WS_TUNNEL_PATH = "/pqpn/v1/ws"`):** Alongside
  `POST /pqpn/v1/tunnel`, `Gateway` also accepts RFC 8441 Extended `CONNECT`
  (`:protocol = websocket`) on `/pqpn/v1/ws` and runs the same `pqpn/v1`
  handshake and multiplexed frames inside RFC 6455 binary frames.
- **Gateway Management Protocol (`pqpn-mgmt/v1` over `@pqpn-mgmt`):**
  Authenticated `pqpn/v1` peers can open a `TcpOpen` stream to the reserved
  target `@pqpn-mgmt` (port `0`) to exchange newline-delimited JSON RPC frames.
  Access is gated by the client's ML-DSA-65 `PeerId`: `observer_peers` (or
  `--observer-peer` / `--allow-any-observer`) grants read-only observability
  (`gateway.info`, `sessions.list`, `peers.list`, `router.status`,
  `browser_tokens.list`), while `admin_peers` (or `--admin-peer` /
  `--allow-any-admin`) grants both observability and live mutations
  (`sessions.kick`, `peers.add`, `peers.remove`, `browser_tokens.create`,
  `browser_tokens.revoke`).

## The `pqpn-browser` adapter

The crate is generic over a `StreamBackend`, so the protected-context logic
(address-space verification + lifecycle) is unit-testable without a live
tunnel. `TunnelMuxBackend` is the real backend backed by a `TunnelMux`.

| Type | Role |
| --- | --- |
| `BrowserAdapter<B>` | Opens protected-context streams; holds the backend and an `AddressSpaceVerifier`. |
| `BrowserStream<S, B>` | One multiplexed TCP stream, typed by lifecycle state `S`. |
| `AddressSpaceVerifier` | Fail-closed destination address-space verification. |
| `StreamBackend` | Trait a backend implements: `open`, `send`, `close`. |
| `ConfirmedDestination` | The gateway-confirmed destination (actual IP + port). |

### Fail-closed lifecycle

A stream only carries data once its destination is confirmed, and a closed
stream rejects further I/O.

| State | Entered by | What it allows |
| --- | --- | --- |
| `Idle` | `BrowserStream::idle` | Request the dial (`begin_connect`). |
| `Connecting` | `begin_connect` | Record the confirmed destination (`confirm`). |
| `Open` | `confirm` | `read`, `write`, `close`. |
| `Closed` | `close` | Terminal; `is_closed` only. |

### Address-space verification

`AddressSpaceVerifier` fails closed: anything not explicitly allowed is
blocked. Browser-egress rules are enforced on top of a `DestinationAcl`:

- **Loopback** (`127.0.0.0/8`, `::1`) → `BlockReason::Loopback`.
- **Link-local / cloud metadata** (`169.254.0.0/16`, `fe80::/10`) →
  `BlockReason::LinkLocal`. The IPv4 range covers the EC2 metadata endpoint.
- **Unspecified** (`0.0.0.0`, `::`) → `BlockReason::Unspecified`.
- Anything the underlying ACL denies → `BlockReason::AclDenied`.

IPv4-mapped IPv6 literals (`::ffff:a.b.c.d`) are canonicalized onto IPv4 so
IPv4 rules cannot be bypassed via mapped addresses.

Use `AddressSpaceVerifier::secure_default()` for the secure default ACL, or
`AddressSpaceVerifier::with_acl(acl)` to layer a caller-supplied
`DestinationAcl` (browser-egress rules still apply).

## Chromium integration path

A Chromium-based engine embeds PQPN by routing its socket-dial and stream
management through the adapter. The two integration points are
`ConnectJobFactory` and `HttpStreamPool`.

### `ConnectJobFactory`

`ConnectJobFactory` is Chromium's entry point for establishing socket
connections: it creates `ConnectJob` objects (with HTTP-proxy and SOCKS
sub-factories) that perform the actual dial. A PQPN integration customizes
this path so the dial goes through the PQPN tunnel instead of a direct socket.

The connect job calls `BrowserAdapter::open_stream(host, port)`, which:

1. **Verifies the destination address space** (fail closed) via the
   `AddressSpaceVerifier`, so loopback, link-local, and unspecified targets are
   rejected before the dial is attempted.
2. **Opens the stream over the tunnel**, returning a `BrowserStream<Open, B>`.
3. **Records the gateway-confirmed destination** — the *actual* connected
   IP and port, not just the requested `host:port`.

Because the adapter records the real peer, Chromium's local-network and
address-space checks run against the destination the gateway really dialed.
This is the "Chromium-first" property of the crate: the confirmed IP/port is
first-class so the engine's checks see the true peer.

### `HttpStreamPool`

`HttpStreamPool` manages in-flight HTTP stream requests and maintains idle
stream sockets, grouping streams by origin and capping the number of open
streams. Each pooled stream maps to a `BrowserStream<Open, B>`:

| Pool action | Adapter call |
| --- | --- |
| Create a stream to an origin | `BrowserAdapter::open_stream(host, port)` |
| Per-stream I/O | `BrowserStream::read` / `BrowserStream::write` |
| Stream teardown | `BrowserStream::close` |

The fail-closed lifecycle guarantees a pooled stream only carries data once
its destination is confirmed, and a closed stream rejects further I/O.

## Example

```rust
use pqpn_browser::{BrowserAdapter, TunnelMuxBackend};
use pqpn_transport::TunnelMux;

# async fn example(mux: TunnelMux) -> pqpn_browser::Result<()> {
let adapter = BrowserAdapter::new(TunnelMuxBackend::new(mux));

// Verify the destination address space, then open a protected-context stream.
let mut stream = adapter.open_stream("example.com", 443).await?;

// The stream is already in the Open state: destination confirmed.
let destination = stream.destination().expect("destination confirmed");
println!("connected to {}", destination.to_string_addr());

stream.write(b"GET / HTTP/1.1\r\n\r\n".to_vec()).await?;
while let Some(chunk) = stream.read().await {
    // handle payload chunk
}
# Ok(())
# }
```

`open_stream` returns a stream already driven to `Open`, so callers get the
verified destination and a ready I/O handle in one call. Use the lower-level
`BrowserStream::idle` → `begin_connect` → `confirm` sequence when you need to
drive the lifecycle yourself (for example, to confirm a destination resolved
elsewhere).
