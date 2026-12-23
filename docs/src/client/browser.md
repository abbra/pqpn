# Browser integration

PQPN meets browsers at two layers:

- **Self-contained browser extension** (`browser/`) — connects directly to a
  PQPN Gateway with no local `pqpn connect` process required, combining an
  authenticated **HTTPS/2 (`CONNECT`)** proxy for web traffic with an
  in-browser **`pqpn/v1` WebSocket client** (`/pqpn/v1/ws`) for
  extension-native admin and infrastructure apps. See
  [browser/README.md](../../../browser/README.md).
- **`pqpn-browser` crate** (`crates/pqpn-browser`) — a protected-context TCP
  stream adapter for embedding PQPN into a Chromium-based browser engine. It
  verifies the destination address space and drives a fail-closed stream
  lifecycle before any data flows.

This page documents both layers: the self-contained extension and its
extension-native apps, and the `pqpn-browser` adapter crate.

## Browser extension

The extension (`browser/`) runs in Chrome MV3 and Firefox without any native
messaging helper or local daemon. Modern Chrome and Firefox negotiate
post-quantum **TLS 1.3 (`X25519MLKEM768`)** with OpenSSL 3.5+/4.0 gateways out
of the box, while extension-native apps that need raw TCP streams or
gateway-level administration run full **post-quantum `pqpn/v1` (ML-KEM-768 +
ML-DSA-65 + AES-256-GCM)** inside an RFC 8441 WebSocket-over-HTTP/2 carrier.

### Two-plane architecture

```mermaid
flowchart LR
    subgraph Browser["Browser (Chrome MV3 / Firefox)"]
        Popup["Popup &amp; Options<br/>profiles · container sessions"]
        SW["Background worker<br/>background.js"]
        DNR["declarativeNetRequest<br/>HTTPS-only + FreeIPA Referer"]
        IPA["FreeIPA Console<br/>ipa/"]
        Apps["Native TCP/RPC Apps<br/>ldap/ · ssh/ · mgmt/"]
        PQ["pqpn-proto.js + pqpn-ws.js<br/>webpqc ML-KEM/ML-DSA + AES-GCM"]
        Store[("storage.local<br/>profiles · tokens · ML-DSA keys")]
    end
    Popup -->|"runtime.sendMessage"| SW
    Store --> SW
    SW -->|"proxy.settings / proxy.onRequest"| ProxyAPI["Browser Proxy API"]
    SW -->|"updateDynamicRules"| DNR
    IPA -->|"fetch /ipa/session/*"| ProxyAPI
    Apps -->|"TcpOpen streams"| PQ
    SW -->|"GET /pqpn/v1/proxy/status"| GW["PQPN Gateway<br/>(TLS 1.3 X25519MLKEM768 + H2)"]
    ProxyAPI -->|"HTTPS/2 CONNECT"| GW
    PQ -->|"RFC 8441 CONNECT /pqpn/v1/ws"| GW
    GW -->|"DestinationAcl"| Net["Web &amp; FreeIPA HTTPS"]
    GW -->|"TcpOpen egress / @pqpn-mgmt"| Int["LDAP · SSH · @pqpn-mgmt"]
```

- **Proxy plane (HTTPS/2 `CONNECT`):** Browser tabs and the FreeIPA Console
  route HTTP/HTTPS traffic through `BrowserProxyConfig` on the gateway.
- **In-browser `pqpn/v1` WebSocket plane (`/pqpn/v1/ws`):** Extension-native
  apps that require raw TCP sockets (`ldap/`, `ssh/`) or authenticated
  in-band gateway RPCs (`mgmt/`) establish a full `pqpn/v1` session using
  `webpqc` (`lib/pqc.bundle.js`) over an RFC 8441 Extended `CONNECT`
  (`:protocol = websocket`) stream.

### Gateway configuration and CDN protection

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

If you use the extension-native **LDAP**, **SSH**, or **Gateway Management**
apps (`/pqpn/v1/ws`), the extension generates an **ML-DSA-65 identity** per
profile (displayed in **Options** and in the **Gateway Management** header
bar). Authorize that `PeerId` on the gateway:

- Add it to `authorized_peers` (or `allow_peers`) so `/pqpn/v1/ws` admits the
  `pqpn/v1` handshake.
- Add it to `observer_peers` or `admin_peers` if the profile should access
  `@pqpn-mgmt` (see [Gateway API and management](../reference/gateway-api.md)).
- If LDAP or SSH targets internal/private RFC 1918 addresses, add those
  destinations to `allow_cidrs` in `server.toml` so `DestinationAcl` permits
  them.

Additional transport hardening:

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
  Chromium exposes the certificate through the webRequest `securityInfo`
  option, which is still behind `--enable-features=WebRequestSecurityInfo`
  (verified on Chrome Canary 162). With that flag the same pin check runs in
  Chrome; without it a profile with a pinned fingerprint fails closed
  (`pin cannot be verified`), so clear the pin and rely on a CA the browser
  trusts. Management and SSH/LDAP tunnels still authenticate the gateway end
  to end through `serverPeerId`.
- **HTTPS-only enforcement:** When enabled per profile, `declarativeNetRequest`
  upgrades `http://` requests to `https://` before they leave the browser.

### Connect flow, lifecycle, and container tabs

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

The session is persisted in `storage.local` before the proxy is applied, so a
service-worker restart rebuilds state from storage and resumes polling if a
connection was wanted.

**Per-container profiles (Firefox):** On Firefox, connection state,
`proxy.onRequest` routing, and active `pqpn/v1` identities are keyed by
`cookieStoreId` (`pqpn-sessions`). Different container tabs can connect to
different gateway profiles simultaneously (for example, a normal user profile in
one container and an `admin_peers` profile in another), and launching any
extension-native app from the popup opens its tab inside the active container.

## Extension-native apps

Extension-native apps run inside extension-owned pages linked from the popup
header (`FreeIPA`, `LDAP`, `SSH`, `Gateway`). They require no external binaries
or native messaging hosts.

### Building with optional apps (`--apps`)

Native apps are modular at staging time via `browser/build.sh` (or `--apps` on
`browser/run-firefox.sh` and `browser/demo.sh`):

```sh
# Full build with all four native apps (default)
./browser/build.sh --target firefox --apps all

# Core VPN proxy only (omits ipa/, ldap/, ssh/, mgmt/, pqc.bundle.js, xterm.bundle.js)
./browser/build.sh --target firefox --apps none
./browser/build.sh --target chrome --apps none

# Select a subset (e.g. FreeIPA console + LDAP browser only)
./browser/run-firefox.sh --apps ipa,ldap
```

`build.sh` generates `lib/features.js` so disabled apps are hidden from the UI
and their assets (including the `webpqc` and `xterm.js` bundles when neither
`ldap`, `ssh`, nor `mgmt` is selected) are omitted from the staged package.

### FreeIPA Management Console (`ipa/`, `lib/freeipa.js`)

An extension-owned FreeIPA administration UI communicating with FreeIPA's
HTTPS JSON-RPC API (`/ipa/session/login_password`, `/ipa/session/json`) over
the gateway's `CONNECT` proxy:

- **Automatic CSRF handling:** `background.js` installs a scoped
  `declarativeNetRequest` `Referer` rule for the configured FreeIPA origin so
  FreeIPA's `/ipa/session/*` referrer checks pass from extension pages.
- **Built-in views:** Cluster overview (`ping`, `server_find`,
  `topologysegment_find`, `ca_find`), user lifecycle
  (`user_find`, `user_add`, `user_enable`, `user_disable`), host enrollment
  (`host_find`, `host_add` with random OTP, `host_del`), groups, HBAC rules,
  DNS zones, and a raw JSON-RPC console.

### FreeIPA LDAPv3 Directory Browser (`ldap/`, `lib/ldap.js`)

A pure-JavaScript ASN.1 BER + LDAPv3 client that opens a TCP stream to port
`389` via `pqpn/v1` `TcpOpen` over `/pqpn/v1/ws` — giving direct directory
access encrypted end-to-end inside the PQPN tunnel without exposing LDAP to the
public network:

- **Bind modes:** Anonymous bind or simple DN + password bind.
- **Search & inspection:** Configurable Base DN, scope (`base`, `one`, `sub`),
  LDAP filter, requested attributes, size limit, and expandable entry cards.

### In-Browser SSH Terminal (`ssh/`, `lib/ssh-client.js`)

A full-screen `xterm.js` terminal backed by a pure-JavaScript WebCrypto SSH2
client (`SSH-2.0-PQPN_Browser_0.2`) running over a `pqpn/v1` `TcpOpen` stream:

- **Post-quantum key exchange:** Prefers **`mlkem768x25519-sha256`** (via
  `webpqc` + WebCrypto X25519), falling back to `curve25519-sha256` /
  `curve25519-sha256@libssh.org`.
- **Host key & cipher:** `ssh-ed25519` host key verification (TOFU/known-hosts
  in `storage.local`) and `aes256-gcm@openssh.com` transport encryption.
- **Authentication:** `publickey` (OpenSSH Ed25519 private keys pasted or
  loaded in the UI) as well as `password` and `keyboard-interactive`, with
  interactive PTY and window-resize (`window-change`) support.

### Gateway Management & Observability Console (`mgmt/`, `lib/mgmt.js`)

An in-browser administration console speaking `pqpn-mgmt/v1` NDJSON-RPC over a
virtual `TcpOpen` stream to `@pqpn-mgmt` (port `0`) inside `/pqpn/v1/ws`:

- **Identity & role display:** Shows the profile's ML-DSA-65 `PeerId` as a
  click-to-copy chip (ready to paste into `observer_peers` or `admin_peers` in
  `server.toml`) and a live role badge (`Observer` vs `Admin`).
- **Five views:**
  - **Overview:** Gateway `PeerId`, version, uptime, MTU, IPv4/IPv6 subnets,
    pushed routes, DNS servers, and enabled optional endpoints.
  - **Sessions:** Active authenticated sessions with IP assignments, epoch,
    duration, and one-click `sessions.kick` (admin only).
  - **Peers:** Allowlist mode (`allow_any` / `static` / `dynamic`), peer list,
    per-peer routes, and live `peers.add` / `peers.remove` in `dynamic` mode
    (admin only).
  - **Tokens:** Registered browser-proxy SHA-256 token digests with one-click
    `browser_tokens.create` (revealing the raw token once) and
    `browser_tokens.revoke` (admin only).
  - **Connect another device:** Create and revoke one-time device invites
    (admin only; `member_peers` can create only), or view pending invite hashes.

#### Connect another device

A gateway administrator can open **Gateway → Connect another device**, enter a
label and lifetime, and create a one-time invite. Copy it or scan its QR code on
the new device. The device generates its own identity; the existing device's
private key and browser-proxy token are never included. The invite is shown
only in the current view, so copy it before switching tabs or closing the page.
Treat it as a password: anyone who obtains it can join until it is redeemed or
expires. Administrators can revoke pending invites from the same view.

The gateway must have `join_dir` configured and the browser identity must be
authorized as an administrator. Observers can list pending invite hashes but
cannot create or revoke invites. A peer listed in the gateway's `member_peers`
sees only this view and can create invites (at most 24 hours) but cannot list or
revoke them; GTK and Qt Gateway Admin behave the same. Any other authorized peer
has no invite minting permission; ask an administrator. This works with
self-hosted gateways, including rootless deployments whose gateway process can
write its configured `join_dir`.

The default lifetime is 60 minutes; the browser console permits up to 24 hours.
A private CA requires its certificate's
SHA-256 digest in the optional CA field; a TLS leaf fingerprint is not
necessarily the CA digest. Without a CA digest, the new device must already
trust the gateway's TLS certificate. These device invites are for PQPN clients,
not the browser proxy: browser enrollment uses a separate `pqpn-browser://`
invite and requires browser-trusted TLS. If redemption or local setup fails,
request a new invite; a successfully redeemed token cannot be reused.

See [Gateway API and management](../reference/gateway-api.md) for the underlying
`pqpn-mgmt/v1` wire protocol and `pqpn manage` CLI equivalents.

## Quick interactive demo (`browser/demo.sh`)

To spin up a local demo gateway (with generated keys, Demo CA, self-signed TLS
cert, bearer token, and both a normal user profile and an `--admin-peer`
profile) and launch Firefox:

```sh
./browser/demo.sh --firefox --allow-loopback --admin
```

Use `--observer` instead of `--admin` to test read-only observability, or pass
`--apps ipa,ldap` to stage a subset of native apps. The script also writes
`/tmp/pqpn-browser-demo/admin.toml` for CLI testing (`pqpn manage -c
/tmp/pqpn-browser-demo/admin.toml info`).

## Files

| File / Directory | Role |
| --- | --- |
| `manifest.json` | Chrome MV3 base (`proxy`, `webRequestAuthProvider`, `declarativeNetRequest`) |
| `manifest.firefox.json` | Firefox overlay (gecko id, `background.scripts`, container permissions) |
| `background.js` | Per-container proxy config, auth handler, cert check, DNR rules, status poll |
| `lib/features.js` | Feature flags for optional native apps (generated by `build.sh --apps`) |
| `lib/store.js` | Local-only profile, token, and ML-DSA key storage (`storage.local`) |
| `lib/pqc-entry.js`, `lib/pqc.bundle.js` | Bundled `webpqc` ML-KEM-768/1024 and ML-DSA-65/87 primitives |
| `lib/pqpn-proto.js` | JS `pqpn/v1` handshake, AES-256-GCM framing, and rekey using `webpqc` |
| `lib/pqpn-ws.js` | RFC 8441 WebSocket carrier (`/pqpn/v1/ws`) and virtual `TcpOpen` stream muxer |
| `lib/freeipa.js`, `ipa/` | Extension-native FreeIPA Management Console (optional: `ipa`) |
| `lib/ldap.js`, `ldap/` | Extension-native ASN.1 BER + LDAPv3 Directory Browser (optional: `ldap`) |
| `lib/ssh-client.js`, `lib/xterm.bundle.js`, `ssh/` | Extension-native PQ SSH2 + `xterm.js` Terminal (optional: `ssh`) |
| `lib/mgmt.js`, `mgmt/` | Extension-native `@pqpn-mgmt` Gateway Management Console (optional: `mgmt`) |
| `popup/`, `options/`, `ui.css` | Connect/disconnect/status popup, app launcher, and gateway profile editor |
| `build.sh`, `run-firefox.sh` | Extension staging and Firefox `web-ext` launcher |
| `demo.sh` | Local demo gateway + Demo CA + normal/admin profile generator |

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
