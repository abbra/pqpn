# Browser extension internals

How the extension in `browser/` is built and works. To install and use it, see
[Browser extension](../client/browser.md).

The extension needs no native messaging helper or local daemon. It combines an
authenticated HTTPS/2 `CONNECT` proxy for web traffic with an in-browser
`pqpn/v1` WebSocket client (`/pqpn/v1/ws`) for its built-in apps.

## Two-plane architecture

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

## Connect flow and lifecycle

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

On Firefox, connection state, `proxy.onRequest` routing and active `pqpn/v1`
identities are keyed by `cookieStoreId` (`pqpn-sessions`), so each container
has its own connection.

## Certificate check

On Firefox the extension reads the gateway's TLS leaf certificate with
`webRequest.getSecurityInfo()` during status probes. Chromium exposes the
certificate through the webRequest `securityInfo` option, which is still behind
`--enable-features=WebRequestSecurityInfo` (verified on Chrome Canary 162).
Without it a profile with a pinned fingerprint fails closed. Management, SSH and
LDAP tunnels authenticate the gateway end to end through `serverPeerId` either way.

## Built-in apps

- **FreeIPA (`ipa/`, `lib/freeipa.js`)** uses the JSON-RPC API
  (`/ipa/session/login_password`, `/ipa/session/json`) over the `CONNECT` proxy.
  `background.js` installs a scoped `declarativeNetRequest` `Referer` rule for
  the configured FreeIPA origin, so the referrer checks of `/ipa/session/*` pass
  from extension pages. The views call `ping`, `server_find`,
  `topologysegment_find`, `ca_find`, `user_find`, `user_add`, `user_enable`,
  `user_disable`, `host_find`, `host_add` and `host_del`, among others.
- **LDAP (`ldap/`, `lib/ldap.js`)** is a pure-JavaScript ASN.1 BER + LDAPv3
  client over a `TcpOpen` stream to port `389`.
- **SSH (`ssh/`, `lib/ssh-client.js`)** is an `xterm.js` terminal on a
  pure-JavaScript WebCrypto SSH2 client (`SSH-2.0-PQPN_Browser_0.2`) over a
  `TcpOpen` stream. It prefers `mlkem768x25519-sha256` (`webpqc` + WebCrypto
  X25519) and falls back to `curve25519-sha256` /
  `curve25519-sha256@libssh.org`; host keys are `ssh-ed25519`, the cipher is
  `aes256-gcm@openssh.com`.
- **Gateway (`mgmt/`, `lib/mgmt.js`)** speaks
  [`pqpn-mgmt/v1`](../reference/gateway-api.md) over a virtual `TcpOpen` stream
  to `@pqpn-mgmt` (port `0`).

## Building with selected apps (`--apps`)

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

Or run the gateway in one terminal, and Firefox with the demo profiles in another:

```sh
./browser/demo.sh --allow-loopback
./browser/run-firefox.sh --seed-profile /tmp/pqpn-browser-demo/profile.json
```

Accept the self-signed certificate once at
`https://127.0.0.1:8444/pqpn/v1/proxy/status`, then click **Connect** in the popup.
It offers **Local Demo Gateway** (a normal device) and **Local Demo Gateway (Admin)**.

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
