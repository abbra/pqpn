# PQPN browser extension

A self-contained browser extension for PQPN — no local `pqpn connect` process
is required. The extension points the browser's proxy API directly at a PQPN
Gateway over **HTTPS/2 (`CONNECT`)**, authenticated with a bearer token. Modern
Chrome and Firefox negotiate post-quantum **TLS 1.3 (`X25519MLKEM768`)** with
OpenSSL 3.5+/4.0 gateways out of the box.

## Gateway setup

Generate a token and its `sha256:` digest:

```sh
pqpn browser-token
```

Add the `sha256:<hex>` digest to `server.toml`:

```toml
browser_proxy_tokens = ["sha256:<digest>"]
# Or load one entry per line from a file (reloaded on SIGHUP / mtime change):
# browser_proxy_tokens_file = "/etc/pqpn/browser-tokens"
```

Or pass `--browser-proxy-token <TOKEN_OR_HASH>` / `--browser-proxy-tokens-file`
to `pqpn server`.

The gateway must present a browser-trusted TLS certificate (WebPKI or
enterprise CA). To prevent CDN/front-end inspection of `CONNECT` targets and
`Proxy-Authorization` headers, deploy any front-end load balancer as **L4
TCP/SNI passthrough** (with `proxy_protocol = true` if client IP preservation
is needed) rather than terminating TLS at an L7 CDN.

## Install

**Chrome** (`chrome://extensions` → Developer mode → *Load unpacked*):
load the `browser/` directory as-is.

**Firefox** (launch a clean test profile with `web-ext`):

```sh
./browser/run-firefox.sh
```

Or build the merged manifest only and load `/tmp/pqpn-browser-firefox/manifest.json`
manually at `about:debugging#/runtime/this-firefox` → *Load Temporary Add-on…*:

```sh
./browser/run-firefox.sh --build-only
```

### Optional native apps (`--apps`)

Native apps (`ipa`, `ldap`, `ssh`, `mgmt`) are optional when staging the extension via
`browser/build.sh` (or `--apps` on `run-firefox.sh` / `demo.sh`):

```sh
# Core VPN proxy only (omits ipa/, ldap/, ssh/, mgmt/, pqc.bundle.js, xterm.bundle.js)
./browser/build.sh --target firefox --apps none
./browser/build.sh --target chrome --apps none

# Include only specific native apps
./browser/run-firefox.sh --apps ipa,ldap
```

Firefox also requires enabling **Run in Private Windows** for the extension.

## Use

To enroll without manually provisioning a reusable token, configure `join_dir`
and enable the browser proxy (an existing token or `browser_proxy_tokens_file`).
The gateway certificate must already be trusted by the browser. Run:

```sh
pqpn invite --browser --server vpn.example.com:8444 --name laptop
```

Privately send the resulting one-time invite to the user, who pastes it into
**Options → Join with a browser invite**. It expires after 60 minutes by default
(`--ttl` changes this) and can be redeemed only once. The extension generates
the reusable access token locally and sends it in the HTTPS request body, never
in the invite URL. The gateway stores only its digest in `join_dir/browser-tokens`;
administrators can revoke it through browser token management. If the response
or local storage fails after redemption, issue a new invite. Protect invites
like passwords until they are used or expire. Browser invites cannot install
a CA or override TLS verification; use a browser-trusted gateway certificate.

Gateway administrators can also open **Gateway → Connect another device** to
create a short-lived, single-use `pqpn://` invite for a PQPN client. The new
device creates its own identity; no existing private key or proxy token is
copied. Observers and ordinary authorized peers cannot mint invites. Share the
link privately and use the CA digest field when the new device needs to trust a
private gateway CA. This device invite is different from the browser invite.

Alternatively:

1. Open **Options** and create a profile with the gateway **host**, **port**,
   and **access token** (from `pqpn browser-token`). Optionally add the
   gateway's 64-hex leaf **TLS cert SHA-256** fingerprint (verified on Firefox)
   and keep **Enforce HTTPS-only** enabled.
2. Click the toolbar icon → **Connect**.
3. **Disconnect** clears the extension's proxy setting and HTTPS-only rule.
4. Click **FreeIPA** in the popup header to open the extension-native **FreeIPA
   Management Console** (`ipa/ipa.html`), **LDAP** to open the **FreeIPA
   LDAPv3 Directory Browser** (`ldap/ldap.html`), **SSH** to open the
   in-browser **SSH Terminal** (`ssh/ssh.html`) running over `/pqpn/v1/ws`, or
   **Gateway** to open the **Gateway Management** console (`mgmt/mgmt.html`)
   using `pqpn-mgmt/v1` over `@pqpn-mgmt`.

Profiles are stored in `storage.local` only so bearer tokens never sync across
devices.

## Behavior notes

- **Status & auth probe.** The background worker polls
  `GET https://<host>:<port>/pqpn/v1/proxy/status` once a second with
  `Authorization: Bearer <token>`. On failure it retries with
  `min(2^attempt, 30)` s backoff.
- **CDN/MITM detection (Firefox).** When `webRequest.getSecurityInfo` is
  available, the extension compares the observed leaf TLS certificate SHA-256
  against both any user-pinned fingerprint and the gateway's reported
  `tls_cert_sha256`, failing closed on mismatch.
- **HTTPS-only enforcement.** When enabled on the active profile, a
  `declarativeNetRequest` `upgradeScheme` rule upgrades `http://` requests to
  `https://`.
- **Fail closed.** If the gateway is unreachable or rejects the token, the
  extension keeps the proxy setting active so requests do not silently bypass
  the gateway.
- **Routing of the active tab.** While connected, the popup shows whether the
  current tab is predicted to go via the gateway or direct, and why (loopback
  addresses, the gateway itself and browser pages are direct). This is derived
  from the extension's own rules, not from a real request.
- **Per-container profiles (Firefox).** Each Firefox container tab
  (`cookieStoreId`) maintains its own independent gateway connection, proxy
  routing, and ML-DSA identity, so different containers can connect to different
  profiles (or stay disconnected) simultaneously.

## Quick interactive demo

Run a local demo gateway (generates keys, self-signed TLS cert, and bearer token
in `/tmp/pqpn-browser-demo`):

```sh
./browser/demo.sh --firefox --allow-loopback --admin
```

Use `--observer` instead of `--admin` to test read-only observability without
live mutation access. `demo.sh` also generates `/tmp/pqpn-browser-demo/admin.toml`
and registers its key via `--admin-peer` so you can administer the running demo
gateway from the CLI (`pqpn manage -c /tmp/pqpn-browser-demo/admin.toml info`).

Or run the gateway in one terminal and Firefox with the pre-configured demo
profile in another:

```sh
./browser/demo.sh --allow-loopback
./browser/run-firefox.sh --seed-profile /tmp/pqpn-browser-demo/profile.json
```

Accept the self-signed TLS exception once at
`https://127.0.0.1:8444/pqpn/v1/proxy/status`, then click **Connect** in the
toolbar popup. Both **Local Demo Gateway** (normal peer) and
**Local Demo Gateway (Admin)** (pre-configured with the `--admin-peer` ML-DSA
key) are pre-seeded so you can switch between them from the popup.
