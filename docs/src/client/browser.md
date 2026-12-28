# Browser extension

The PQPN extension for Chrome and Firefox sends the browser's web traffic
through a gateway. It needs no other PQPN software on the computer. It also has
built-in tools for FreeIPA, LDAP, SSH, Screenshare and managing the gateway.

Web traffic is protected by post-quantum TLS 1.3 (`X25519MLKEM768`), which
current Chrome and Firefox negotiate with the gateway. The LDAP, SSH,
Screenshare and gateway tools use a full PQPN tunnel inside that connection.

## Install

The extension is loaded from a copy of the PQPN source:

- **Chrome:** open `chrome://extensions`, turn on **Developer mode**, choose
  **Load unpacked** and select the `browser/` directory.
- **Firefox:** run `./browser/run-firefox.sh`, which starts Firefox with a clean
  test profile. To load it by hand, run it with `--build-only`, then open
  `about:debugging#/runtime/this-firefox`, choose **Load Temporary Add-on…** and
  select `/tmp/pqpn-browser-firefox/manifest.json`. Also allow the extension to
  **Run in Private Windows**.

## Connect

With a browser invite from your administrator:

1. Open **Options → Join with a browser invite** and paste it. An invite works
   once and expires, by default after 60 minutes.
2. Click the toolbar icon, then **Connect**.

With an access token instead, create a profile under **Options** with the
gateway's host, port and token.

The popup shows one of these states:

| State | Meaning |
| --- | --- |
| Disconnected | The browser uses its normal connection. |
| Connecting | Waiting for the first answer of the gateway. |
| Connected | The gateway is reachable and accepted the token. |
| Failed | The gateway is unreachable, or refused the token or certificate. The extension keeps trying, at least every 30 seconds. |

If the gateway fails, web traffic is blocked rather than sent around it. Use
**Disconnect** to go back to the normal connection.

While connected, the popup shows whether the current tab is expected to go through
the gateway or directly, and why. Profiles and tokens stay on this computer; the
browser does not sync them.

Profile options:

- **Enforce HTTPS-only** upgrades `http://` requests to `https://` before they
  leave the browser.
- **TLS cert SHA-256** pins the gateway's certificate. This works in Firefox. In
  Chrome a profile with a pin does not connect (`pin cannot be verified`) unless
  Chrome was started with `--enable-features=WebRequestSecurityInfo`; clear the
  pin and rely on a CA the browser trusts.

**Firefox containers:** each container tab has its own connection. For example,
one container can use a normal profile and another an administrator's profile.
A tool opened from the popup opens in the same container.

## Built-in tools

Open them from the popup header. An administrator must first
[allow this browser](../gateway/browser.md#allow-the-built-in-tools) to use LDAP,
SSH and Gateway.

- **FreeIPA:** an overview of the servers, users, host enrollment with one-time
  passwords, groups, HBAC rules, DNS zones and a raw JSON-RPC console.
- **LDAP:** search the directory anonymously or with a DN and password. You can
  set the base DN, scope, filter, attributes and size limit.
- **SSH:** a terminal that logs in with an Ed25519 key, a password or
  keyboard-interactive. It remembers host keys (Ed25519 only) and prefers a
  post-quantum key exchange.
- **Screenshare:** an in-tab remote desktop viewer for native `IronRDP`
  (`plain-in-e2e`) hosts over a nested end-to-end encrypted `pqpn/v1` channel.
  Verifies hosts with `kuipa` fleet seals or local TOFU pinning, renders H.264
  (`MS-RDPEGFX` `AVC420`) and 48 kHz Opus (`AUDIO_PLAYBACK_DVC`) using
  browser-native WebCodecs and WebAudio, and forwards keyboard, pointer, wheel,
  and dynamic window resize events.
- **Gateway:** watch and manage the gateway. The header shows this browser's
  `PeerId` (click to copy) and your role.
  - **Overview:** version, uptime, subnets, routes, DNS servers and enabled
    features.
  - **Sessions:** connected devices. Administrators can disconnect
    or suspend them.
  - **Peers:** allowed devices and their routes. Administrators can add
    devices if the gateway uses `allow_peers_file`, and suspend, resume or
    [revoke](../gateway/managing.md#block-a-lost-or-stolen-device) any device.
  - **Tokens:** browser access tokens. Administrators can create and revoke
    them; a new token is shown only once.
  - **Connect another device:** create and revoke invites, as described next,
    approve or deny devices waiting for approval, and see the history.
  - **Screenshare:** list registered screenshare hosts and active/detached
    sessions, launch the in-tab viewer with **Connect**, or terminate sessions
    with **Kick**.

### Connect another device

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

## See also

- [Browser access](../gateway/browser.md): setting up the gateway.
- [Browser extension internals](../development/browser-extension.md): architecture,
  building with selected tools and a local demo.
