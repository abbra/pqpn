# Introduction

**PQPN** (*Post-Quantum Private Network over HTTPS*) is a post-quantum VPN
designed to run without root privileges over standard **HTTPS (HTTP/2 over
TLS 1.3)** connections.

All post-quantum cryptography (FIPS 203 **ML-KEM** and FIPS 204 **ML-DSA**)
and symmetric primitives (HKDF-SHA2, AES-256-GCM) are delegated to **OpenSSL
3.5+ / 4.0** via `native-ossl` and `rustls-native-ossl`, respecting the host's
system crypto policy and FIPS provider.

## Key capabilities

- **Post-quantum end-to-end tunnel (`pqpn/v1`)** — mutual ML-DSA-65/87
  authentication, dual ML-KEM-768/1024 key exchange, in-band ML-KEM epoch
  rekeying, and AES-256-GCM with a 128-packet sliding replay window.
- **Unprivileged by default** — clients run as ordinary users with an embedded
  SOCKS5 + HTTP `CONNECT` proxy, or in **rootless L3 mode**
  (`pqpn connect --netns -- <cmd>`) inside a private user + network namespace.
- **Interactive remote graphics (`pqpn screenshare`)** — on-demand remote
  desktops and rootless Podman GNOME/Weston sandboxes over mandatory nested E2E
  `pqpn/v1` encryption, using a pure-PQC `IronRDP` client ↔ server stack
  (`MS-RDPEGFX` H.264 `AVC420`, 48 kHz Opus audio, direct Mutter capture), an
  integrated GTK4/GStreamer viewer in `pqpn-editor`, shared `kuipa` fleet seal
  or TOFU host trust, and `pqpn_screenshare_t` SELinux confinement (see
  [Interactive remote graphics](client/screenshare.md)).
- **Linux desktop & mobile integration** — native `NetworkManager` VPN plugin
  (`nm-pqpn-service`), GTK3/GTK4 `libnm` editor plugin, a standalone GTK4/Qt6
  desktop profile manager, and an Android `VpnService` app (`android/`).
- **Self-contained browser extension & native apps (`browser/`)** — Chrome MV3
  and Firefox extension with HTTPS/2 `CONNECT` proxy, RFC 8441 WebSocket
  `pqpn/v1` client, Firefox container-tab profiles, and optional extension-native
  FreeIPA, LDAPv3, PQ SSH, and Gateway Management consoles.
- **In-band gateway management (`pqpn manage` / `pqpn-mgmt/v1`)** — fail-closed
  read-only observability (`observer_peers`) and live administration
  (`admin_peers`) over `@pqpn-mgmt`.
- **Host-wide and subnet-router modes** — `pqpn connect --tun` (root) routes the
  whole host or a LAN, with `--exit-node` and `--on-demand`; suite `768` is the
  default and suite `1024` meets CNSA 2.0.
- **Zero-restart authorization** — static allowlists hot-reloaded on `SIGHUP`
  or file modification, automatic FreeIPA CA-signed ML-DSA-65/87 client
  certificate authorization, dynamic `kuipa` seal/realm admission, and
  zero-line-of-sight host bootstrapping with `kuipa` enrollment strings.
- **Onboarding and diagnostics** — `pqpn init server --preset
  home-lan|cloud-exit`, one-time `pqpn invite` / `pqpn join` links and QR codes,
  `pqpn doctor` and `pqpn status`.
- **OpenWrt routers** — static `aarch64` `.apk` / `.ipk` packages with a LuCI
  app, usable as gateway, client, or both.
- **Resilient gateways** — shared virtual-IP pool, dead-peer timeout, client
  `fallback_servers`, PROXY protocol, and operation behind a fronting TLS proxy.
- **Formally modelled** — Tamarin models of the handshake, rekey, replay
  protection, and invite join with operator approval (`contrib/tamarin/`).
- **Not yet built** — native iOS, Windows, and macOS tunnels; the proxy mode and
  the browser extension work there meanwhile.
- **Hardened Fedora/RHEL packaging** — dedicated `pqpn` system user, strict
  `systemd` sandboxing, and a confined `pqpn_t` SELinux policy.

## Reading guide

- New to `pqpn`? Start with [Quick start](quickstart.md) and [Concepts](concepts.md).
- Connecting from a laptop, phone, or browser? See [Client users](client/connect.md).
- Running a gateway or OpenWrt router? Read [Gateway and router administrators](gateway/deploy.md).
- Integrating with FreeIPA and `kuipa`? Jump to [FreeIPA and kuipa integration](kuipa/overview.md) or browse worked [Scenarios](scenarios/overview.md).
- Looking up flags or TOML keys? See [Reference](reference/commands.md).
- Building, changing or embedding PQPN? See [Development](development/building.md), which also covers the [protocol](reference/design.md).
