# Quick start

## 1. Install `pqpn`

### From COPR (Fedora / RHEL 10)

```sh
sudo dnf copr enable abbra/rust-deps
sudo dnf copr enable abbra/pqpn
sudo dnf install pqpn                  # client
sudo dnf install pqpn-server           # gateway + systemd + SELinux policy
sudo dnf install NetworkManager-pqpn   # optional Linux desktop plugin
```

### From source

`pqpn` requires Rust `>= 1.89` and OpenSSL `>= 3.5.0` (`4.0.x` recommended):

```sh
# Fedora / RHEL
sudo dnf install cargo gcc clang-devel pkgconf-pkg-config openssl-devel

cargo build --release
install -m 0755 target/release/pqpn ~/.local/bin/pqpn
```

This builds only the `pqpn` command. For the desktop plugin, Android app and
packages, see [Building from source](development/building.md).

## 2. Initialize a gateway

On the gateway host, pick a preset (`home-lan` or `cloud-exit`, or omit
`--preset` for a minimal config):

```sh
pqpn init server --preset home-lan --hostname vpn.example.com
```

This creates gateway ML-DSA/ML-KEM keys, a self-signed TLS certificate,
`server.toml`, `join/` for one-time invites, and an empty `authorized_peers`
file, and prints the gateway's `PeerId` and short fingerprint.

Validate and start the gateway:

```sh
pqpn server --check
pqpn server
```

## 3. Mint a one-time invite & join from a client

On the gateway:

```sh
pqpn invite --server vpn.example.com:8444 --ca-cert ~/.config/pqpn/cert.pem --name laptop
```

This prints a single-use `pqpn://join?...` link (and a terminal QR code if
`qrencode` is installed). On your workstation, redeem it in one step:

```sh
pqpn join                         # add --nm to register in NetworkManager
```

Paste the link when it asks. The link is not shown, and it is not an argument because
other users of the computer could see it there.

### Manual / air-gapped authorization

If you prefer not to use one-time invites:

```sh
# On the client:
pqpn init client --server vpn.example.com:8444 --server-peer-id <GATEWAY_PEER_ID>

# On the gateway (reloaded automatically within 2s, or on SIGHUP):
pqpn authorize <CLIENT_PEER_ID> --name laptop
```

## 4. Connect

### Proxy mode (SOCKS5 + HTTP `CONNECT`)

```sh
pqpn connect
```

Point any application at `127.0.0.1:1080`:

```sh
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
```

### Rootless L3 mode (Linux, no root needed)

```sh
pqpn connect --netns -- ip -4 addr show pqpn0
pqpn connect --netns -- ssh 10.100.0.7
```

### Host-wide L3 mode (Linux, root)

```sh
sudo pqpn connect --tun                # whole host through the tunnel
sudo pqpn connect --tun --exit-node    # route all IPv4 traffic, bypass for the gateway
```

### Other clients

- Android: open the `pqpn://join` link or scan its QR code in the
  [Android app](client/android.md).
- Browser only: [browser extension](client/browser.md) with a
  `pqpn browser-token`.
- Linux desktop: `pqpn join --nm`, see
  [NetworkManager](client/networkmanager.md), or use
  [the PQPN editor](client/editor.md).

Run `pqpn doctor` to check crypto, config and connectivity, and `pqpn status`
to see active local tunnels.

## Troubleshooting

| Symptom | Cause & fix |
|---|---|
| `unauthorized peer` on server | Add the client with `pqpn authorize <PEER_ID>` (or configure `client_ca` / `[kuipa]` dynamic admission). |
| `gateway identity does not match the pinned peer ID` on client | The gateway is not the one the profile expects (`server_peer_id` / `--server-peer-id`). Confirm the new peer ID with its administrator before changing it. |
| `stream no longer needed` on client | The gateway dropped the connection, usually because this client is not authorized; see the first row. |
| `cipher suite does not match key algorithm` | Keys generated with `--suite 1024` require `--suite 1024` on `connect`. |
| `algorithm disabled by system crypto policy` | Check `update-crypto-policies --show` on Fedora/RHEL. |
| Verbose diagnostics | Run with `-v` / `-vv` or `RUST_LOG=pqpn_transport=debug`. |
