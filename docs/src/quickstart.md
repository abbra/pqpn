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

# Build and test
cargo build --release
cargo test --workspace
install -m 0755 target/release/pqpn ~/.local/bin/pqpn
```

## 2. Initialize a gateway

On the gateway host:

```sh
pqpn init server --hostname vpn.example.com
```

This creates gateway ML-DSA/ML-KEM keys, a self-signed TLS certificate,
`server.toml` (listening on port `8444` by default), and an empty
`authorized_peers` file, and prints the gateway's `PeerId`.

Validate and start the gateway:

```sh
pqpn server --check
pqpn server
```

## 3. Initialize a client

On your workstation:

```sh
pqpn init client \
  --server vpn.example.com:8444 \
  --server-peer-id <GATEWAY_PEER_ID>
```

This creates the client's ML-DSA key pair and `~/.config/pqpn/client.toml`,
and prints the client's `PeerId`.

## 4. Authorize the client (no restart needed)

Back on the gateway:

```sh
pqpn authorize <CLIENT_PEER_ID> --name laptop
```

A running `pqpn server` reloads `authorized_peers` automatically within 2
seconds (or immediately on `SIGHUP` / `systemctl reload pqpn-server`).

## 5. Connect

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

## Troubleshooting

| Symptom | Cause & fix |
|---|---|
| `unauthorized peer` on server | Add the client with `pqpn authorize <PEER_ID>` (or configure `client_ca` / `[kuipa]` dynamic admission). |
| `unauthorized peer` on client | `--server-peer-id` does not match the gateway's `identity.json`. |
| `cipher suite does not match key algorithm` | Keys generated with `--suite 1024` require `--suite 1024` on `connect`. |
| `algorithm disabled by system crypto policy` | Check `update-crypto-policies --show` on Fedora/RHEL. |
| Verbose diagnostics | Run with `-v` / `-vv` or `RUST_LOG=pqpn_transport=debug`. |
