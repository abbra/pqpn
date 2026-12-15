# Getting Started with PQPN

This guide walks through building `pqpn`, generating post-quantum identities,
running an unprivileged HTTPS/2 gateway, connecting from a user account, and
routing everyday applications (browsers, `curl`, `git`, SSH) through the
tunnel.

---

## 1. Prerequisites

`pqpn` delegates all post-quantum cryptography (FIPS 203 ML-KEM and FIPS 204
ML-DSA) to OpenSSL 3.5+ via `native-ossl`.

### Fedora / RHEL

```sh
sudo dnf install cargo gcc clang-devel pkgconf-pkg-config openssl-devel
```

### Debian / Ubuntu (with OpenSSL 3.5+)

```sh
sudo apt-get install cargo gcc libclang-dev pkg-config libssl-dev
```

Verify your toolchain and OpenSSL versions:

```sh
rustc --version     # >= 1.89
openssl version     # >= 3.5.0 (4.0.x recommended)
```

---

## 2. Building and Testing

```sh
cargo build --release
cargo test --workspace
```

The compiled binary is placed at `target/release/pqpn`. You can install it
into your personal `$HOME/.local/bin` with no root privileges:

```sh
install -m 0755 target/release/pqpn ~/.local/bin/pqpn
```

---

> **Shortcut.** `pqpn init server` and `pqpn init client` do sections 3–6 in
> one step (keys, self-signed certificate, config files, peer list), after
> which `pqpn server` and `pqpn connect` need no flags. See
> [CONFIGURATION.md](CONFIGURATION.md). The sections below show the same
> setup done manually with flags.

## 3. Creating Post-Quantum Identities

Every `pqpn` node is identified by an **ML-DSA** signing key pair whose
SHA-256 thumbprint is its `PeerId`. Servers also require an **ML-KEM** static
key pair for the dual-KEM handshake.

Create separate directories for the gateway and each client device:

```sh
mkdir -p ~/.config/pqpn/{gateway,laptop}

# Generate gateway keys (default: ML-KEM-768 + ML-DSA-65, NIST category 3)
pqpn keygen --dir ~/.config/pqpn/gateway

# Generate laptop keys
pqpn keygen --dir ~/.config/pqpn/laptop
```

For CNSA 2.0 / NIST Category 5 security (`ML-KEM-1024 + ML-DSA-87 + SHA-384`),
pass `--suite 1024` to both `keygen` and `connect`.

> **Key permissions:** `pqpn keygen` automatically sets `0600` (owner
> read/write only) on `identity.json` and `kem.json` on Unix systems. Never
> commit or share these files — share only the printed `peer-id`.

Retrieve a `PeerId` at any time:

```sh
GW_ID=$(pqpn peer-id --identity ~/.config/pqpn/gateway/identity.json)
LAPTOP_ID=$(pqpn peer-id --identity ~/.config/pqpn/laptop/identity.json)
echo "Gateway: $GW_ID"
echo "Laptop:  $LAPTOP_ID"
```

---

## 4. Preparing a TLS Certificate

`pqpn` runs over HTTPS/2 (`ALPN: h2`). You can use either:

1. **A public CA certificate** (e.g., Let's Encrypt / ACME) — recommended for
   internet-facing gateways so clients can verify both outer TLS (`--ca-cert`)
   and the inner ML-DSA `PeerId`.
2. **A self-signed certificate** — completely safe for private deployments
   because the inner PQPN handshake always authenticates the gateway against
   `--server-peer-id` using ML-DSA.

To create a self-signed certificate for local testing:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout ~/.config/pqpn/gateway/tls.key \
  -out ~/.config/pqpn/gateway/tls.crt \
  -days 365 -nodes \
  -subj "/CN=vpn.example.test" \
  -addext "subjectAltName=DNS:vpn.example.test,DNS:localhost,IP:127.0.0.1"
```

---

## 5. Starting the Gateway (Unprivileged)

Run the gateway on any unprivileged port (e.g., `8443`):

```sh
pqpn server \
  --listen 0.0.0.0:8443 \
  --identity ~/.config/pqpn/gateway/identity.json \
  --kem ~/.config/pqpn/gateway/kem.json \
  --tls-cert ~/.config/pqpn/gateway/tls.crt \
  --tls-key ~/.config/pqpn/gateway/tls.key \
  --allow-peer "$LAPTOP_ID" \
  --subnet 10.100.0.0/16 \
  --push-route 0.0.0.0/0 \
  --dns 1.1.1.1
```

To allow multiple devices, repeat `--allow-peer`:

```sh
  --allow-peer "$LAPTOP_ID" \
  --allow-peer "$PHONE_ID"
```

> **Note on anti-SSRF protection:** By default, `pqpn server` blocks outbound
> connections to loopback (`127.0.0.0/8`, `::1/128`) and link-local / cloud
> metadata (`169.254.0.0/16`, `fe80::/10`). See
> [Routing & Security](ROUTING-AND-SECURITY.md) to customize ACLs.

---

## 6. Connecting the Client

Start the unprivileged client on your workstation:

```sh
pqpn connect \
  --server vpn.example.test:8443 \
  --sni vpn.example.test \
  --server-peer-id "$GW_ID" \
  --identity ~/.config/pqpn/laptop/identity.json \
  --proxy-listen 127.0.0.1:1080 \
  --exclude-route 192.168.0.0/16 \
  --exclude-route 127.0.0.0/8
```

When connected, `pqpn` prints:

```text
Connected to PQPN gateway <GW_ID> (session <SESSION_ID>, suite ML-KEM-768/ML-DSA-65/AES-256-GCM)
Assigned virtual IP: 10.100.0.2 (MTU 1380)
Unprivileged SOCKS5 / HTTP CONNECT proxy ready on 127.0.0.1:1080
```

---

## 7. Configuring Applications

The single local port `127.0.0.1:1080` automatically speaks **both** SOCKS5
(RFC 1928) and HTTP `CONNECT`.

### Shell Environment (`curl`, `git`, `pip`, `cargo`, etc.)

```sh
export HTTP_PROXY=http://127.0.0.1:1080
export HTTPS_PROXY=http://127.0.0.1:1080
export ALL_PROXY=socks5h://127.0.0.1:1080
export NO_PROXY=localhost,127.0.0.1,::1
```

### `curl`

```sh
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
```

### Firefox / Chromium

- **Firefox**: *Settings → Network Settings → Manual proxy configuration →
  SOCKS Host: `127.0.0.1`, Port: `1080`, SOCKS v5*, and check *Proxy DNS when
  using SOCKS v5*.
- **Chromium / Chrome**:
  ```sh
  chromium --proxy-server="socks5://127.0.0.1:1080"
  ```

### SSH

Add to `~/.ssh/config`:

```sshconfig
Host *.internal.example
    ProxyCommand nc -X 5 -x 127.0.0.1:1080 %h %p
```

---

## 8. Troubleshooting

| Symptom | Cause & Fix |
|---|---|
| `unauthorized peer: <id>` on server | Add `--allow-peer <id>` to `pqpn server` (verify with `pqpn peer-id`). |
| `unauthorized peer` on client | `--server-peer-id` does not match the gateway's `identity.json`. |
| `cipher suite does not match key algorithm` | Keys generated with `--suite 1024` require `--suite 1024` on `connect` (or regenerate with default `768`). |
| `algorithm disabled by system crypto policy` | The host's OpenSSL crypto policy disables ML-KEM or ML-DSA. Check `update-crypto-policies --show` on Fedora/RHEL. |
| Connection to `127.0.0.1` or `169.254.169.254` fails | Blocked by gateway's default anti-SSRF `DestinationAcl`. Add `--exclude-route 127.0.0.0/8` on the client or `--allow-cidr` on the gateway if intentional. |
| Verbose diagnostics | Run with `RUST_LOG=pqpn_transport=debug,pqpn_proto=debug pqpn ...`. |
