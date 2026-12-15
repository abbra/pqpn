# PQPN CLI Reference

```text
pqpn <COMMAND> [OPTIONS]
```

## Global Environment Variables

| Variable | Default | Description |
|---|---|---|
| `RUST_LOG` | `info` | Structured `tracing` log filter (e.g., `RUST_LOG=debug`, `RUST_LOG=pqpn_transport=trace`). |

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Command completed cleanly |
| `1` | Configuration, cryptographic, TLS, or network error (printed to stderr) |

---

## `pqpn keygen`

Generate a post-quantum ML-DSA identity key pair (`identity.json`) and an
ML-KEM static key pair (`kem.json`), saving both in seed JSON form with `0600`
permissions on Unix.

```sh
pqpn keygen --dir <DIR> [--suite <768|1024>]
```

| Option | Required | Default | Description |
|---|---|---|---|
| `--dir <DIR>` | Yes | — | Output directory (created automatically if missing). |
| `--suite <768\|1024>` | No | `768` | `768`: ML-KEM-768 + ML-DSA-65 + AES-256-GCM (NIST Cat 3). `1024`: ML-KEM-1024 + ML-DSA-87 + AES-256-GCM (NIST Cat 5 / CNSA 2.0). |

### Key File Format

Keys are stored as FIPS 203 / FIPS 204 seeds in JSON (64-byte seed for ML-KEM,
32-byte seed for ML-DSA):

```json
{
  "alg": "ML-DSA-65",
  "seed_hex": "<64 lowercase hex characters>"
}
```

OpenSSL regenerates the full key pair and runs pairwise consistency checks on
load.

---

## `pqpn peer-id`

Compute and print the 64-character hex SHA-256 `PeerId` of an `identity.json`
file.

```sh
pqpn peer-id --identity <PATH>
```

| Option | Required | Description |
|---|---|---|
| `--identity <PATH>` | Yes | Path to an ML-DSA `identity.json` key file. |

---

## `pqpn server`

Run the scalable HTTPS/2 post-quantum VPN gateway. Requires no root privileges
when binding a port `>= 1024`.

```sh
pqpn server \
  --identity <PATH> \
  --kem <PATH> \
  --tls-cert <PATH> \
  --tls-key <PATH> \
  [OPTIONS]
```

| Option | Required | Default | Description |
|---|---|---|---|
| `--listen <ADDR>` | No | `127.0.0.1:8443` | TCP bind address (`ip:port`). |
| `--identity <PATH>` | Yes | — | Server ML-DSA `identity.json`. |
| `--kem <PATH>` | Yes | — | Server ML-KEM `kem.json`. |
| `--tls-cert <PATH>` | Yes | — | PEM-encoded TLS certificate chain. |
| `--tls-key <PATH>` | Yes | — | PEM-encoded TLS private key. |
| `--allow-peer <PEER_ID>` | No | *(empty)* | Authorized client `PeerId`. Repeat for multiple clients. |
| `--allow-any` | No | `false` | Accept any cryptographically valid ML-DSA peer (lab/development only). |
| `--subnet <CIDR>` | No | `10.100.0.0/16` | Virtual IPv4 CIDR pool assigned to connected peers (must have prefix length `<= 29`). |
| `--push-route <CIDR>` | No | `--subnet` | CIDR route pushed to clients in `RouteConfig`. Repeat for multiple routes (e.g., `--push-route 0.0.0.0/0` for full-tunnel). |
| `--dns <IP>` | No | *(none)* | DNS server IPv4/IPv6 address pushed to clients. Repeat for multiple resolvers. |
| `--deny-cidr <CIDR>` | No | *(anti-SSRF defaults)* | Additional CIDR destinations denied on gateway egress. Repeat for multiple rules. |
| `--allow-cidr <CIDR>` | No | *(none)* | Explicit CIDR destinations allowed on gateway egress (overrides broader deny rules via longest-prefix-match). |

---

## `pqpn connect`

Connect to a `pqpn` gateway over HTTPS/2, authenticate mutually with ML-DSA
and dual ML-KEM, receive the gateway's `RouteConfig`, and expose a local
unprivileged SOCKS5 + HTTP `CONNECT` proxy.

```sh
pqpn connect \
  --server <HOST:PORT> \
  --server-peer-id <PEER_ID> \
  --identity <PATH> \
  [OPTIONS]
```

| Option | Required | Default | Description |
|---|---|---|---|
| `--server <HOST:PORT>` | Yes | — | Gateway TCP address. |
| `--sni <HOSTNAME>` | No | `localhost` | TLS Server Name Indication (SNI) and HTTP/2 `:authority`. |
| `--server-peer-id <PEER_ID>` | Yes | — | Pinned SHA-256 `PeerId` of the gateway's ML-DSA identity. |
| `--identity <PATH>` | Yes | — | Client ML-DSA `identity.json`. |
| `--ca-cert <PATH>` | No | *(inner pin only)* | Optional PEM CA bundle to verify the outer TLS certificate. When omitted, outer TLS accepts any cert and relies on the inner ML-DSA `PeerId` pin. |
| `--proxy-listen <ADDR>` | No | `127.0.0.1:1080` | Local bind address for the SOCKS5 / HTTP `CONNECT` proxy. |
| `--suite <768\|1024>` | No | `768` | Post-quantum cipher suite (must match the key algorithm in `--identity`). |
| `--route <CIDR>` | No | *(none)* | Additional CIDRs to route through the tunnel (merged with gateway-pushed routes). Repeat for multiple routes. |
| `--exclude-route <CIDR>` | No | *(none)* | CIDRs that bypass the tunnel and connect directly (split-tunnel exclusions). Repeat for multiple exclusions. |
