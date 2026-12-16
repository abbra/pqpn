# Sealed client identities (`kuipa seal`)

Roaming clients can protect their VPN identity key with **`kuipa seal`** so
plaintext ML-DSA private keys never sit on disk — even when the client has no
direct reachability to `kuipad` prior to establishing the VPN.

## Sequence

```mermaid
sequenceDiagram
    participant C as pqpn connect
    participant K as kuipa CLI (local)
    participant G as pqpn-server (DMZ)
    participant I as kuipad (Internal IPA)

    C->>G: TLS 1.3 + HTTP/2 connect
    C->>K: kuipa seal open identity.json.sealed --out -<br/>(KUIPA_ENDPOINTS=srv -> 127.0.0.1:P)
    K->>C: POST /s/0/ipa/ku/rec/{kid} (IPEQ)
    C->>G: Stream 1: POST /pqpn/v1/kuipa/{srv}/rec/{kid}
    G->>I: Forward validated IPEQ
    I-->>G: 200 OK (device-encrypted share)
    Note over G: Records (principal, seal_id, device_id, version, now)<br/>on this HTTPS/2 connection
    G-->>C: 200 OK
    C-->>K: 200 OK
    K-->>C: Plaintext identity.json on stdout (loaded in RAM & wiped)
    C->>G: Stream 2: POST /pqpn/v1/tunnel (PQPN handshake)
    Note over G: Verifies fresh unlock on this same connection
    G-->>C: Tunnel established
```

Because `kuipa`'s recovery protocol is end-to-end encrypted and authenticated
independent of TLS, `pqpn-server` never sees `identity.json.sealed`, the
user's device key, or the unwrapped key share.

## Gateway configuration

```toml
[kuipa]
ca_cert = "/etc/ipa/ca.crt"
require_fresh_unlock = true
rate_limit_per_min = 30
fresh_unlock_ttl_secs = 60

[kuipa.servers]
"master1.ipa.test" = "https://master1.ipa.test"
# Or when co-located on a FreeIPA server:
# "master1.ipa.test" = "unix:/run/ipa/kuipad.sock"
```

Optionally bind a static `PeerId` to an IPA principal:

```sh
pqpn authorize <CLIENT_PEER_ID> --name laptop --principal alice@IPA.TEST
```

## Client configuration

Seal `identity.json` (or a PKCS#8 PEM ML-DSA private key) while on the
corporate network:

```sh
kuipa seal create pqpn --require device,passkey --session-hours 8
kuipa seal device add pqpn --tpm        # or --passkey / --passphrase / --pkcs11
kuipa seal file pqpn ~/.config/pqpn/work/identity.json
shred -u ~/.config/pqpn/work/identity.json
```

Point `~/.config/pqpn/work.toml` at the `.sealed` file:

```toml
server = "vpn.ipa.test:8444"
server_peer_id = "<GATEWAY_PEER_ID>"
identity = "work/identity.json.sealed"
ca_cert = "/etc/ipa/ca.crt"
netns = true

# Optional kuipa CLI overrides:
# kuipa_bin = "/usr/bin/kuipa"
# kuipa_passphrase_file = "/run/user/1000/pqpn.pw"
# kuipa_passkey_pin_file = "/run/user/1000/fido.pin"
# kuipa_request = "<approval-request-id>"
```

Connect normally:

```sh
pqpn connect work
```
