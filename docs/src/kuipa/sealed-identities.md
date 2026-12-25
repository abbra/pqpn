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

### In the editor or with one command

On a computer enrolled with `kuipa`, open the connection in the PQPN editor and
choose **Protect the Key…**. (In the Qt editor, it is the **Protect…** button next
to the identity key.) Then choose what opens the key:

| Choice | When you connect | Protects against |
|---|---|---|
| This computer (TPM) | Nothing to do while you are signed in | Copied files, backups, a stolen disk |
| A security key (FIDO2) | Touch it | The above, and use of your session without the security key |
| A passphrase | Type it | Copied files, as well as the passphrase is strong |

| | |
|---|---|
| ![Choose what opens the key](../client/images/protect-key.png) | ![The key is protected](../client/images/protect-key-done.png) |

If a passphrase or PIN opens the key, GNOME asks for it when you connect:

![GNOME asks for the passphrase](../client/images/gnome-open-key.png)

The same in a terminal:

```sh
kinit
pqpn protect work                       # the TPM, or the device key kuipa already has here
pqpn protect work --with security-key
pqpn protect work --check               # only tell whether it is possible
```

This creates your seal `pqpn` (or uses one of yours whose name starts with `pqpn`),
registers this computer in it, seals the key, and connects to the gateway with
the sealed copy. Only when the gateway has accepted it does the profile change
and the plain key get deleted. If any step fails, the profile and its key stay
as they were.

It needs a Kerberos ticket, a reachable server of the realm, and a gateway with
the `[kuipa]` relay above. If the realm is reachable only through the VPN,
connect first.

- `kuipa` has **one device key per user and computer**. If you already have one,
  it opens this key too, and there is nothing to choose.
- If the TPM, security key or passphrase is lost, so is the key. Join the
  gateway again with a new invite, and have the old device removed.
- The deleted file is overwritten first, but file system snapshots, backups and
  worn flash cells may still hold it. If the plain key may have been copied
  already, join again and protect the new key instead.
- The device's public peer ID is kept in `identity.json.sealed.peer-id`, so that
  `pqpn peer-id` and the editor can show it without opening the seal.
- A `NetworkManager` connection created with `pqpn nm add --inline` names the key
  file itself. The editors update it; after `pqpn protect`, add it again.

### By hand

For other seal policies, such as sessions, tickets or shared seals, seal
`identity.json` (or a PKCS#8 PEM ML-DSA private key) yourself:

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
