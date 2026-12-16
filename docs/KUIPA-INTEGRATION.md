# `kuipa` Integration (`kuipa seal` + Gateway Recovery Relay)

In deployments where `kuipa` is available, `pqpn` can use **`kuipa seal`** to
authenticate the user and unlock their VPN identity key (`identity.json.sealed`)
in RAM — even when the roaming client cannot reach `kuipad` directly before the
VPN tunnel is established.

## How it works

1. The client opens an HTTPS/2 connection to `pqpn server`.
2. When the client's `identity` is a `kuipa`-sealed file (`.sealed` suffix or
   `IPUF`/`IPUS` magic), `pqpn connect` inspects the sealed file header to
   discover its embedded IPA server list, starts an ephemeral `127.0.0.1:0`
   loopback shim, sets `KUIPA_ENDPOINTS`, and runs
   `kuipa seal open <identity.json.sealed> --out -`.
3. `kuipa` sends its stateless `POST /ipa/ku/rec/{kid}` (`IPEQ` `EscrowRequest`)
   to the loopback shim, which forwards it on Stream 1 of the already-open
   HTTPS/2 connection to `POST /pqpn/v1/kuipa/{server}/rec/{kid}` on
   `pqpn server`.
4. `pqpn server` validates the `IPEQ` envelope, enforces allowlisting and
   per-client-IP rate limiting, and forwards the request to the configured
   internal `kuipad` endpoint (`https://`, `http://`, or `unix:`).
5. `kuipad` verifies the user's IPA account, seal policy (`device`, `passkey`,
   `--approvals`, `--session-hours`), logs the event to its transparency log,
   and returns the device-encrypted key share (`200 OK`).
6. `kuipa` decrypts `identity.json` to stdout; `pqpn connect` loads it directly
   into memory (never touching disk) and wipes the temporary buffer.
7. Stream 2 of the **same HTTPS/2 connection** opens `/pqpn/v1/tunnel` and runs
   the normal PQPN ML-DSA + dual ML-KEM handshake. When `require_fresh_unlock`
   is enabled, `pqpn server` verifies that the peer's mapped IPA principal just
   completed a `200 OK` `kuipa` recovery on that same connection.

Because `kuipa`'s recovery protocol is end-to-end encrypted and authenticated
independent of TLS, `pqpn server` never sees `identity.json.sealed`, the user's
device key, or the unwrapped key share.

## 1. Gateway setup (`server.toml`)

Add a `[kuipa]` section to `~/.config/pqpn/server.toml` (or `/etc/pqpn/server.toml`):

```toml
[kuipa]
# Explicit allowlist: IPA server FQDN -> internal kuipad endpoint
# (https://, http://, or unix:/run/kuipad/kuipad.sock).
servers = { "ipa1.corp.example" = "https://ipa1.corp.example/ipa/ku/" }
ca_cert = "/etc/ipa/ca.crt"

# Optional hardening: require a fresh 200 OK kuipa recovery for the peer's
# bound principal on the same HTTPS/2 connection before allowing /pqpn/v1/tunnel.
require_fresh_unlock = true
rate_limit_per_min = 30
fresh_unlock_ttl_secs = 60
```

Bind each authorized client `PeerId` to its IPA principal:

```sh
pqpn authorize <CLIENT_PEER_ID> --name laptop --principal alice@CORP.EXAMPLE
```

CLI overrides are also available: `--kuipa-server NAME=URL` (repeatable),
`--kuipa-ca-cert PATH`, `--kuipa-require-fresh-unlock`, `--kuipa-rate-limit N`,
and `--kuipa-fresh-ttl SECS`.

## 2. Client setup (`client.toml`)

Seal the client's `identity.json` while enrolled on the corporate network
(`device,passkey` works pre-VPN without KDC reachability; add `--session-hours`
for roaming reconnects):

```sh
kuipa seal create pqpn --require device,passkey --session-hours 8
kuipa seal device add pqpn --tpm        # or --passkey / --passphrase / --pkcs11
kuipa seal file pqpn ~/.config/pqpn/work/identity.json
shred -u ~/.config/pqpn/work/identity.json
```

Point the client profile at the `.sealed` file:

```toml
server = "vpn.corp.example:8444"
server_peer_id = "<GATEWAY_PEER_ID>"
identity = "work/identity.json.sealed"
ca_cert = "ca.pem"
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

`pqpn` automatically detects the `.sealed` file, relays `kuipa seal open` over
the gateway HTTPS/2 connection, unlocks the key in RAM, and establishes the
tunnel.

## 3. NetworkManager support

`nm-pqpn-service` accepts these additional `vpn.data` keys:

- `kuipa-bin`, `kuipa-passphrase-file`, `kuipa-passkey-pin-file`, `kuipa-request`
- `kuipa-ask-passphrase=yes` — causes `NeedSecrets()` to request `kuipa-passphrase`
  from `NetworkManager` (`vpn.secrets`) and pass it to `kuipa seal open` via a
  mode-`0600` ephemeral file that is wiped and deleted immediately after unlock.

## 4. Protecting the gateway's own keys

On an enrolled IPA host running `pqpn server`, you can also seal the gateway's
own `identity.json`, `kem.json`, and `key.pem` with `kuipa protect` (unsealed
at boot via systemd `ExecStartPre` / `LoadCredential`) so neither client nor
server stores plaintext post-quantum private keys on disk.
