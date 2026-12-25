# Authorizing clients

`pqpn-server` evaluates its authorization paths in order on every
`/pqpn/v1/tunnel` handshake — **none of them require restarting the gateway**:

```mermaid
flowchart TD
    Hello["ClientHello (peer_id, optional X.509 cert chain)"] --> Static{"In authorized_peers<br/>(live-reloaded)?"}
    Static -->|Yes| FreshCheck{"kuipa principal bound or<br/>require_fresh_unlock?"}
    FreshCheck -->|Pass| Admit["Admit into VPN tunnel"]
    FreshCheck -->|Fail| Reject["Reject"]
    Static -->|No| Cert{"client_ca configured<br/>and cert chain present?"}
    Cert -->|Yes| VerifyCert["Verify ML-DSA X.509 chain,<br/>leaf pubkey == client_identity_pk,<br/>SAN/CN suffix, optional kuipa match"]
    VerifyCert -->|Pass| Admit
    VerifyCert -->|Fail| Reject
    Cert -->|No| Seal{"Fresh 200 OK kuipa unlock<br/>matching allow_seals / allow_realms?"}
    Seal -->|Yes| Admit
    Seal -->|No| Enroll{"Fresh 200 OK kuipa join<br/>matching allow_enrollment_realms?"}
    Enroll -->|Yes| Admit
    Enroll -->|No| Reject
```

## 0. One-time invites (recommended for phones)

An invite is a single `pqpn://join?...` link (also shown as a QR code when
`qrencode` is installed) that carries the gateway address, its `PeerId`, an
optional certificate, and a one-time token. The device generates its own key,
sends its `PeerId` with the token, and is authorized immediately: no copying of
IDs and no restart.

Enable it once in `server.toml` with a directory the gateway can write
(`/var/lib/pqpn/join` for the packaged unit):

```toml
join_dir = "/var/lib/pqpn/join"
```

Then, per device:

```sh
pqpn invite --server vpn.example.com:8444 --name alice-phone --ttl 15
# self-signed certificate: embed it so the device can verify the gateway
pqpn invite --server vpn.example.com:8444 --ca-cert /etc/pqpn/cert.pem

# on a computer instead of a phone; asks for the link
pqpn join
```

In scripts, pipe the link and the answer to standard input. `printf` is part of the
shell, so the link does not show up in the list of processes:

```sh
printf '%s\nyes\n' "$PQPN_INVITE" | pqpn join --name ci
```

- With `--ca-cert`, each certificate is embedded as `ca=<base64url DER>`
  (unpadded; several are comma-separated). A self-signed gateway certificate
  makes the link about 630 characters, which a phone camera scans as a QR code
  without trouble. Links from older builds that carried `ca=` as hex-encoded
  PEM are no longer accepted; mint a new one.
- A token works once and expires after `--ttl` minutes (default 60). Only its
  hash is stored in `join_dir/tokens`.
- Devices that joined are listed in `join_dir/peers` (`authorized_peers`
  format, labelled with `--name`). To take a device's access away, use
  [`pqpn manage peers revoke`](managing.md#block-a-lost-or-stolen-device).
- The join request is not covered by the post-quantum handshake, so devices
  send it only over a TLS connection that verifies: against the embedded
  certificate, or the system roots. Certificates made by older
  `pqpn init server` releases are marked as CAs and are refused as an
  embedded trust anchor; regenerate them with the current `init server`.
- Tokens have 128 bits of entropy; the endpoint has no rate limit.

## 1. Live-reloaded `authorized_peers` file

Add a peer at any time:

```sh
pqpn authorize <CLIENT_PEER_ID> --name laptop
# With optional kuipa principal binding:
pqpn authorize <CLIENT_PEER_ID> --name laptop --principal alice@IPA.TEST
```

The running `pqpn server` reloads `allow_peers_file` automatically:

- **On `SIGHUP`:** `sudo systemctl reload pqpn-server.service` (immediate).
- **On file `mtime` change:** polled every 2 seconds automatically.

Both peer IDs and `principal=` bindings are swapped atomically without
dropping existing tunnels. Removing a line closes that peer's tunnel, but a
certificate or kuipa may still admit it. To keep a device out whatever admits it,
[suspend or revoke it](managing.md#block-a-lost-or-stolen-device).

## 2. FreeIPA / CA-signed ML-DSA client certificates

For FreeIPA-enrolled fleets (with an ML-DSA-65/87 CA), authorize every
enrolled host or user automatically by configuring `client_ca`:

```toml
client_ca = "/etc/ipa/ca.crt"
allowed_san_suffixes = [".ipa.test"]
require_cert_kuipa_match = false   # set true to also require matching kuipa unlock
```

To refuse revoked certificates, point `client_crl` at a CRL file from the same CA
(PEM or DER; for FreeIPA, fetch it from the CA's CRL URL with a cron job or timer
and replace the file):

```toml
client_crl = "/etc/pqpn/ipa.crl"
```

The gateway re-reads the file within 10 s of a change. This **fails closed**: it
refuses to start if the file is missing or invalid, and once a CRL is set a
certificate is rejected if it is listed, if the CRL has expired (past its
`nextUpdate`), or if the CRL was not issued by the certificate's CA. So keep the
file fresh: a stale CRL locks every certificate-admitted client out. A new CRL
that fails to parse is logged and the previous one stays in force until it
expires. Only the leaf is checked, not intermediate CAs. Revocation applies to
new handshakes; a tunnel that is already up stays up until it reconnects.

See [Certificate and dynamic admission](../kuipa/dynamic-admission.md) for
full details and client commands.

## 3. Dynamic `kuipa` seal / realm / device admission

Authorize roaming users based on a fresh `200 OK` `kuipa` recovery on the
same HTTPS/2 connection, bound to specific VPN `SealId`s, realms, registered
hardware device keys, and minimum `IPEQ` factor levels:

```toml
[kuipa]
allow_seals = ["0123456789abcdef0123456789abcdef"]
allow_realms = ["IPA.TEST"]
require_device = true
min_ipeq_version = 1    # 1 = device/ticket, 2 = approval, 3 = passkey
```

See [Certificate and dynamic admission](../kuipa/dynamic-admission.md).

## 4. Bootstrap admission via `kuipa` enrollment string

Allow unenrolled hosts with no direct line of sight to IPA servers to enroll
via `POST /ipa/ku/join/{kid}` through the gateway relay and immediately open
a bootstrap VPN session:

```toml
[kuipa]
allow_enrollment_realms = ["IPA.TEST"]
allow_enrollment_suffixes = [".ipa.test"]
allow_enrollment_auth_types = ["otp", "voucher"]
```

See [Bootstrapping unenrolled hosts](../kuipa/bootstrap.md).
