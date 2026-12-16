# Certificate and dynamic admission

For large FreeIPA deployments, maintaining a per-device `authorized_peers`
list is unnecessary. `pqpn-server` supports two zero-restart automatic
admission mechanisms that can be used individually or combined.

## 1. FreeIPA CA-signed ML-DSA client certificates (`client_ca`)

When FreeIPA's CA issues ML-DSA-65 or ML-DSA-87 certificates (for example via
`ipacta`), enrolled hosts and users can authenticate directly with their
certificate chain and ML-DSA private key.

### Gateway configuration

```toml
client_ca = "/etc/ipa/ca.crt"
allowed_san_suffixes = [".ipa.test"]
# Set true to ALSO require a matching kuipa fresh unlock on the same connection:
require_cert_kuipa_match = false
```

On every `ClientHello`, `pqpn-server`:

1. Verifies the X.509 certificate chain against `client_ca` using OpenSSL
   `X509StoreCtx` (checking signatures, validity window, and trust chain).
2. Confirms that the leaf certificate's ML-DSA public key equals
   `ClientHello.client_identity_pk` (the key proven by `ClientFinish`'s
   ML-DSA signature over the handshake transcript).
3. Checks that a DNS SAN or subject CN matches `allowed_san_suffixes`.
4. If `require_cert_kuipa_match = true`, verifies that the same HTTPS/2
   connection recently completed a `200 OK` `kuipa` unlock for a principal
   matching the certificate's SAN/CN/email.

### Client setup

Request an ML-DSA-65 host certificate from FreeIPA:

```sh
openssl genpkey -algorithm ML-DSA-65 -out /etc/pqpn/host.key
chmod 600 /etc/pqpn/host.key
openssl req -new -key /etc/pqpn/host.key \
  -subj "/CN=$(hostname -f)" \
  -addext "subjectAltName=DNS:$(hostname -f)" \
  -out /etc/pqpn/host.csr
ipa cert-request /etc/pqpn/host.csr \
  --principal="host/$(hostname -f)" \
  --certificate-out=/etc/pqpn/host.crt
```

Connect using the PKCS#8 PEM private key (plaintext or `kuipa`-sealed) and
certificate chain:

```sh
pqpn connect \
  --server vpn.ipa.test:8444 \
  --server-peer-id "<GATEWAY_PEER_ID>" \
  --identity /etc/pqpn/host.key \
  --client-cert /etc/pqpn/host.crt \
  --netns -- ip -4 addr show pqpn0
```

## 2. Dynamic `kuipa` seal, realm, and device admission

Instead of listing individual `PeerId`s, `pqpn-server` can admit any peer
that completes a fresh `200 OK` `kuipa` seal unlock on the same HTTPS/2
connection matching explicit security bindings:

```toml
[kuipa]
ca_cert = "/etc/ipa/ca.crt"
require_fresh_unlock = true
allow_seals = ["0123456789abcdef0123456789abcdef"]  # optional: dedicated VPN SealId(s)
allow_realms = ["IPA.TEST"]                          # optional: allowed Kerberos realm(s)
require_device = true                                # require registered 32B device_id in IPEQ
min_ipeq_version = 1                                 # 1 = device/ticket, 2 = approval, 3 = passkey

[kuipa.servers]
"master1.ipa.test" = "https://master1.ipa.test"
```

When `kuipad` returns `200 OK`, `pqpn-server` records
`(principal, seal_id, device_id, version, timestamp)` on that connection.
Admitting only unlocks with a registered hardware `device_id` (and optionally
a specific VPN `SealId` or `min_ipeq_version = 3` for FIDO2 passkey
assertions) ensures that only approved devices and authentication factors can
enter the VPN.
