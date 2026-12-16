# Bootstrapping unenrolled hosts

Newly provisioned hosts often have **no direct network line of sight** to
internal FreeIPA servers — only reachability to an edge `pqpn-server` gateway.
With `kuipa` enrollment-string bootstrap admission, an unenrolled host can
enroll into FreeIPA and open a bootstrap VPN session in a single step,
without pre-existing keys, certificates, or `authorized_peers` entries.

## Sequence

```mermaid
sequenceDiagram
    participant H as Unenrolled Host<br/>(pqpn connect)
    participant K as kuipa enroll (local)
    participant G as pqpn-server (Edge)
    participant I as kuipad (Internal IPA)

    H->>G: TLS 1.3 + HTTP/2 connect
    H->>G: GET /pqpn/v1/kuipa/servers
    G-->>H: master1.ipa.test
    H->>K: kuipa enroll --server master1.ipa.test<br/>--enrollment-file enroll.txt --ldap-otp<br/>(KUIPA_ENDPOINTS -> 127.0.0.1:P)
    K->>G: GET /pqpn/v1/kuipa/master1.ipa.test/adv?anchor=...
    G->>I: GET /ipa/ku/adv?anchor=...
    I-->>K: Signed realm advertisement (verified against anchor)
    K->>G: POST /pqpn/v1/kuipa/master1.ipa.test/join/{kid} (IPJQ)
    G->>I: Forward validated IPJQ (OTP/voucher ML-KEM encrypted)
    I-->>G: 200 OK (ML-KEM encrypted keytab + CA certs)
    Note over G: Records (realm, fqdn, auth_type, now)<br/>on this HTTPS/2 connection
    G-->>K: 200 OK (installs /etc/krb5.keytab & /etc/ipa/ca.crt)
    H->>G: POST /pqpn/v1/tunnel (ephemeral ML-DSA identity)
    Note over G: Admits via allow_enrollment_realms + suffixes
    G-->>H: Bootstrap VPN tunnel established (L3 access to IPA)
```

## Security properties

- **End-to-end encrypted credentials:** the host OTP or ML-DSA voucher inside
  `IPJQ` and the returned host keytab remain ML-KEM encrypted end-to-end
  between the enrolling host and `kuipad`. `pqpn-server` never sees them.
- **Cryptographic admission proof:** `pqpn-server` admits `/pqpn/v1/tunnel`
  **only** after upstream `kuipad` returns `200 OK` for `POST /ipa/ku/join/{kid}`
  on that exact HTTPS/2 connection within `fresh_unlock_ttl_secs`.
- **Opt-in & scoped:** bootstrap admission is disabled by default and
  explicitly scoped by `allow_enrollment_realms`, `allow_enrollment_suffixes`,
  and `allow_enrollment_auth_types`.

## 1. Gateway configuration

```toml
[kuipa]
ca_cert = "/etc/ipa/ca.crt"
allow_enrollment_realms = ["IPA.TEST"]
allow_enrollment_suffixes = [".ipa.test"]
allow_enrollment_auth_types = ["otp", "voucher"]
fresh_unlock_ttl_secs = 120

[kuipa.servers]
"master1.ipa.test" = "https://master1.ipa.test"
```

## 2. Generate the enrollment string on FreeIPA

```sh
ipa host-add laptop42.ipa.test --random --force
```

FreeIPA prints the `kuipa` enrollment string:

```text
Enrollment string: ipa-ku1:IPA.TEST:<anchor_thumbprint>:<expiry>:<otp>
```

Save it to a mode-`0600` file on the unenrolled host (for example, via
cloud-init or provisioning automation).

## 3. Bootstrap and finish IPA enrollment

On the unenrolled host (no `--identity` or `--kuipa-enroll-server` needed):

```sh
pqpn connect \
  --server vpn.ipa.test:8444 \
  --server-peer-id "<GATEWAY_PEER_ID>" \
  --kuipa-enrollment-file /root/enroll.txt \
  --netns -- ipa-client-install --unattended \
    --keytab=/etc/krb5.keytab \
    --server=master1.ipa.test \
    --domain=ipa.test \
    --realm=IPA.TEST \
    --ca-cert-file=/etc/ipa/ca.crt
```

For voucher-based CI or ephemeral host provisioning, pass
`--kuipa-voucher-file /path/to/voucher.txt` alongside
`--kuipa-enrollment-file`.

Once `ipa-client-install` finishes (and optionally requests an ML-DSA-65 host
certificate), subsequent connections use
[certificate or `kuipa`-sealed authentication](dynamic-admission.md).
