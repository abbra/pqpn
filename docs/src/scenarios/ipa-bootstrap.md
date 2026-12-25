# From blank VM to enrolled fleet member

A new machine in a cloud or branch has no line of sight to the IPA servers and
no credentials except one value in its user-data. This page follows it through
the whole life: **enroll** through the gateway, **switch** to the shared fleet
seal, then run permanently like any host in the
[cloud IPA scenario](ipa-cloud.md). Files: `contrib/examples/ipa-bootstrap/`,
or in `/usr/share/doc/pqpn-doc/examples/ipa-bootstrap/` with the `pqpn-doc` package.

```mermaid
sequenceDiagram
    participant A as Admin
    participant H as New host
    participant G as Gateway
    participant I as IPA
    A->>I: ipa host-add --random (provision-host.sh)
    A->>H: user-data: enrollment string
    H->>G: pqpn connect --tun (enrollment, no identity)
    G->>I: relay kuipa enroll (OTP end-to-end encrypted)
    I-->>H: host keytab + CA (installed locally)
    Note over G: admits the bootstrap tunnel
    H->>I: ipa-client-install over pqpn0
    H->>I: kinit -k, seal device add, seal file (still pqpn0)
    Note over H: writes client.toml, deletes enrollment
    H->>G: pqpn-client.service: opens fleet seal, tunnel as before
```

| Stage | Credential | Admission on the gateway |
|---|---|---|
| 1. Bootstrap | one-time enrollment string (OTP) | `allow_enrollment_*` |
| 2. Steady state | host keytab + TPM, via shared seal `pqpn-vpn` | `allow_seals` |

The gateway is the [ipa-cloud](ipa-cloud.md) one plus three lines:

```toml
{{#include ../../../contrib/examples/ipa-bootstrap/gateway/server.toml:51:56}}
```

The bootstrap tunnel gets the same pushed routes, nftables allow-list and
`deny_cidrs` as every other client, so a host that is still enrolling can reach
only the IPA servers.

## 1. Provision (admin, per host)

```sh
{{#include ../../../contrib/examples/ipa-bootstrap/ipa/provision-host.sh:8:}}
```

Do this once per VM, after `ipa-cloud/ipa/setup.sh` has created the
`vpn-clients` host group and its automember rule. Put the printed string into
the VM's user-data.

## 2. Image (once)

Bake into the VM image, or deliver with configuration management:

`/etc/pqpn/bootstrap.toml`

```toml
{{#include ../../../contrib/examples/ipa-bootstrap/host/bootstrap.toml}}
```

`/usr/local/sbin/pqpn-bootstrap-inner.sh` (run inside the tunnel):

```sh
{{#include ../../../contrib/examples/ipa-bootstrap/host/bootstrap-inner.sh}}
```

`/usr/local/share/pqpn/pqpn-client.service` is the unit from the
[ipa-cloud scenario](ipa-cloud.md).

## 3. First boot (user-data)

```yaml
{{#include ../../../contrib/examples/ipa-bootstrap/host/cloud-init.yaml}}
```

When it finishes the host is an IPA client, `/etc/pqpn/identity.json.sealed`
exists, `pqpn-client.service` is running with the fleet profile, and the
enrollment string and `bootstrap.toml` are gone.

## Verify

```sh
getent passwd admin                                        # SSSD works over pqpn0
systemctl status pqpn-client                                # fleet profile
ls /root/enroll.txt /etc/pqpn/bootstrap.toml                # both gone
```

## Limits

- **Not run end to end.** The configs pass `pqpn server --check` and
  `pqpn connect --check`; the cloud-init flow, `ipa-client-install` inside the
  tunnel and the seal steps were not exercised. For a tested enrollment run, see
  the [FreeIPA CI](../development/ci.md#live-freeipa-integration-testing-ci-freeipa), which then uses a host
  certificate instead of the seal.
- The seal step needs the host to be in `vpn-clients` already. If the automember
  rule has not applied yet (rebuild is asynchronous), `kuipa seal device add`
  fails; the script stops (`set -e`) and the host stays on its bootstrap
  tunnel until the script is rerun.
- A failed run leaves `/root/enroll.txt`. The OTP is single use, so a rerun
  after a successful `kuipa enroll` needs a fresh string (`ipa host-mod
  --random`).
- Until the host has the IPA CA, the gateway's outer TLS certificate cannot be
  verified against it. Use a publicly trusted certificate on the gateway or
  ship the CA as `ca_cert`; otherwise pqpn warns and relies on the pinned
  `server_peer_id`.
- Anyone with a valid enrollment string can open a bootstrap tunnel until it is
  used or expires; keep user-data private and the expiry short.
