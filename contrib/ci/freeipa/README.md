# FreeIPA Integration Testing (`ci-freeipa`)

This directory contains `ci-freeipa` scenarios and helpers for testing `pqpn`
against a real FreeIPA + `kuipad` deployment under `SELinux=enforcing`.

## Topology (`pqpn-ipa.yaml`)

- **`master1`** — FreeIPA master with `ipacta` (ML-DSA-65 CA) and `kuipad` from
  COPR [`abbra/pqc`](https://copr.fedorainfracloud.org/coprs/abbra/pqc/).
- **`client1`** — IPA-enrolled host running `pqpn-server.service` (confined in
  `pqpn_t`) configured with `[kuipa]` relay to `https://master1.ipa.test`.
- **`client2`** — Roaming client (with emulated vTPM 2.0) running `pqpn` and
  `NetworkManager-pqpn` (confined in `pqpn_nm_t`), unlocking a `kuipa`-sealed
  identity through `client1`'s pre-auth relay while direct access to
  `master1:443` is blocked.

## Quick Start

```sh
# 1. Boot the Fedora 45 VMs with abbra/pqc + abbra/pqpn enabled:
freeipa-env up contrib/ci/freeipa/pqpn-ipa.yaml --workdir ~/tmp/pqpn-ipa

# 2. (Optional) Build RPMs from the local checkout and upgrade all VMs:
contrib/ci/freeipa/build-rpms.sh ~/tmp/pqpn-rpms
contrib/ci/freeipa/upgrade-pqpn.sh ~/tmp/pqpn-ipa ~/tmp/pqpn-rpms

# 3. Install FreeIPA + kuipad on master1 and enroll client1/client2:
freeipa-env run contrib/ci/freeipa/pqpn-ipa.yaml --workdir ~/tmp/pqpn-ipa

# 4. Run the pqpn + kuipa seal relay + SELinux enforcing end-to-end test:
contrib/ci/freeipa/test-pqpn-kuipa.sh ~/tmp/pqpn-ipa

# 5. Collect logs and tear down the VMs:
freeipa-env down contrib/ci/freeipa/pqpn-ipa.yaml --workdir ~/tmp/pqpn-ipa
```
