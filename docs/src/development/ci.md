# Testing and FreeIPA CI

To build PQPN itself, see [Building from source](building.md).

## Local CI runner

Run the full local CI pipeline (mirroring `.github/workflows/ci.yml` and
`.github/workflows/docs.yml`):

```sh
./contrib/ci/local-ci.sh all
./contrib/ci/local-ci.sh --list
./contrib/ci/local-ci.sh build fmt clippy test
```

## Unit and integration tests

```sh
cargo clippy --workspace --lib --bins -- -D warnings
cargo test --workspace --lib --bins
```

The repository enforces zero `#[allow(clippy::...)]` suppressions in
`crates/` and `unsafe_code = "forbid"` in the core crates (`pqpn-crypto`,
`pqpn-proto`, `pqpn-transport`, `pqpn-client`, `pqpn-screenshare`,
`pqpn-browser`); `pqpn-tun`, `pqpn-android`, and `pqpn-cli` wrap narrow OS/FFI
syscalls with `SAFETY:` comments.

`crates/pqpn-cli/tests/fronting_proxy_e2e.sh` runs the
[fronting proxy](../scenarios/fronting-proxy.md) examples in podman
(`./contrib/ci/local-ci.sh fronting-e2e`). With `CLIENT_CA=1` it checks certificate
admission, and that the same key without a certificate is refused.

## Browser, Android, and formal verification suites

- **Browser extension tests** (`browser/tests/`, `browser/background.test.cjs`):
  run by the `browser-test` CI job, or with
  `node --test browser/tests/*.test.mjs browser/background.test.cjs` (plus `./browser/demo.sh` for interactive local demos).
- **Android APK & emulator E2E**: `./contrib/ci/android-build.sh apk|release`
  and `./contrib/ci/android-emulator-test.sh` (plus `android-iperf.sh`).
- **Tamarin symbolic proofs**: `./contrib/tamarin/prove.sh` (62 lemmas across
  `handshake.spthy`, `rekey.spthy`, `replay.spthy`, `join.spthy`,
  `join_lifecycle.spthy`, and `direct_grant.spthy`).

## Live FreeIPA integration testing (`ci-freeipa`)

`contrib/ci/freeipa/` contains scenarios and end-to-end test scripts for
running real multi-VM FreeIPA 4.14 + `kuipad` + `pqpn` clusters (with
`SELinux=Enforcing` and vTPM):

- `contrib/ci/freeipa/pqpn-ipa-f43.yaml` — Fedora 43 preset (`master1`,
  `client1` gateway, `client2` vTPM client).
- `contrib/ci/freeipa/pqpn-ipa-rawhide.yaml` — Fedora Rawhide preset (tests
  `systemd >= 263` `ProtectSystem=strict` hardening).
- `contrib/ci/freeipa/test-pqpn-kuipa.sh` — end-to-end test verifying
  `kuipa`-sealed client identity relay, `nftables`-enforced no-line-of-sight
  isolation, tunnel establishment, and zero SELinux AVC denials.
- `contrib/ci/freeipa/test-pqpn-bootstrap.sh` — full zero-line-of-sight
  bootstrap demo: unenrolls `client2`, blocks all direct traffic to `master1`,
  bootstraps via `kuipa` enrollment string + `pqpn connect --tun`, runs
  `ipa-client-install`, requests an ML-DSA-65 host certificate, starts
  persistent `pqpn-client.service`, and verifies SSSD, `kinit`, `ipa`, and
  GSSAPI SSH 100% over `pqpn0`.
- `contrib/ci/freeipa/pqpn-screenshare.yaml` &
  `contrib/ci/freeipa/test-pqpn-screenshare.sh` — multi-VM Fedora 45 screenshare
  validation covering rootless Podman sandboxes, peer-to-peer pure-PQC
  `IronRDP` + `MutterDesktopBridge`, shared `kuipa` fleet seals, TOFU,
  `--shadow` / `--takeover`, policy enforcement, and 0 SELinux AVCs across
  `pqpn_t`, `pqpn_nm_t`, and `pqpn_screenshare_t`.
