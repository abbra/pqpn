# Testing and FreeIPA CI

## Unit and integration tests

```sh
cargo clippy --workspace --lib --bins -- -D warnings
cargo test --workspace --lib --bins
```

The repository enforces zero `#[allow(clippy::...)]` suppressions in
`crates/` and `unsafe_code = "forbid"` in every crate except `pqpn-tun`.

## Live FreeIPA integration testing (`ci-freeipa`)

`contrib/ci/freeipa/` contains scenarios and end-to-end test scripts for
running real multi-VM FreeIPA 4.14 + `kuipad` + `pqpn` clusters (with
`SELinux=Enforcing` and vTPM):

- `contrib/ci/freeipa/pqpn-ipa-f43.yaml` — Fedora 43 preset (`master1`,
  `client1` gateway, `client2` vTPM client).
- `contrib/ci/freeipa/pqpn-ipa-rawhide.yaml` — Fedora Rawhide preset (tests
  `systemd >= 263` `ProtectSystem=strict` hardening).
- `contrib/ci/freeipa/test-kuipa-relay.sh` — end-to-end test verifying
  `kuipa`-sealed client identity relay, `nftables`-enforced no-line-of-sight
  isolation, tunnel establishment, and zero SELinux AVC denials.

### Building the documentation locally

```sh
# Build static HTML into docs/book/
mdbook build docs

# Live preview in browser
mdbook serve docs --open
```
