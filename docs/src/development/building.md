# Building from source

Ready-made packages are listed in the [Quick start](../quickstart.md), which also
shows how to build the `pqpn` command alone.

## Workspace

```sh
sudo dnf install cargo gcc clang-devel pkgconf-pkg-config openssl-devel
cargo build --release
cargo test --workspace
```

Release builds use thin LTO and one codegen unit (`[profile.release]`). For a
dedicated gateway, `RUSTFLAGS="-C target-cpu=native"` lets the compiler use all
CPU features of the build host. [Testing](ci.md) describes the checks a change
must pass.

### Coding conventions & typestate rule

New Rust code follows the rules in `AGENTS.md` at the repository root:

- **Typestate pattern (mandatory):** Model protocol handshakes, transfer
  lifecycles, broker phases, and consuming finalizers with compile-time
  typestates (`PhantomData<S>` + sealed state traits or disjoint phase enums)
  and validated newtypes so invalid states cannot be represented.
- **Fail-closed & `#![forbid(unsafe_code)]`:** Intersect capabilities with
  gateway ceilings, use bounded channels on network paths, and never recover
  poisoned locks across coupled state.
- **Zero clippy suppressions:** Fix pedantic lints directly rather than adding
  `#[allow(clippy::...)]` / `#[expect(clippy::...)]`.
- **Minimal atomic signed-off commits (`git commit -s`).**

## NetworkManager plugin

Run once as root to register the service for `nmcli`:

```sh
sudo pqpn nm install
sudo systemctl reload dbus
sudo systemctl restart NetworkManager
```

GNOME Settings and `nm-connection-editor` also need the `libnm` plugin and its GTK
editor modules:

```sh
cmake -S nm-plugin -B build
cmake --build build
sudo cmake --install build
```

Restart NetworkManager and reopen GNOME Settings afterwards.

## Desktop editor

`./desktop/pqpn-editor` runs from the repository. It needs `python3-qrcode`, and
either GTK 4 with Libadwaita and `librsvg2`, or PyQt6 with `qt6-qtsvg`.

## RPM packages

The spec file is generated from `contrib/packages/pqpn.spec.in`, and the SELinux
policy is in `contrib/selinux/`.

```sh
make -C contrib/packages srpm
```

This creates the source tarball from `HEAD`, generates `pqpn.spec` from
`pqpn.spec.in`, and writes `pqpn-<version>-<release>.src.rpm` into
`contrib/packages/`.

The policy uses `init_nnp_daemon_domain(pqpn_t)`, so that `systemd` can move
`pqpn-server` from `init_t` into `pqpn_t` even with `NoNewPrivileges=yes`. The
`%post server` script registers `8444/tcp` as `pqpn_port_t`.

## OpenWrt packages

The package definitions are in `contrib/openwrt/feed/`.

The build runs in a self-contained Podman container using the official OpenWrt
25.12.0 `mediatek/filogic` SDK and a cross-compiled static OpenSSL 4.0.4:

```sh
./contrib/ci/openwrt-build.sh packages   # builds binary + both .apk and .ipk
./contrib/ci/openwrt-build.sh ipk        # fast path: binary + .ipk only
```

Artifacts are written to:

- `target/openwrt/aarch64/pqpn` — static `aarch64` binary
- `target/openwrt/packages/pqpn-*.apk` & `luci-app-pqpn-*.apk` (OpenWrt 25.12+)
- `target/openwrt/packages/pqpn_*_aarch64_cortex-a53.ipk` & `luci-app-pqpn_*_all.ipk` (OpenWrt 21.02–24.10 / GL.iNet 4.x)

> **Note:** `pqpn` is compiled statically against OpenSSL and musl, so it has
> zero runtime shared-library dependencies beyond kernel TUN support (`kmod-tun`)
> and CA certificates (`ca-bundle`).

For an older GL.iNet build with another `opkg print-architecture` tag, repackage the
binary with `IPK_ARCH=<tag> ./contrib/openwrt/mkipk.sh`.

## Android app

Only `podman` is needed; the image holds the NDK, Rust targets and Gradle.

```sh
./contrib/ci/android-build.sh apk       # debug APK
./contrib/ci/android-build.sh release   # R8-minified APK (unsigned without a keystore)
./contrib/ci/android-build.sh bundle    # release AAB for the Play Store
```

Signing uses `PQPN_KEYSTORE` (host path), `PQPN_KEYSTORE_PASSWORD`,
`PQPN_KEY_ALIAS` (default `pqpn`) and `PQPN_KEY_PASSWORD`. An end-to-end test
on an x86_64 emulator (needs `/dev/kvm`) is `./contrib/ci/android-emulator-test.sh`;
set `VARIANT=release` to test the release APK.

## Browser extension

See [Browser extension internals](browser-extension.md#building-with-selected-apps---apps).

## Documentation

```sh
# Build static HTML into docs/book/
mdbook build docs

# Live preview in browser
mdbook serve docs --open
```
