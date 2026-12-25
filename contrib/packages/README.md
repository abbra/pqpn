# Fedora / EPEL RPM Packaging for pqpn

This directory builds the Fedora and EPEL 10 RPMs for the `pqpn` workspace:
a hand-maintained spec template (`pqpn.spec.in`), source and vendor tarball
helpers, and a `system-crates.txt` manifest matching `kuipa`'s packaging layout.

`pqpn.spec.in` is the maintained file. `pqpn.spec` is generated from it by
`make spec` / `make srpm` and is not committed.

## Quick Start

```sh
sudo dnf install rpm-build rpmlint mock cargo-vendor-filterer

make -C contrib/packages sources     # source tarball + vendor tarball [needs network]
make -C contrib/packages srpm        # pqpn-<version>-1.<date>.git<sha>.fcNN.src.rpm
make -C contrib/packages lint        # rpmlint on the generated spec
make -C contrib/packages mock        # rebuild in mock with abbra/rust-deps
```

## Subpackages

| Package | Contents |
|---|---|
| `pqpn` | `/usr/bin/pqpn`, bash/zsh/fish completions |
| `pqpn-server` | `/usr/libexec/pqpn-server`, `pqpn-server.service`, `sysusers.d/pqpn.conf`, `tmpfiles.d/pqpn.conf`, `/etc/pqpn/server.toml.example`, `pqpn.pp` SELinux module |
| `NetworkManager-pqpn` | `/usr/libexec/nm-pqpn-service`, `nm-pqpn-service.name`, D-Bus policy, `libnm-vpn-plugin-pqpn.so`, `pqpn_nm.pp` SELinux module |
| `NetworkManager-pqpn-gnome` | `libnm-gtk4-vpn-plugin-pqpn-editor.so` (and `libnm-gtk3-vpn-plugin-pqpn-editor.so` on Fedora) |
| `pqpn-editor` | Standalone GTK4/Libadwaita and PyQt6 desktop editor (`/usr/bin/pqpn-editor`, `/usr/share/pqpn/pqpn_gui/`, `.desktop` entry) |
| `pqpn-doc` | HTML manual (`/usr/share/doc/pqpn-doc/html/`) and example configurations (`/usr/share/doc/pqpn-doc/examples/`) (`noarch`) |

## Build Switches

| Switch | Default | Effect |
|---|---|---|
| `check` | on | Run workspace Rust tests and `desktop-file-validate` |
| `selinux` | on | Compile and install `pqpn.pp` and `pqpn_nm.pp` SELinux policy modules |
| `nm` | on | Build `NetworkManager-pqpn` (and `NetworkManager-pqpn-gnome`) |
| `nm_gnome` | on | Build GTK4/GTK3 `libnm` editor modules |
| `gtk3` | on (Fedora), off (RHEL 10) | Build GTK3 `libnm` editor module |
| `editor` | on | Package standalone `pqpn-editor` GUI (`noarch`) |
| `doc` | on | Build the manual with `mdbook` and package `pqpn-doc` |

## COPR Setup (`abbra/pqpn`)

`pqpn` links `native-ossl`, `native-ossl-sys`, and `rustls-native-ossl`, which
are built in [abbra/rust-deps](https://copr.fedorainfracloud.org/coprs/abbra/rust-deps/).
The `abbra/pqpn` COPR project configures `copr://abbra/rust-deps` as an
Additional repo (matching `abbra/pqc`), so submitting an SRPM needs no extra
chroot configuration:

```sh
make -C contrib/packages copr-build COPR=abbra/pqpn
```
