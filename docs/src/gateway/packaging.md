# Packaging and SELinux

## RPM packages and COPR

Fedora and RHEL 10 packages are built from `contrib/packages/pqpn.spec.in`
and published to COPR [`abbra/pqpn`](https://copr.fedorainfracloud.org/coprs/abbra/pqpn/)
(using [`abbra/rust-deps`](https://copr.fedorainfracloud.org/coprs/abbra/rust-deps/)
for Rust dependencies):

| Subpackage | Contents |
|---|---|
| `pqpn` | `/usr/bin/pqpn` client & CLI binary + shell completions |
| `pqpn-server` | `pqpn-server.service`, `pqpn-server` wrapper, `sysusers`/`tmpfiles`, `server.toml.example`, and the confined `pqpn_t` SELinux policy module |
| `NetworkManager-pqpn` | `nm-pqpn-service` D-Bus plugin, `libnm` plugin, and the `pqpn_nm` SELinux policy module |
| `NetworkManager-pqpn-gnome` | GTK3/GTK4 `libnm` editor modules for GNOME Settings and `nm-connection-editor` |
| `pqpn-editor` | Standalone GTK4/Qt6 desktop profile manager (`pqpn-editor`) |

### Building an SRPM locally

```sh
make -C contrib/packages srpm
```

This creates the source tarball from `HEAD`, generates `pqpn.spec` from
`pqpn.spec.in`, and writes `pqpn-<version>-<release>.src.rpm` into
`contrib/packages/`.

## SELinux policy (`pqpn_t`)

The `pqpn-server` package installs a policy module that defines a confined
domain `pqpn_t` in
`contrib/selinux/pqpn.te`:

- **Transition under `NoNewPrivileges=yes`:** uses
  `init_nnp_daemon_domain(pqpn_t)` so `systemd` transitions `pqpn-server`
  from `init_t` into `pqpn_t` even with `NoNewPrivileges=yes` enabled.
- **Ports:** registers `8444/tcp` as `pqpn_port_t` in `%post server` and
  also allows binding `http_port_t` (`443/tcp`).
- **File contexts:**
  - `/usr/libexec/pqpn-server` → `pqpn_exec_t`
  - `/etc/pqpn(/.*)?` → `pqpn_etc_t`
  - `/var/lib/pqpn(/.*)?` → `pqpn_var_lib_t`
  - `/run/pqpn(/.*)?` → `pqpn_var_run_t`
- **FreeIPA / `kuipa` access:** read access to `/etc/ipa/ca.crt` and outbound
  HTTPS/Unix socket connections to `kuipad`.

Verify confinement on a running gateway:

```sh
ps -eo pid,label,comm | grep pqpn
# <pid> system_u:system_r:pqpn_t:s0     pqpn
sudo ausearch -m avc,user_avc -ts recent </dev/null
```

## `systemd` hardening (`ProtectSystem=strict`)

`pqpn-server.service` runs with `ProtectSystem=strict`, `ProtectHome=yes`,
`PrivateTmp=yes`, `NoNewPrivileges=yes`, and `ReadWritePaths=/var/lib/pqpn /run/pqpn`,
making it compatible with both current Fedora releases and `systemd >= 263`
(where `/run` and `/tmp` are mounted read-only under `ProtectSystem=strict`).
