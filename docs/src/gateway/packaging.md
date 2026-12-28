# Packaging and SELinux

## RPM packages and COPR

Fedora and RHEL 10 packages are published to COPR [`abbra/pqpn`](https://copr.fedorainfracloud.org/coprs/abbra/pqpn/)
(using [`abbra/rust-deps`](https://copr.fedorainfracloud.org/coprs/abbra/rust-deps/)
for Rust dependencies):

| Subpackage | Contents |
|---|---|
| `pqpn` | `/usr/bin/pqpn` client & CLI binary + shell completions |
| `pqpn-server` | `pqpn-server.service`, `pqpn-server` wrapper, `sysusers`/`tmpfiles`, `server.toml.example`, and the confined `pqpn_t` SELinux policy module |
| `pqpn-screenshare-host` | `pqpn-screenshare.service`, `pqpn-screenshare.slice`, `pqpn-screenshare-host` wrapper, `pqpn-sandbox` `sysusers`/`tmpfiles`, `host.toml.example`, rootless Podman headless GNOME 51 (`Containerfile.gnome`, native `IronRDP`) and Weston (`Containerfile`) sandbox definitions, and the separate `pqpn_screenshare_t` SELinux policy module |
| `NetworkManager-pqpn` | `nm-pqpn-service` D-Bus plugin, `libnm` plugin, and the `pqpn_nm` SELinux policy module |
| `NetworkManager-pqpn-gnome` | GTK3/GTK4 `libnm` editor modules for GNOME Settings and `nm-connection-editor` |
| `pqpn-editor` | Standalone GTK4/Qt6 desktop profile manager (`pqpn-editor`), including the integrated GTK4/GStreamer `IronRDP` viewer for `pqpn screenshare` |
| `pqpn-doc` | This manual as HTML and the example configurations of the [scenarios](../scenarios/overview.md), in `/usr/share/doc/pqpn-doc/` |

## SELinux policy (`pqpn_t`)

The `pqpn-server` package installs a policy module that defines a confined
domain `pqpn_t`:

- **Ports:** `8444/tcp` (`pqpn_port_t`) and `443/tcp` (`http_port_t`). For another
  port, label it with `semanage port -a -t pqpn_port_t -p tcp PORT`.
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

## Screenshare host confinement (`pqpn_screenshare_t`)

The optional `pqpn-screenshare-host` package isolates `pqpn screenshare host`
into its own unprivileged account (`pqpn-sandbox`), resource-capped slice
(`pqpn-screenshare.slice`), and SELinux domain (`pqpn_screenshare_t`), leaving
`pqpn_t` and `/etc/pqpn` completely untouched:

- **File contexts:**
  - `/usr/libexec/pqpn-screenshare-host` → `pqpn_screenshare_exec_t`
  - `/etc/pqpn-screenshare(/.*)?` → `pqpn_screenshare_etc_t`
  - `/var/lib/pqpn-screenshare(/.*)?` → `pqpn_screenshare_var_lib_t`
  - `/run/pqpn-screenshare(/.*)?` → `pqpn_screenshare_var_run_t`
- **Network & `kuipa` access:** outbound TCP connections are allowed to
  `http_port_t`, `pqpn_port_t`, and unreserved ports (so a peer host without
  `pqpn-server` installed can reach remote gateways on `8444/tcp` or custom
  ports, or bridge local loopback RDP daemons such as `gnome-remote-desktop`
  / `krdp`), plus loopback ephemeral sockets for the `kuipa` pre-auth recovery
  shim and SSSD KCM / `/var/lib/ipa-client/ku` read access for shared fleet
  seal unlocks.
- **Rootless Podman (`Delegate=yes`, `DelegateSubgroup=agent`):** systemd
  delegates the `pqpn-screenshare.service` cgroupv2 subtree inside
  `pqpn-screenshare.slice` to `pqpn-sandbox`, so rootless `crun` enforces
  per-sandbox `--memory`, `--cpus`, and `--pids-limit` with zero host
  capabilities. Grant subordinate UIDs/GIDs to `pqpn-sandbox`
  (`usermod --add-subuids 200000-265535 --add-subgids 200000-265535 pqpn-sandbox`)
  and validate readiness with `sudo -u pqpn-sandbox pqpn screenshare host --check --host-config /etc/pqpn-screenshare/host.toml`.

To build the packages yourself, see
[Building from source](../development/building.md#rpm-packages).
