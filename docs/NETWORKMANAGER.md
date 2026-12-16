# NetworkManager Integration (Linux Desktop)

`pqpn` ships a native `NetworkManager` VPN plugin (`nm-pqpn-service`) so Linux
desktops (GNOME, KDE Plasma, `nm-applet`, `nmcli`) can start, stop, and manage
PQPN tunnels alongside Wi-Fi and Ethernet — with full OS-level L3 routing, DNS,
and host-route protection handled automatically by `NetworkManager`.

> **Privileged vs. rootless:** `NetworkManager` runs `nm-pqpn-service` as `root`
> so it can create a host-wide TUN interface (`pqpn0`) and let `NetworkManager`
> manage the system routing table and DNS. If you don't have root or want
> per-command isolation, use `pqpn connect --netns` instead.

## 1. Install the plugin (once, as root)

Build or install the `pqpn` binary in a permanent location (such as
`/usr/local/bin/pqpn` or `/usr/bin/pqpn`), then run:

```sh
sudo pqpn nm install
sudo systemctl reload dbus
sudo systemctl restart NetworkManager
```

This installs:

- `/usr/lib/NetworkManager/VPN/nm-pqpn-service.name` — registers the `pqpn` VPN
  service type (`org.freedesktop.NetworkManager.pqpn`, multiple simultaneous
  connections supported).
- `/usr/share/dbus-1/system.d/nm-pqpn-service.conf` — D-Bus policy allowing
  `root` / `NetworkManager` to own and talk to the service.
- `/usr/libexec/nm-pqpn-service` — symlink to the `pqpn` binary (when invoked
  under this name, `pqpn` enters the D-Bus VPN plugin service automatically).

For packaging (`RPM`, `deb`, etc.), use `--root <DESTDIR> --program /usr/bin/pqpn`.
To remove the installed files, run `sudo pqpn nm install --uninstall`.

## 2. Create a desktop VPN connection from a profile

First create a normal `pqpn` client profile (see [CONFIGURATION.md](CONFIGURATION.md)):

```sh
pqpn init client --server vpn.example.com:8444 --server-peer-id <GATEWAY_ID> --name work
```

Then register it with `NetworkManager`:

```sh
pqpn nm add work
```

By default, this stores `config=/home/<user>/.config/pqpn/work.toml` in
`vpn.data`, so editing `~/.config/pqpn/work.toml` automatically updates what
`NetworkManager` uses on the next connect.

Pass `--inline` if you prefer to copy every setting directly into
`NetworkManager`'s `vpn.data` (useful if `$HOME` is encrypted/root-squashed or
if you want to edit fields with `nmcli`):

```sh
pqpn nm add work --inline
nmcli connection modify pqpn-work +vpn.data "shards=4"
```

## 3. Connect from your desktop or `nmcli`

Once added, `pqpn-work` appears in your desktop's VPN menu (GNOME Quick
Settings, KDE Plasma network applet, `nm-applet`) as a toggle, or via CLI:

```sh
nmcli connection up pqpn-work
nmcli connection down pqpn-work
pqpn nm list
pqpn nm remove pqpn-work
```

## 4. Generating `.nmconnection` keyfiles (headless / Ansible / packaging)

To generate a standalone `NetworkManager` keyfile without a running daemon:

```sh
pqpn nm keyfile work --inline --out pqpn-work.nmconnection
```

Install the file under `/etc/NetworkManager/system-connections/` owned by `root`
with mode `0600`, then run `sudo nmcli connection reload`.

## 5. Native GNOME Settings / `nm-connection-editor` plugin (`nm-plugin/`)

To add **PQPN** directly inside **GNOME Settings → Network → VPN → "+"** (and
enable importing/exporting `.toml` profiles in Settings and `nm-connection-editor`),
build and install the native C `libnm` plugin in `nm-plugin/`:

```sh
# Fedora / RHEL
sudo dnf install NetworkManager-libnm-devel gtk4-devel gtk3-devel cmake ninja-build

cmake -S nm-plugin -B nm-plugin/build -G Ninja -DCMAKE_INSTALL_PREFIX=/usr
cmake --build nm-plugin/build
sudo cmake --install nm-plugin/build
```

This installs:

- `/usr/lib64/NetworkManager/libnm-vpn-plugin-pqpn.so` — core `NMVpnEditorPlugin`
  (no GTK dependency; handles `.toml` import/export and dynamically loads the
  matching GTK4 or GTK3 UI module).
- `/usr/lib64/NetworkManager/libnm-gtk4-vpn-plugin-pqpn-editor.so` — GTK4 editor
  for GNOME Settings.
- `/usr/lib64/NetworkManager/libnm-gtk3-vpn-plugin-pqpn-editor.so` — GTK3 editor
  for `nm-connection-editor` (built whenever `gtk3-devel` is present).

## 6. Standalone GTK4 / Qt6 Desktop Editor (`desktop/`)

For KDE Plasma, GNOME, Sway/Hyprland, or any Linux desktop, `desktop/pqpn-editor`
provides a standalone GUI with both a **GTK4 / Libadwaita** UI and a **Qt6 (PyQt6)**
UI (auto-selected by desktop environment, or forced with `--gtk` / `--qt`):

```sh
# Run directly from the repository
./desktop/pqpn-editor            # auto-selects Qt6 on KDE, GTK4/Adwaita on GNOME
./desktop/pqpn-editor --gtk
./desktop/pqpn-editor --qt

# Install into ~/.local (launcher + application menu entry)
mkdir -p ~/.local/bin ~/.local/share/pqpn ~/.local/share/applications
cp -r desktop/pqpn_gui ~/.local/share/pqpn/
install -m 0755 desktop/pqpn-editor ~/.local/bin/pqpn-editor
install -m 0644 desktop/org.pqpn.Editor.desktop ~/.local/share/applications/
```

The standalone editor manages `~/.config/pqpn/*.toml` profiles, generates
post-quantum keys, copies the `pqpn authorize` command, validates with
`pqpn connect --check`, syncs connections to `NetworkManager`, toggles
connect/disconnect, and exports `.nmconnection` keyfiles.

## Supported `vpn.data` keys

All keys are strings inside `vpn.data` (explicit keys override `config`):

| Key | Description |
|---|---|
| `config` | Path to a `pqpn` TOML client profile. |
| `gateway` | Gateway `host:port`. |
| `sni` | TLS SNI / HTTP/2 authority (defaults to the host part of `gateway`). |
| `server-peer-id` | Pinned gateway ML-DSA `PeerId`. |
| `identity` | Path to client `identity.json`. |
| `ca-cert` | Optional PEM CA bundle for outer TLS verification. |
| `suite` | `768` (default) or `1024`. |
| `shards` | Parallel tunnel connections (`1`–`16`, default `1`). |
| `routes` | Comma-separated extra IPv4 CIDRs to route through the tunnel. |

## Notes and limitations

- **Routing & DNS:** `NetworkManager` installs the host route to the gateway
  over your underlying uplink (preventing routing loops), assigns the
  gateway-pushed `/32` virtual IP and MTU to `pqpn0`, and applies pushed IPv4
  routes and DNS servers. Split-tunnel is the default (`never-default=true`)
  unless the gateway or `routes` includes `0.0.0.0/0`.
- **Desktop GUI editors:** toggling connections on/off works natively in GNOME,
  KDE, and `nm-applet`. Settings can be edited inside GNOME Settings /
  `nm-connection-editor` once `nm-plugin/` is installed, or on any desktop
  (including KDE Plasma) via `desktop/pqpn-editor` (`--gtk` / `--qt`).
- **IPv6:** IPv6 gateway addresses and pushed IPv6 routes are not supported yet.
