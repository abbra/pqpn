# NetworkManager and desktop GUI

`pqpn` provides full Linux desktop integration via a native `NetworkManager`
VPN plugin (`nm-pqpn-service`), native `libnm` GTK3/GTK4 editor plugins, and
a standalone GTK4/Qt6 desktop profile manager.

## 1. Install the `NetworkManager` plugin

When installed from the `NetworkManager-pqpn` RPM, the plugin is already
registered. From a source build, run once as root:

```sh
sudo pqpn nm install
sudo systemctl reload dbus
sudo systemctl restart NetworkManager
```

This installs `/usr/lib/NetworkManager/VPN/nm-pqpn-service.name`,
`/usr/share/dbus-1/system.d/nm-pqpn-service.conf`, and
`/usr/libexec/nm-pqpn-service`.

## 2. Add and manage connections

```sh
pqpn init client --server vpn.example.com:8444 --server-peer-id <GW_ID> --name work
pqpn nm add work                  # references ~/.config/pqpn/work.toml
# or copy all settings inline into NetworkManager's vpn.data:
pqpn nm add work --inline

nmcli connection up pqpn-work
nmcli connection down pqpn-work
pqpn nm list
pqpn nm remove pqpn-work
```

For headless provisioning (Ansible, Kickstart, RPMs), generate a standalone
`.nmconnection` keyfile:

```sh
pqpn nm keyfile work --inline --out pqpn-work.nmconnection
```

## 3. Native GNOME Settings / `nm-connection-editor` (`nm-plugin/`)

Install `NetworkManager-pqpn` (or build `nm-plugin/` with CMake/Ninja) to
enable **PQPN** directly in **GNOME Settings → Network → VPN → "+"** and
`nm-connection-editor`, including `.toml` profile import/export.

## 4. Standalone GTK4 / Qt6 editor (`desktop/pqpn-editor`)

Available in `pqpn-desktop` or directly from the repository (`./desktop/pqpn-editor`).
Auto-selects **Qt6 (PyQt6)** on KDE Plasma and **GTK4 / Libadwaita** on GNOME
(or force with `--gtk` / `--qt`), managing profiles, keys, `pqpn authorize`
commands, `--check` validation, and `NetworkManager` sync.

## Supported `vpn.data` keys

| Key | Description |
|---|---|
| `config` | Path to a `pqpn` TOML client profile. |
| `gateway` | Gateway `host:port`. |
| `sni` | TLS SNI / HTTP/2 authority. |
| `server-peer-id` | Pinned gateway ML-DSA `PeerId`. |
| `identity` | Path to client `identity.json`, PKCS#8 PEM key, or `.sealed` file. |
| `ca-cert` | Optional PEM CA bundle for outer TLS verification. |
| `suite` | `768` (default) or `1024`. |
| `shards` | Parallel tunnel connections (`1`–`16`, default `1`). |
| `routes` | Comma-separated extra IPv4 CIDRs. |
| `kuipa-bin`, `kuipa-passphrase-file`, `kuipa-passkey-pin-file`, `kuipa-request` | `kuipa seal open` options. |
| `kuipa-ask-passphrase` | Set `yes` to prompt via `NetworkManager` secrets (`vpn.secrets`). |
