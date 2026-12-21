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

This registers the VPN service for `nmcli`. To also see **PQPN** in GNOME
Settings and `nm-connection-editor`, the `libnm` plugin and its GTK editor
modules must be installed as well: install the `NetworkManager-pqpn` and
`NetworkManager-pqpn-gnome` packages (the `pqpn` package alone does not
contain them), or build `nm-plugin/` and install it into the NetworkManager
plugin directory (`cmake -S nm-plugin -B build && sudo cmake --install build`).
Restart NetworkManager, and reopen GNOME Settings, afterwards.

## 2. Add and manage connections

```sh
pqpn join '<pqpn://...>' --nm     # redeem invite and register in NetworkManager
# or manually from an existing profile:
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

![PQPN VPN editor from the NetworkManager plugin](images/nm-plugin-editor.png)

## 4. Standalone GTK4 / Qt6 editor (`desktop/pqpn-editor`)

Available in the `pqpn-editor` package or directly from the repository (`./desktop/pqpn-editor`).
Auto-selects **Qt6 (PyQt6)** on KDE Plasma and **GTK4 / Libadwaita** on GNOME
(or force with `--gtk` / `--qt`), managing profiles, keys, one-click `pqpn://`
invite joining (registered via `x-scheme-handler/pqpn`), `--exit-node` toggle,
`pqpn authorize` commands, `--check` validation, and `NetworkManager` sync.

The GTK4 editor: profile list on the left, the selected profile on the right.

![GTK4 editor, Configuration tab](images/editor-gtk-config.png)

**Join…** redeems a single-use `pqpn://` invite and can register the result in
NetworkManager.

![Join dialog](images/join-dialog.png)

The **Gateway Admin** tab talks to a gateway over `@pqpn-mgmt` using the
selected profile, which must be listed in `admin_peers` (or `observer_peers`
for read-only access). It shows live stats, sessions, the peer allowlist and
one-time invites.

| | |
|---|---|
| ![Overview & Stats](images/admin-overview.png) | ![Sessions](images/admin-sessions.png) |
| ![Peers & Routes](images/admin-peers.png) | ![Invites](images/admin-invites.png) |

On KDE Plasma (or with `--qt`) the same editor runs as a Qt6 application, with
the same profile list, invite joining, NetworkManager sync and Gateway Admin.

| | | |
|---|---|---|
| ![Qt6 Connection tab](images/qt-connection.png) | ![Qt6 NetworkManager tab](images/qt-networkmanager.png) | ![Qt6 Gateway Admin sessions](images/qt-admin-sessions.png) |

## Supported `vpn.data` keys

| Key | Description |
|---|---|
| `config` | Path to a `pqpn` TOML client profile. |
| `gateway` | Gateway `host:port`. |
| `sni` | TLS SNI / HTTP/2 authority. |
| `server-peer-id` | Pinned gateway ML-DSA `PeerId`. |
| `identity` | Path to client `identity.json`, PKCS#8 PEM key, or `.sealed` file. |
| `ca-cert` | Optional PEM CA bundle for outer TLS verification (default: the system trust store). |
| `suite` | `768` (default) or `1024`. |
| `shards` | Parallel tunnel connections (`1`–`16`, default `1`). |
| `routes` | Comma-separated extra IPv4 CIDRs. |
| `kuipa-bin`, `kuipa-passphrase-file`, `kuipa-passkey-pin-file`, `kuipa-request`, `kuipa-host-keytab` | `kuipa seal open` options. |
| `kuipa-ask-passphrase`, `kuipa-ask-passkey-pin` | Set `yes` to pre-request `kuipa-passphrase` / `kuipa-passkey-pin` via `NetworkManager` `NeedSecrets`. |

## Interactive `kuipa` prompts on the desktop

When `NetworkManager` activates a connection interactively (GNOME Shell, KDE
Plasma, or `nmcli --ask connection up`), `nm-pqpn-service` attaches `kuipa` to
a no-echo POSIX PTY and bridges prompts directly to the desktop secret agent:

- Credential prompts (`Passphrase:`, `Passkey PIN:`, KDC OTP / RADIUS / IdP
  challenges) emit `org.freedesktop.NetworkManager.VPN.Plugin.SecretsRequired`
  and wait for `NewSecrets`, writing the answer to the PTY and wiping it
  immediately.
- Physical interaction and status notices (such as `"Touch your security key"`
  or approval wait messages) are forwarded via the `Banner` D-Bus signal.
- In CLI mode (`pqpn connect`), `stdin` and `stderr` remain attached to the
  user's terminal whenever a TTY is present so secondary prompts always reach
  the terminal.
