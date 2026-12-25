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
`/usr/share/dbus-1/system.d/nm-pqpn-service.conf`,
`/usr/libexec/nm-pqpn-service`, and `/usr/libexec/nm-pqpn-auth-dialog`.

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
# for you only: no administrator password needed, ends when you log out
pqpn nm add work --only-me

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

![PQPN connections under VPN in GNOME Settings](images/gnome-settings-vpn.png)

![PQPN VPN editor from the NetworkManager plugin](images/nm-plugin-editor.png)

The **IPv4 exit node** setting can follow the gateway and profile routes
(the default for existing connections), force the IPv4 default route through
the VPN, or prevent that default route even if advertised. More-specific routes
still apply. An exit requires gateway forwarding and authorization; it is not a
kill switch. The native plugin does not configure IPv6 routes or DNS, so IPv6
is not covered by this control and can use the underlying network.

## 4. Standalone GTK4 / Qt6 editor (`desktop/pqpn-editor`)

Available in the `pqpn-editor` package or directly from the repository (`./desktop/pqpn-editor`).
Running from the repository requires `python3-qrcode` for invite QR codes, in
addition to the chosen desktop toolkit and SVG support (`librsvg2` for GTK;
`qt6-qtsvg` with PyQt6 for Qt on Fedora).
Auto-selects **Qt6 (PyQt6)** on KDE Plasma and **GTK4 / Libadwaita** on GNOME
(or force with `--gtk` / `--qt`), managing profiles, keys, one-click `pqpn://`
invite joining (registered via `x-scheme-handler/pqpn`), `--exit-node` toggle,
`pqpn authorize` commands, `--check` validation, and `NetworkManager` sync.

Both desktop clients open on the overview of a connection. Select one in the
sidebar to see its NetworkManager state and connect or disconnect it. In the GTK
editor, **Connect** adds the connection to NetworkManager if it is missing. In
the Qt editor, first register it with **Sync to NetworkManager** under
Configure → NetworkManager. Overview operates on the saved NetworkManager connection; unsaved form
edits do not change it. Status refreshes periodically. When connected, Overview
shows IPv4 and IPv6 routes reported for the active VPN by NetworkManager when
available. These are reported VPN routes, not proof of the effective system
routing decision: other routes, policy rules and priorities may take precedence.
The PQPN NetworkManager plugin currently does not configure IPv6 routes; missing
route information is shown as "no routes reported", not as evidence of a default
route. `all traffic` stands for a default route, and the kernel's own link-local
routes are left out. Overview hides what it does not know: connection time and
traffic appear only while connected, and latency only for a `pqpn connect`
session, because NetworkManager does not report it.

When connecting or joining fails, the editor says what to do next and keeps the
original error under **Details** or **Error Details**.

On Qt desktops with a system tray, the PQPN icon offers profile selection,
connection controls and reopening the editor. Selecting a profile changes
which profile is displayed and monitored; it does not switch or disconnect
active connections. Use Connect or Disconnect separately for that profile.
Closing the window keeps the
editor running in the tray; use **Quit** to stop it. A selected connection
previously observed active produces a notification after it remains inactive
for at least 30 seconds, and another on recovery. Deliberate disconnection
from the editor is not treated as an outage. These are NetworkManager state
changes, not connectivity probes; only the selected profile is monitored.
Notifications require tray message support. Without a tray the window closes
normally. GTK does not currently offer the tray or these notifications.

The tray's **Start at login** option creates
`$XDG_CONFIG_HOME/autostart/org.pqpn.Editor.desktop` (default `~/.config/autostart`),
which starts the Qt editor hidden in the tray (`pqpn-editor --qt --background`);
without a tray the window opens. It does not connect any profile. Unchecking it
removes only an entry PQPN created; a different file of that name is left unchanged.

**Routing Preview** displays the current form's IPv4 and IPv6 tunnel-route
candidates and proxy exclusions, including unsaved edits. It periodically reads
addresses of connected physical Ethernet and Wi-Fi devices from NetworkManager
and compares their address-derived subnets with the candidates. These are
snapshots, not observed forwarding routes; detection failures are shown.
Virtual interfaces, bridges, VLANs, unmanaged interfaces, host-length address
prefixes and link-local subnets are not detected. Enter additional local LAN
CIDRs manually. While a session of the profile is running, the preview also
shows the routes the gateway pushed (from `pqpn status --json`) and flags their
overlaps with LANs and exclusions; without a session they are shown as unknown.
The editor also flags overlaps between configured routes and
exclusions. These are
potential conflicts, not active routes or definitive forwarding decisions.
Gateway-pushed routes, other system routes, route priority and authorization
are unknown before connection; the preview cannot detect conflicts involving
those routes. The IPv4 exit-node setting is a CLI request, not proof of an
active default route. Exclusions apply to proxy mode, not the NetworkManager
VPN, and the NetworkManager plugin does not configure IPv6 routes. Use
Overview for the active NetworkManager routing scope when available.

In the GTK4 editor, connections are listed on the left. The page on the right says
whether the selected one is connected, what you can reach through it, and which
services other devices share with you. **Connection Details** holds the gateway and
device IDs, DNS and encryption.

![GTK4 editor, connected](images/editor-gtk-overview.png)

The ⋮ menu has the rest:

- **Edit Connection…** opens all profile settings, key generation, NetworkManager
  sync and **Routing Preview**, which shows the unsaved form values, not the active routes.
- **Manage Gateway…** opens the gateway administration page.
- **Copy pqpn Command**, **Open Profile File** and **Export Keyfile…** help when you
  prefer a terminal.

| | |
|---|---|
| ![Edit Connection in the GTK4 editor](images/editor-gtk-config.png) | ![Routing Preview in the GTK4 editor](images/editor-gtk-routing.png) |

**Protect the Key…** appears on a computer enrolled with `kuipa`. It binds this
device's key to the computer's TPM, a security key or a passphrase; see
[Sealed client identities](../kuipa/sealed-identities.md).

To join a gateway, choose **+ → Join with an Invite…** and paste the `pqpn://` link
(or open a picture of its QR code, if `zbarimg` is installed). The gateway first proves
the identity named in the invite. The dialog then shows its short ID, which matches what
`pqpn` prints, together with the routes and DNS it will set. The invite is
sent only when you press **Join**. A gateway that routes all your traffic is
marked with a warning. The connection is also added to NetworkManager if the plugin is installed.
The editor
adds it for you only, so no administrator password is needed. A connection that already
exists for all users stays that way.

| | | |
|---|---|---|
| ![Join with an invite link](images/join-dialog.png) | ![Check the gateway and what you can reach](images/join-check-gateway.png) | ![Joined, ready to connect](images/join-done.png) |

The Qt editor asks the same in two steps: it shows the gateway address and full peer ID,
then the routes. Untick **Register in NetworkManager** there to skip that part.

In the GTK4 editor, opening a `pqpn://` link while it is running fills the Join dialog in that window.

**Manage Gateway** (**Gateway Admin** in Qt) talks to a gateway over `@pqpn-mgmt` using the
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

| | |
|---|---|
| ![Qt6 Overview, connected](images/qt-overview.png) | ![Qt6 Routing Preview](images/qt-routing.png) |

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
| `exit-node` | `yes` forces the IPv4 default route; `no` suppresses it; omitted follows gateway and profile routes. |
| `kuipa-bin`, `kuipa-passphrase-file`, `kuipa-passkey-pin-file`, `kuipa-request`, `kuipa-host-keytab` | `kuipa seal open` options. |
| `kuipa-passphrase-flags`, `kuipa-passkey-pin-flags`, `kuipa-password-flags`, `kuipa-response-flags` | `2`: ask each time and never store the answer. `pqpn nm add` sets them. Without them NetworkManager drops the answer of a user who may not change the connection. |
| `kuipa-ask-passphrase`, `kuipa-ask-passkey-pin` | Set `yes` to pre-request `kuipa-passphrase` / `kuipa-passkey-pin` via `NetworkManager` `NeedSecrets`. |

## Whose files a connection uses

### Connections for one user

`pqpn nm add --only-me` (and the desktop editor) limit a connection to you, through
`connection.permissions`. The plugin starts as root, creates the TUN device, then
permanently becomes that user before it opens the profile, keys and certificates or
runs `kuipa`. So such a connection reaches only files you can read yourself, and
`kuipa_host_keytab` does not work with it. NetworkManager 1.56 and later start these
connections only with a plugin that declares this; after updating from an older
`NetworkManager-pqpn`, restart NetworkManager or the computer.

### Connections for all users

An administrator adds a connection for all users. The tunnel is the system's and stays up
when the user logs out, but the profile, keys and `kuipa` seal can still be a user's,
for example a seal bound to the TPM or to their FIDO2 token.

If a user controls the profile or another file the connection names, the plugin
becomes that user after creating the TUN device, exactly as above. That is so if they own
the file, a directory above it or a symbolic link on the way. The user's profile
can therefore not make root read a file or run a program, and all files it names must be
readable by that user.

The plugin stays root only if root controls all of them, as with a profile in `/etc/pqpn`.
It refuses files of root that others can write to.

Any user of the computer may be able to activate such a connection. The factors of the
seal still apply, and prompts go to whoever activates it.

## Interactive `kuipa` prompts on the desktop

When `NetworkManager` activates a connection interactively (GNOME Shell, KDE
Plasma, or `nmcli --ask connection up`), `nm-pqpn-service` attaches `kuipa` to
a no-echo POSIX PTY and bridges prompts directly to the desktop secret agent:

- Credential prompts (`Passphrase:`, `Passkey PIN:`, KDC OTP / RADIUS / IdP
  challenges) emit `org.freedesktop.NetworkManager.VPN.Plugin.SecretsRequired`
  and wait for `NewSecrets`, writing the answer to the PTY and wiping it
  immediately. GNOME runs `nm-pqpn-auth-dialog` to learn what to ask; the helper does
  not see the answer.
- Physical interaction and status notices (such as `"Touch your security key"`
  or approval wait messages) are forwarded via the `Banner` D-Bus signal.
- In CLI mode (`pqpn connect`), `stdin` and `stderr` remain attached to the
  user's terminal whenever a TTY is present so secondary prompts always reach
  the terminal.
