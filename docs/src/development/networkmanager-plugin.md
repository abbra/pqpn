# NetworkManager plugin internals

To install and use the plugin, see
[NetworkManager](../client/networkmanager.md).

## Parts

| Part | Source | Role |
|---|---|---|
| `nm-pqpn-service` | `crates/pqpn-cli/src/nm.rs` | D-Bus VPN service started by NetworkManager; runs the tunnel |
| `nm-pqpn-auth-dialog` | `crates/pqpn-cli/` | Tells GNOME which secrets to ask for |
| `libnm` plugin and GTK3/GTK4 editor modules | `nm-plugin/` | **PQPN** in GNOME Settings and `nm-connection-editor` |

The first two are the `pqpn` binary under another name. `pqpn nm install` installs
`/usr/lib/NetworkManager/VPN/nm-pqpn-service.name`,
`/usr/share/dbus-1/system.d/nm-pqpn-service.conf`,
`/usr/libexec/nm-pqpn-service` and `/usr/libexec/nm-pqpn-auth-dialog`.

## Privileges

The service starts as root, creates the TUN device and then, if the
connection is limited to one user or a user controls any file it names,
permanently becomes that user before it opens those files or runs `kuipa`. The rules are in
[Whose files a connection uses](../client/networkmanager.md#whose-files-a-connection-uses).
Code that reads a file named by a connection must run after that switch.

## Prompts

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

## Reconnecting

When a tunnel ends, the service keeps the TUN device and opens a new session for it
(`reconnect` in `nm.rs`), so it needs no root. NetworkManager is not told: it sees the
state `STARTED` throughout. It gets a new `Config` and `Ip4Config` only if the gateway
assigns another address or pushes other routes. Attempts go to the address the gateway
had, and to its name every other time, because its DNS server may be behind the lost
tunnel. `kuipa` prompts are refused, since nobody is waiting for them.

`org.pqpn.Client1.Shares` answers `"reconnecting"` meanwhile, which the editors show.

## Shared services

The gateway pushes the list of services shared with a device over the running
tunnel: with the next traffic to the device, or within about 30 seconds on an idle
connection. The editor reads that list from the plugin and does not ask the gateway.
With a gateway too old to push it, the editor asks once a minute.
