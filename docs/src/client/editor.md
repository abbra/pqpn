# The PQPN editor

`pqpn-editor` is a desktop application for joining gateways, connecting and
changing settings. Install the `pqpn-editor` package. It uses Qt on KDE Plasma and
GTK on GNOME; `--gtk` or `--qt` selects one.

To connect, it uses the
[NetworkManager plugin](networkmanager.md#1-install-the-networkmanager-plugin).

## Join a gateway

Choose **+ → Join with an Invite…** (**Join…** in the Qt editor) and paste the `pqpn://` link
(or open a picture of its QR code, if `zbarimg` is installed). The gateway first proves
the identity named in the invite. The dialog then shows its short ID, which matches what
`pqpn` prints, together with the routes and DNS it will set. The invite is
sent only when you press **Join**. A gateway that routes all your traffic is
marked with a warning.

The connection is also added to NetworkManager if the plugin is installed. It is added
for you only, so no administrator password is needed. A connection that already exists
for all users stays that way.

| | | |
|---|---|---|
| ![Join with an invite link](images/join-dialog.png) | ![Check the gateway and what you can reach](images/join-check-gateway.png) | ![Joined, ready to connect](images/join-done.png) |

If the gateway requires approval, the editor says so and shows this device's ID, which the
administrator can compare before letting it in.

Opening a `pqpn://` link while the GTK editor is running fills the Join dialog in that window.

## Connect

Select a connection on the left, then press **Connect**. This adds the connection to
NetworkManager if it is missing.

If the gateway goes away, the page says **Reconnecting…** until it is back or the plugin
[gives up](networkmanager.md#if-the-gateway-goes-away).

If connecting or joining fails, the editor says what to do next and keeps the
original error under **Details** or **Error Details**.

The page of a connection says whether it is connected, what you can reach through it, and which
services other devices share with you. **Connection Details** holds the gateway and
device IDs, DNS and encryption.

![GTK4 editor, connected](images/editor-gtk-overview.png)

The ⋮ menu (**More** in the Qt editor) has the rest:

- **Edit Connection…** opens all profile settings, key generation, NetworkManager
  sync and **Routing Preview**, which shows the unsaved form values, not the active routes.
- **Manage Gateway…** opens the gateway administration page.
- **Copy pqpn Command**, **Open Profile File** and **Export Keyfile…** help when you
  prefer a terminal.
- **Delete Connection…** removes the profile.

| | |
|---|---|
| ![Edit Connection in the GTK4 editor](images/editor-gtk-config.png) | ![Routing Preview in the GTK4 editor](images/editor-gtk-routing.png) |

## What the overview shows

The overview shows the saved connection, not unsaved edits: its state, the routes
and DNS server the gateway set, connection time and traffic. `all traffic` stands
for a default route. **Shared with You** lists services other devices published to
you, with their owner and the time left. **Remote Graphics** lists authorized
`pqpn screenshare` hosts and your active or detached sessions, with a **Forward
Sound** toggle and one-click **Connect** / **Reattach** buttons; on GTK4,
connecting to a native `IronRDP` host opens the remote desktop directly in
`pqpn-editor`'s integrated GTK4/GStreamer viewer (zero loopback TCP ports). See
[Interactive remote graphics](screenshare.md).

- The routes are those NetworkManager reports for the VPN. Other routes on the
  computer can still take precedence.
- "No routes reported" means the information is missing.
- Latency is shown only for a `pqpn connect` session, because NetworkManager does
  not report it.

A change in the shared services appears within about 30 seconds. `pqpn nm shares
CONNECTION` prints the same list.

## Check routes before connecting

**Routing Preview** compares the routes in the form, including unsaved edits, with
the networks this computer is connected to. An overlap can cut off local access.
Open it from **⋮ → Edit Connection…**. While connected, it also shows the routes the gateway pushed; before that they
are unknown. Overlaps between routes and exclusions are marked too.

It is a prediction, not the active routing:

- It finds only the networks of physical Ethernet and Wi-Fi devices. Enter others,
  such as those of bridges, VLANs and unmanaged interfaces, by hand.
- It does not know other system routes, route priorities or what the gateway
  allows.
- Exclusions apply to proxy mode, not to NetworkManager connections.

## Protect the key

**Protect the Key…** appears on a computer enrolled with `kuipa`. It binds this
device's key to the computer's TPM, a security key or a passphrase; see
[Sealed client identities](../kuipa/sealed-identities.md).

## Manage a gateway

**Manage Gateway** connects to the gateway with the
selected profile, also when the VPN is off. Its device must be listed in `admin_peers` (or `observer_peers`
for read-only access). It shows live stats, sessions, the peer allowlist,
one-time invites, and registered **Screenshare** hosts and sessions (with live
**Connect**, **Attach**, and **Kick** actions).

| | |
|---|---|
| ![Overview & Stats](images/admin-overview.png) | ![Sessions](images/admin-sessions.png) |
| ![Peers & Routes](images/admin-peers.png) | ![Invites](images/admin-invites.png) |

Administrators can also:

- **Suspend** a device, under **Sessions** or **Peers & Routes**. It is disconnected and
  refused until you press **Resume**.
- **Revoke** a device, under **Peers & Routes**, for example because it was stolen. It is
  disconnected and refused for good; see
  [Block a lost or stolen device](../gateway/managing.md#block-a-lost-or-stolen-device).
  A device that is not in the list, because it uses a certificate or kuipa, appears there
  after you suspend it.
- **Approve** or **Deny** devices that wait for approval, under **Invites**, if the gateway
  sets `join_approval`. Compare the ID with the one the new device shows. The
  same page lists what happened to earlier invites.

See [Managing a gateway](../gateway/managing.md) for the roles.

## Notifications and shortcuts (GTK)

While the GTK editor is open, it tells you when a connection has been lost for 30 seconds
and offers **Reconnect**. It says nothing if you disconnect yourself, here or
in Quick Settings.

To get these notifications with the window closed, choose **Notify When Closed** in the
main menu. The editor then keeps running when you close the window and starts hidden when
you log in. **Ctrl+Q** stops it until the next login. The setting is the file
`~/.config/autostart/org.pqpn.Editor.desktop`.

**Ctrl+Enter** connects or disconnects, **Ctrl+N** joins a gateway. Press **Ctrl+?** for
the other shortcuts. They work in the Qt editor too, except **Ctrl+?** itself.

## Tray icon (Qt)

![Tray menu: Open PQPN, Select profile, Disconnect, Switch to, Start at login](images/qt-tray-menu.png)

GNOME needs the AppIndicator extension to show the icon. The GTK editor has no
tray icon.

The icon can connect, disconnect, choose a profile and reopen the editor. Choosing
a profile changes only which one is shown and watched; it does not connect or
disconnect anything. Closing the window keeps the editor running in the tray; use
**Quit** to stop it. Without a tray, closing the window ends the editor.

You get a notification when the selected connection has been down for 30 seconds,
and another when it returns, but not when you disconnect it yourself. This
follows the state in NetworkManager and does not test whether the gateway answers.

**Start at login** starts the editor hidden in the tray, but does not connect. It
creates `~/.config/autostart/org.pqpn.Editor.desktop`; unchecking it removes that
file, unless it was not created by PQPN.

## The Qt editor

On KDE Plasma (or with `--qt`) the same editor runs as a Qt6 application, with the same
pages and steps.

| | |
|---|---|
| ![Qt editor, connected](images/qt-overview.png) | ![Check the gateway before joining](images/qt-join.png) |
| ![Edit Connection in the Qt editor](images/qt-connection.png) | ![Peers in Manage Gateway in the Qt editor](images/qt-admin-peers.png) |
