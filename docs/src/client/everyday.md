# Everyday use on the desktop

Screenshots on this page come from a Fedora GNOME desktop connected through
the NetworkManager plugin to a gateway on a second machine.

## The command line

![pqpn list, status, shares and DNS in a terminal](images/cli-everyday.png)

- `pqpn list` shows each saved profile and whether its NetworkManager
  connection is active.
- `pqpn up|down|switch PROFILE` change that connection. They check the
  result afterwards, so a polkit denial (for example over ssh) is reported as
  an error instead of success.
- `pqpn status` lists `pqpn connect` sessions with traffic and latency. A
  NetworkManager-managed tunnel is listed by name only; its traffic totals are
  in the editor Overview.
- `pqpn manage dns NAME` tells you whether the gateway answers a name itself,
  forwards it to a configured zone (`dns_zones`) or refuses it.

## Overview

![Qt editor Overview, connected](images/qt-overview.png)

The Overview shows the connection state, the routes and DNS server the gateway
pushed, how long the connection has been up, traffic through the tunnel
interface and, when other devices published services to you,
`Shared with you: NAME at ADDR:PORT from OWNER (N m left)`.
Latency is shown only for a `pqpn connect` session.

The gateway keeps the connected device informed about these services: a change
arrives with the next traffic to the device, on an idle connection within about
30 seconds. The desktop editor and `pqpn nm shares CONNECTION` show that list without
asking the gateway. With a gateway too old for this, the editor asks once a minute.

## Routing preview

![Qt editor Routing Preview with live gateway routes](images/qt-routing.png)

While connected, the tab lists the routes the gateway pushed. The tab also lists the LANs
found on this machine's physical interfaces, so an overlap with a pushed
route is visible before it breaks local access.

## Tray menu

![Tray menu: Open PQPN, Select profile, Disconnect, Switch to, Start at login](images/qt-tray-menu.png)

The Qt editor adds a tray icon (GNOME needs the AppIndicator extension).
It can connect, disconnect, switch between profiles and start at login. It
posts one notification when a connection has been down for 30 seconds and one
when it returns, not one per retry.

## Sharing a service with another device

On the device that owns the service, bind the share to its VPN address and
name the audience:

```sh
pqpn share 8080 --name demo --to "joined desktop" --bind 10.100.0.9 --expires 20m
```

On the other device, the share appears in `pqpn manage shares` and in the
Overview. Only audiences given as device names are advertised; shares limited
to an IP address or CIDR work but are not listed. A non-administrator can
name only their own devices, so sharing with someone else needs an
administrator or observer to publish it.

## Opening a desktop application through the tunnel

```sh
pqpn open client -- firefox
pqpn launcher client firefox --install   # adds "Firefox (via client)" to the menu
```

The application runs in the profile's rootless namespace, so the rest of the
desktop stays outside the VPN. Applications that hand their window to a
background server (`gnome-terminal`, for instance) cannot be moved into the
namespace once that server is running; `pqpn open` refuses to start one if
it detects the instance. Close it first.
