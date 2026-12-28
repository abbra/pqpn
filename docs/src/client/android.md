# Android app

The Android app connects a phone or tablet to a gateway. It needs no root and runs
on 64-bit ARM and x86 devices. To build the app, see
[Building from source](../development/building.md#android-app).

## Joining a gateway

1. On the gateway, create a one-time invite (see
   [Authorizing clients](../gateway/authorization.md)):

   ```sh
   pqpn invite --server vpn.example.com:8444 --name alice-phone --ttl 15
   ```

2. On the phone, open the `pqpn://join?...` link, scan the QR code from
   inside the app, or paste the link. The app generates its identity, joins,
   and stores the key wrapped by an Android Keystore key.
3. Tap **Connect** and accept the system VPN prompt once.

If the gateway asks an administrator to approve new devices, the connection says
**Waiting for approval** and shows the ID of this device, which the administrator can
compare before approving. The app does not learn of the approval by itself: tap **Connect**
again later. Until then it says **Not approved yet**, also if the administrator turned
the device away.

Opening an invite shows the **Add connection** screen with the link filled in.
**Review invitation** shows the unauthenticated gateway identity; **Verify
gateway** makes the gateway prove it and state its routes, and **Join**
stores the connection only after you accept that scope. **Add connection** on
the home screen opens the same screen later.

| Add connection | Review invitation | Confirm routing scope |
|---|---|---|
| ![Add connection with the invite pre-filled](images/android-join.png) | ![Review invitation](images/android-welcome.png) | ![Confirm routing scope](images/android-scope.png) |

| Joined | Connected | Split profile |
|---|---|---|
| ![Joined, not yet connected](images/android-joined.png) | ![Connected](images/android-connected.png) | ![Split profiles](images/android-split.png) |

## Using it

- Several gateways can be saved; Android allows one VPN at a time, so
  switching reconnects in place without a new prompt.
- Each connection has named split profiles: all apps, only selected apps, or
  all except selected apps. "Only" with nothing selected tunnels only this app.
- **Manage → IPv4 exit node** follows gateway routes, sends the IPv4 default
  route through the gateway, or suppresses the gateway's IPv4 default route.
  Existing connections follow the gateway by default. More-specific routes and
  app split selections still apply. The gateway must permit and forward internet
  traffic; this setting is not a kill switch. Changing it reconnects a running
  tunnel.
- IPv6 is separate: gateway-advertised IPv6 routes are unchanged by this
  setting. Android may block IPv6 when the VPN has no IPv6 address, route, or
  DNS server; otherwise IPv6 outside advertised routes can use the underlying
  network.
- **Manage → Performance** picks a preset by the number of data connections
  (shards) a connection uses: Battery saver (1, the default), Balanced (2),
  Fast (4) or Maximum (8). More can raise throughput on a fast link at some
  battery cost. Changing it reconnects a running tunnel.
- The home screen shows throughput, totals and uptime while the app is open.
- **Shared with you** on the home screen lists the services that other devices
  [share](everyday.md#sharing-a-service-with-another-device) with this one while it is connected. **Copy** copies the address,
  **Open** opens it in the browser as a web page (`http://`), which needs a browser
  that the active split profile sends through the VPN. An older gateway does not send
  the list.
- **Remote graphics** on the home screen lists authorized
  [screenshare](screenshare.md) hosts and sessions while connected, establishes
  the mandatory nested E2E `pqpn/v1` tunnel, and renders remote desktops
  directly inside the app's built-in native `IronRDP` viewer (RGBA bitmap and
  `MediaCodec` H.264 `AVC420` video, `AudioTrack` PCM/Opus audio, touch pointer
  and drag input, on-screen and hardware keyboard, portrait and landscape
  rotation with a side control rail in landscape, and clipboard sync) with zero
  loopback TCP ports and no external RDP app required. **Share this screen**
  also lets the Android device act as a `pqpn screenshare` host using
  `MediaProjection` + hardware H.264 encoding, optional Android 10+ app audio
  capture, per-viewer approval prompts, and optional remote touch/navigation
  control via the opt-in **PQPN Remote Control** Accessibility service.
  **Host trust** (also available from each connection's **Manage** menu)
  manages shared `kuipa` fleet seals, trust mode, and pinned TOFU host
  identities.
- A Quick Settings tile connects the last-used connection.
- The tunnel follows the active network: it reconnects after Wi-Fi/mobile
  changes, with backoff when the gateway is lost.

| Shared with you | Waiting for approval |
|---|---|
| ![A service shared by another device](images/android-shared.png) | ![A connection waiting for approval, with the device ID](images/android-waiting.png) |

| Manage menu | Performance picker |
|---|---|
| ![Manage menu](images/android-manage.png) | ![Performance picker](images/android-shards.png) |

## Always-on VPN and lockdown

![Always-on VPN and lockdown dialog](images/android-always-on.png)

The home screen's **Always-on VPN and lockdown** button explains the options and opens Android's VPN settings. There, tap the gear next to PQPN:

- **Always-on VPN**: Android starts PQPN at boot and after a drop, using the connection you used last. Connect once from the app first, so the VPN permission is granted.
- **Block connections without VPN** (lockdown): all traffic is stopped whenever PQPN is not connected, including while it reconnects. This is Android's kill switch; the app's IPv4 exit-node setting is not.

With lockdown on and the gateway unreachable you have no internet until the gateway returns or you turn lockdown off. Menu names vary by Android version and vendor.

Not done: trusted-network automation (connect or pause depending on the Wi-Fi), and detecting whether always-on or lockdown is currently enabled.
