# Android app

The Android app is an unprivileged `VpnService` client built on the same
`pqpn-client` library as the CLI. Supported ABIs: `arm64-v8a` and `x86_64`.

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
- A Quick Settings tile connects the last-used connection.
- The tunnel follows the active network: it reconnects after Wi-Fi/mobile
  changes, with backoff when the gateway is lost.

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

## Building

Only `podman` is needed; the image holds the NDK, Rust targets and Gradle.

```sh
./contrib/ci/android-build.sh apk       # debug APK
./contrib/ci/android-build.sh release   # R8-minified APK (unsigned without a keystore)
./contrib/ci/android-build.sh bundle    # release AAB for the Play Store
```

Signing uses `PQPN_KEYSTORE` (host path), `PQPN_KEYSTORE_PASSWORD`,
`PQPN_KEY_ALIAS` (default `pqpn`) and `PQPN_KEY_PASSWORD`. An end-to-end test
on an x86_64 emulator (needs `/dev/kvm`) is `./contrib/ci/android-emulator-test.sh`;
set `VARIANT=release` to test the release APK.

`./contrib/ci/android-iperf.sh` benchmarks the tunnel with iperf3 from the
emulator, next to a no-VPN run that shows the emulator's own network ceiling
(a few hundred Mbit/s); it needs a host `iperf3` as well. Throughput on a
real phone is not comparable with either.
