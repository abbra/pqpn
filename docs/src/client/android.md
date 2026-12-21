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

On first launch the app shows the invite on a welcome screen; **Join** stores
the connection, ready to connect. **Add connection** on the home screen
opens the same dialog later.

| Invite link opened | Joined |
|---|---|
| ![Welcome screen with the invite pre-filled](images/android-welcome.png) | ![Joined, not yet connected](images/android-joined.png) |

| Join | Connected | Split profile |
|---|---|---|
| ![Add connection](images/android-join.png) | ![Connected](images/android-connected.png) | ![Split profiles](images/android-split.png) |

## Using it

- Several gateways can be saved; Android allows one VPN at a time, so
  switching reconnects in place without a new prompt.
- Each connection has named split profiles: all apps, only selected apps, or
  all except selected apps. "Only" with nothing selected tunnels only this app.
- **Manage → Parallel connections** sets how many data connections (shards:
  1, 2, 4 or 8) a connection uses; the default is 1. More can raise throughput
  on a fast link at some battery cost. Changing it reconnects a running tunnel.
- The home screen shows throughput, totals and uptime while the app is open.
- A Quick Settings tile connects the last-used connection.
- The tunnel follows the active network: it reconnects after Wi-Fi/mobile
  changes, with backoff when the gateway is lost.

| Manage menu | Parallel connections |
|---|---|
| ![Manage menu](images/android-manage.png) | ![Parallel connections picker](images/android-shards.png) |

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
