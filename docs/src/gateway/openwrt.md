# OpenWrt routers and LuCI (`aarch64`)

You can deploy `pqpn` as a **gateway**, a **client**, or both simultaneously on
`aarch64` OpenWrt routers — including:
- **ASUS ZenWiFi BT8 (BE14000)** (`mediatek/filogic`, OpenWrt 25.12+ `.apk`)
- **GL.iNet GL-AX1800 (Flint)** (`qualcommax/ipq60xx`, either mainline OpenWrt
  25.12+ `.apk` or stock GL.iNet 4.x `.ipk`)

Two OpenWrt packages are provided under `contrib/openwrt/feed/`:

- **`pqpn`**: Statically linked `aarch64-unknown-linux-musl` `pqpn` binary
  (with static OpenSSL 4.0 for ML-KEM / ML-DSA), UCI configuration
  (`/etc/config/pqpn`), `procd` service (`/etc/init.d/pqpn`), and `fw4`
  firewall zone integration (`/etc/uci-defaults/99-pqpn-firewall`).
- **`luci-app-pqpn`**: Modern LuCI WebUI application under
  **Services → PQPN** with live status, active sessions, one-time invite
  minting (with built-in client-side SVG QR codes), peer authorization/revocation,
  gateway/client configuration, and live logs.

## 1. Build the OpenWrt `.apk` and `.ipk` packages

The build runs in a self-contained Podman container using the official OpenWrt
25.12.0 `mediatek/filogic` SDK and a cross-compiled static OpenSSL 4.0.4:

```sh
./contrib/ci/openwrt-build.sh packages   # builds binary + both .apk and .ipk
./contrib/ci/openwrt-build.sh ipk        # fast path: binary + .ipk only
```

Artifacts are written to:

- `target/openwrt/aarch64/pqpn` — static `aarch64` binary
- `target/openwrt/packages/pqpn-*.apk` & `luci-app-pqpn-*.apk` (OpenWrt 25.12+)
- `target/openwrt/packages/pqpn_*_aarch64_cortex-a53.ipk` & `luci-app-pqpn_*_all.ipk` (OpenWrt 21.02–24.10 / GL.iNet 4.x)

> **Note:** `pqpn` is compiled statically against OpenSSL and musl, so it has
> zero runtime shared-library dependencies beyond kernel TUN support (`kmod-tun`)
> and CA certificates (`ca-bundle`).

## 2. Install on the router

### OpenWrt 25.12+ (`apk` — ZenWiFi BT8, GL-AX1800 on OpenWrt 25.12+)

```sh
scp target/openwrt/packages/*.apk root@192.168.1.1:/tmp/
ssh root@192.168.1.1 '
  apk update
  apk add --allow-untrusted /tmp/pqpn-*.apk /tmp/luci-app-pqpn-*.apk
  /etc/init.d/rpcd restart
  /etc/init.d/uhttpd restart
'
```

### OpenWrt 21.02–24.10 / Stock GL.iNet 4.x (`opkg` — GL-AX1800 Flint)

On stock GL.iNet 4.x, make sure LuCI is enabled (**System → Advanced Settings**):

```sh
scp target/openwrt/packages/*.ipk root@192.168.8.1:/tmp/
ssh root@192.168.8.1 '
  opkg update
  opkg install /tmp/pqpn_*.ipk /tmp/luci-app-pqpn_*.ipk
'
```

If an older GL.iNet QSDK build reports a different `opkg print-architecture`
tag, override `IPK_ARCH=<tag> ./contrib/openwrt/mkipk.sh` (or pass
`--force-architecture` to `opkg install`).

On first install, `/etc/uci-defaults/99-pqpn-firewall` creates a `pqpn`
firewall zone covering `pqpn-gw0` and `pqpn0` with masquerading and LAN
forwarding (`lan ↔ pqpn`).

## 3. Configure via LuCI (**Services → PQPN**)

1. **Gateway** (**Services → PQPN → Gateway**):
   - Set **Gateway Hostname / SNI** and **Public Endpoint** (e.g., your DDNS
     name `home.example.com:8444`).
   - Ensure your home LAN subnet (default `192.168.1.0/24`) is in **Pushed
     Routes** (or add `0.0.0.0/0` for a full-tunnel exit node).
   - Enable **Open WAN Firewall Port** if remote clients connect directly over
     the internet, then **Save & Apply**.
2. **Peers & Invites** (**Services → PQPN → Peers & Invites**):
   - Mint a one-time `pqpn://` invite URL (`--ca-pin` / `ca_sha256` keeps QR
     codes compact ~45×45 even with large ML-DSA CAs, rendered client-side as
     an inline SVG with zero router dependencies) for the PQPN Android app or
     `pqpn join`, or paste an existing device's 64-hex `PeerId` to authorize it
     without restarting active tunnels.
3. **Client** (**Services → PQPN → Client**):
   - Join a remote gateway in one click by pasting a `pqpn://` invite URL, or
     add/edit multiple named client profiles manually (with `fallback_servers`,
     inline pasted `ca_cert_pem`, **Use as Exit Node**, and L3 TUN or
     SOCKS5/CONNECT proxy mode).
4. **LAN Devices** (**Services → PQPN → LAN Devices**):
   - Pick, per DHCP client, which tunnel-mode client profile its internet
     traffic uses, or leave it **Direct**. Devices are matched by MAC address,
     so a renewed lease follows them. Local-network traffic stays on the normal
     routing table. If the chosen connection is down, the device has no
     internet access (an `unreachable` default in its table) instead of using
     the WAN. The profile's gateway must allow default-route traffic for the
     router. From a shell, `/usr/libexec/pqpn-lanroute preview` prints one line
     per assigned device: profile, interface, `up`/`blocked`/`unresolved`, name,
     IP, MAC. Rules are IPv4 only and are re-applied every 10 seconds while any
     device is assigned.
5. **Overview & Status** (**Services → PQPN → Overview & Status**) & **Logs**:
   - Start, restart, or stop the Gateway and each Client profile independently,
     apply one-click router presets (*Home Gateway*, *Site-to-Site Client*,
     *Exit-Node Client*), monitor live RX/TX traffic and connected sessions
     (with peer labels and per-session **Kick**), and view live `logread`
     output under **Services → PQPN → Logs**.
