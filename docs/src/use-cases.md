# What pqpn is for

pqpn is a post-quantum VPN that runs as an ordinary user over standard
HTTPS. It carries an app's traffic — or a whole command's — through a
tunnel a quantum computer cannot decrypt later, even when the outer TLS
terminates at a CDN or reverse proxy. Everything is post-quantum: a
recording of today's tunnel traffic stays useless to a quantum computer
later.

This page lists every use case pqpn targets, grouped by who it is for.
Each one has a short "why", a status, and a link to the chapter that
shows how.

| status | meaning |
|---|---|
| **works** | built and tested |
| **partly** | the main path works; the chapter says what is missing |
| **planned** | designed or proposed, not built yet |

"Works" means pqpn does it, covered by tests: unit tests in the crates,
`pqpn server --check` / `pqpn connect --check` validation, and
benchmarks. It does not mean a scenario was run end to end — the
scenario pages are example configurations, each ending with a `Limits`
section that says what was and was not exercised.

## At a glance

| use case | for | status |
|---|---|---|
| [Route any app through a post-quantum tunnel, without root](#route-any-app-through-a-post-quantum-tunnel-without-root) | every user | works |
| [Put any command in a full-device tunnel, without root](#put-any-command-in-a-full-device-tunnel-without-root) | every user | works |
| [Use the VPN from the desktop](#use-the-vpn-from-the-desktop) | desktop users | works |
| [Use the VPN from an Android phone](#use-the-vpn-from-an-android-phone) | phone users | works |
| [Use the VPN from the browser alone](#use-the-vpn-from-the-browser-alone) | every user | works |
| [Join a device with an invite link or QR code](#join-a-device-with-an-invite-link-or-qr-code) | every user | works |
| [Choose which traffic goes through the tunnel](#choose-which-traffic-goes-through-the-tunnel) | every user | works |
| [Stand up a gateway or exit node in minutes](#stand-up-a-gateway-or-exit-node-in-minutes) | gateway admins | works |
| [Run a gateway without root](#run-a-gateway-without-root) | gateway admins | works |
| [Authorize clients without restarts](#authorize-clients-without-restarts) | gateway admins | works |
| [Decide where clients may go](#decide-where-clients-may-go) | gateway admins | works |
| [Keep the tunnel up when a gateway dies](#keep-the-tunnel-up-when-a-gateway-dies) | gateway admins | works |
| [Watch and administer a live gateway](#watch-and-administer-a-live-gateway) | gateway admins | works |
| [Run it on an OpenWrt router](#run-it-on-an-openwrt-router) | router admins | works |
| [Put the gateway behind a fronting TLS proxy](#put-the-gateway-behind-a-fronting-tls-proxy) | gateway admins | works |
| [Deploy it hardened](#deploy-it-hardened) | gateway admins | works |
| [Admit enrolled hosts automatically](#admit-enrolled-hosts-automatically) | realm admins | works |
| [Admit roaming users with a sealed identity](#admit-roaming-users-with-a-sealed-identity) | realm admins, users | works |
| [Admit a whole fleet with one shared seal](#admit-a-whole-fleet-with-one-shared-seal) | fleet owners | works |
| [Bootstrap a host that has no IPA line of sight](#bootstrap-a-host-that-has-no-ipa-line-of-sight) | realm admins | works |
| [Protect a branch office with a subnet router](#protect-a-branch-office-with-a-subnet-router) | platform teams | works |
| [Reach FreeIPA in a cloud from enrolled hosts worldwide](#reach-freeipa-in-a-cloud-from-enrolled-hosts-worldwide) | realm admins | works |
| [Give IPA admins access from unmanaged workstations](#give-ipa-admins-access-from-unmanaged-workstations) | realm admins | works |
| [Give CI runners a short-lived tunnel](#give-ci-runners-a-short-lived-tunnel) | platform teams | works |
| [Connect pods that have no route to the VPC](#connect-pods-that-have-no-route-to-the-vpc) | platform teams | works |
| [Let contractors in, time-limited](#let-contractors-in-time-limited) | platform teams | works |
| [Connect unattended devices to one service](#connect-unattended-devices-to-one-service) | platform teams | works |
| [Meet a CNSA 2.0 requirement](#meet-a-cnsa-20-requirement) | compliance teams | works |
| [Cover legacy systems without PQC](#cover-legacy-systems-without-pqc) | platform teams | works |
| [Native tunnels on iOS, Windows, macOS](#native-tunnels-on-ios-windows-macos) | everyone | planned |

Every use case follows the host's system crypto policy. pqpn adds no
algorithm settings of its own: suite `768` (ML-KEM-768, ML-DSA-65,
SHA-256, AES-256-GCM) is the default, suite `1024` (ML-KEM-1024,
ML-DSA-87, SHA-384) is the CNSA 2.0 choice. See
[Concepts](concepts.md#identities-and-peerid).

## Clients

### Route any app through a post-quantum tunnel, without root

**Why.** Most VPN clients need root to install routes, and most tunnels
are classical.

**What pqpn does.** The client runs as an ordinary user and exposes a
local SOCKS5 (RFC 1928) + HTTP `CONNECT` proxy, immediately usable by
browsers, `curl`, `git` and SSH. The tunnel itself is post-quantum:
mutual ML-DSA authentication pinned by SHA-256 `PeerId`, dual ML-KEM
key exchange, AES-256-GCM frames, and in-band ML-KEM epoch rekeying with
a zero-drop grace window and a 128-packet sliding anti-replay window.

**Status:** works. See [Connecting](client/connect.md).

### Put any command in a full-device tunnel, without root

**Why.** Some commands need whole-device routing, not just
proxy-aware applications.

**What pqpn does.** `pqpn connect --netns -- <cmd>` runs the command in
a private user + network namespace with a TUN interface and routes into
the tunnel, like rootless Podman. No proxy awareness required, no root.

**Status:** works. See [Rootless L3 mode](client/netns.md).

### Use the VPN from the desktop

**Why.** Desktop users want a VPN they can toggle from settings, not a
command line.

**What pqpn does.** A native `NetworkManager` VPN plugin
(`nm-pqpn-service`) exposes full OS-level L3 routing, DNS and desktop
VPN toggles. A GTK3/GTK4 `libnm` editor plugin and a standalone GTK4/Qt6
profile manager ship with it, including interactive `kuipa` prompts on
the desktop.

**Status:** works. See
[NetworkManager and desktop GUI](client/networkmanager.md).

### Choose which traffic goes through the tunnel

**Why.** Not everything should go through the tunnel, and the tunnel
should not need manual route bookkeeping.

**What pqpn does.** The gateway pushes a `RouteConfig` (virtual IP,
routes, DNS, MTU) to each client. Clients split-tunnel with `--route` /
`--exclude-route`, and `--on-demand` opens the tunnel on the first
packet.

**Status:** works. See [Routing and ACLs](gateway/routing.md#client-split-tunneling)
and [Connecting](client/connect.md).

### Use the VPN from an Android phone

**Why.** Phones are where much traffic is, and they need a system VPN,
not a proxy.

**What pqpn does.** An unprivileged `VpnService` app (Kotlin/Compose over
the `pqpn-client` library via UniFFI; `arm64-v8a` and `x86_64`) keeps
several saved gateways, per-connection split profiles (all apps, only
selected apps, all except selected), a Quick Settings tile, configurable
parallel connections, and reconnects after Wi-Fi/mobile changes. Its key is
wrapped by an Android Keystore key.

**Status:** works, with an emulator end-to-end test. See
[Android app](client/android.md).

### Use the VPN from the browser alone

**Why.** Some users cannot install a client or run a local process.

**What pqpn does.** A Chrome MV3 / Firefox extension talks directly to the
gateway: an authenticated HTTPS/2 `CONNECT` proxy for web traffic, plus an
in-browser `pqpn/v1` WebSocket client for extension-native FreeIPA, LDAPv3,
SSH and gateway-management consoles. Firefox container tabs can use different
gateway profiles at once. The `pqpn-browser` crate is a fail-closed stream
adapter for embedding in a browser engine.

**Status:** works. See [Browser integration](client/browser.md).

### Join a device with an invite link or QR code

**Why.** Copying peer IDs and server fingerprints by hand does not scale to
phones and relatives.

**What pqpn does.** `pqpn invite` mints a one-time `pqpn://join` link (and QR
code) on the gateway; the device generates its own identity, joins with
`pqpn join` (or the Android app, or the OpenWrt LuCI page) and is authorized
without editing the allowlist.

**Status:** works. See [Authorizing clients](gateway/authorization.md).

## Gateway administrators

### Stand up a gateway or exit node in minutes

**Why.** A home or cloud VPN should not need hand-built keys, certificates
and TOML.

**What pqpn does.** `pqpn init server --preset home-lan|cloud-exit` creates
keys, a self-signed certificate, `server.toml` and the peer list;
`pqpn init client` writes the client profile. `--exit-node` / `exit_node =
true` sends all IPv4 traffic through the gateway, pinning a bypass route for
the gateway itself in `--tun` mode. `pqpn doctor` checks crypto, config and
connectivity, and `pqpn status` shows live local connections.

**Status:** works. See [Quick start](quickstart.md) and
[Commands](reference/commands.md).

### Run a gateway without root

**Why.** A VPN gateway usually needs root to bind privileged ports and
install routes.

**What pqpn does.** `pqpn-server` runs as an unprivileged user over
HTTP/2 + TLS 1.3, can bind port 443 with the help of the system, and
sits unchanged behind an HTTPS/2 reverse proxy or L7 load balancer.

**Status:** works. See [Deploying a gateway](gateway/deploy.md).

### Authorize clients without restarts

**Why.** Editing an allowlist should not mean restarting the gateway and
dropping every tunnel.

**What pqpn does.** An `authorized_peers` file hot-reloads on `SIGHUP`
or a 2 s `mtime` watch. Each line is one `PeerId` with optional
`principal=`, `routes=`, `allow_cidrs=`, `deny_cidrs=` and `ip=`
bindings.

**Status:** works. See [Authorizing clients](gateway/authorization.md).

### Decide where clients may go

**Why.** A tunnel that forwards anywhere is an SSRF amplifier.

**What pqpn does.** The gateway keeps a virtual IPv4 pool
(`10.100.0.0/16` default), does longest-prefix-match CIDR routing,
source anti-spoofing and peer-to-peer L3 forwarding, and enforces an
anti-SSRF `DestinationAcl` on egress by default, with per-peer
destination limits and pinned virtual IPs.

**Status:** works. See [Routing and ACLs](gateway/routing.md).

### Keep the tunnel up when a gateway dies

**Why.** One gateway is one point of failure.

**What pqpn does.** Gateways share a virtual-IP pool through lease
files, sit behind a layer-4 load balancer with the PROXY protocol, and
detect dead peers on a configurable timeout. Clients fail over with
`fallback_servers`.

**Status:** works. See [Gateway pool](scenarios/ipa-gateway-pool.md)
and [Multi-region](scenarios/ipa-multiregion.md).

### Watch and administer a live gateway

**Why.** Seeing sessions and kicking a peer should not need shell access to
the gateway.

**What pqpn does.** `pqpn manage` and the browser Gateway console speak
`pqpn-mgmt/v1` over the in-band `@pqpn-mgmt` endpoint. `observer_peers` get
read-only views (sessions, peers, routes); `admin_peers` can also kick
sessions, add and remove peers in `dynamic` mode, and create or revoke
browser-proxy tokens. Access is fail-closed.

**Status:** works. See [Gateway API and management](reference/gateway-api.md).

### Run it on an OpenWrt router

**Why.** A router can protect a whole LAN, or be the home gateway.

**What pqpn does.** Static `aarch64` `.apk` (OpenWrt 25.12+) and `.ipk`
(21.02–24.10, GL.iNet 4.x) packages run pqpn as gateway, client or both,
with `procd`, UCI and `fw4` integration, plus a LuCI app for status,
sessions, invites with QR codes, peers, configuration and logs. Targets: ASUS
ZenWiFi BT8 and GL.iNet GL-AX1800.

**Status:** works. See [OpenWrt routers and LuCI](gateway/openwrt.md).

### Put the gateway behind a fronting TLS proxy

**Why.** Port 443 is often already owned by Nginx, Apache, HAProxy, Envoy
or Caddy.

**What pqpn does.** The gateway works behind such a proxy in L4 passthrough
or L7 re-encrypted HTTP/2 mode, with the proxy configured for an unbuffered,
long-lived h2 stream and sticky routing across several gateways.

**Status:** works, with an end-to-end script. See
[Fronting TLS proxy](scenarios/fronting-proxy.md).

### Deploy it hardened

**Why.** A VPN daemon is a tempting target.

**What pqpn does.** A dedicated `pqpn` system user, strict `systemd`
sandboxing (`ProtectSystem=strict`), a confined `pqpn_t` SELinux policy,
and RPM packaging with a COPR build.

**Status:** works. See [Packaging and SELinux](gateway/packaging.md).

## FreeIPA and kuipa

### Admit enrolled hosts automatically

**Why.** An enrolled IPA host already carries a post-quantum identity;
the gateway should use it instead of a hand-maintained list.

**What pqpn does.** FreeIPA CA-signed ML-DSA-65/87 client certificates
are checked against `/etc/ipa/ca.crt`, against a local CRL, failing
closed. No per-client configuration, no restart.

**Status:** works. See
[Certificate and dynamic admission](kuipa/dynamic-admission.md).

### Admit roaming users with a sealed identity

**Why.** A roaming user's key sits on a laptop that gets lost, copied
and backed up.

**What pqpn does.** The client stores only `identity.json.sealed` and
unlocks its ML-DSA key in RAM through the gateway's pre-authentication
`kuipa` relay. The gateway admits by seal, realm and device policy
(`allow_seals`, `allow_realms`, `require_device`, `min_ipeq_version`).

**Status:** works. See [Sealed client identities](kuipa/sealed-identities.md).

### Admit a whole fleet with one shared seal

**Why.** A fleet of hosts needs the same admission without a key per
host.

**What pqpn does.** One shared `kuipa` host seal admits the fleet. Each
host opens it with its own enrollment, and removing a host from the
realm stops its admission.

**Status:** works. See
[Fleet admission with a shared host seal](kuipa/host-seal.md).

### Bootstrap a host that has no IPA line of sight

**Why.** A brand-new host cannot reach the IPA servers before it has a
tunnel, and the tunnel needs an identity.

**What pqpn does.** A `kuipa` enrollment string (`ipa-ku1:` /
`ipa-ku2:`) or an ML-DSA voucher is relayed over the gateway: the host
enrolls and is admitted to a bootstrap VPN session on the same HTTPS/2
connection, with zero line of sight to IPA.

**Status:** works. See [Bootstrapping unenrolled hosts](kuipa/bootstrap.md).

### Reach FreeIPA in a cloud from enrolled hosts worldwide

**Why.** IPA servers sit in a private VPC, but enrolled servers and laptops
everywhere need SSSD, Kerberos and DNS.

**What pqpn does.** One gateway in the VPC is the only public entry point.
Hosts connect with a host-wide TUN and the shared host seal; the gateway
pushes only the IPA servers' `/32`s and enforces them with `allow_cidrs`.
Several regions each get their own gateway and `fallback_servers`.

**Status:** works. See [FreeIPA in the cloud](scenarios/ipa-cloud.md) and
[Multi-region](scenarios/ipa-multiregion.md).

### Give IPA admins access from unmanaged workstations

**Why.** Admins work from laptops with no TPM, host keytab or enrollment.

**What pqpn does.** A dedicated gateway admits only an unlock of a
passkey-protected `kuipa` seal (`min_ipeq_version = 3`), so a copied key file
is not enough, and routes only SSH to a bastion subnet.

**Status:** works. See [Admin access](scenarios/admin-access.md).

## Platform teams

### Protect a branch office with a subnet router

**Why.** Branch machines are ordinary hosts that will not run pqpn.

**What pqpn does.** One Linux box runs `pqpn connect --tun` and forwards the
branch LAN's traffic, authorized with `routes=<CIDR>`. Several branches can
share one gateway, with firewalling on both ends and a return path for the
branch subnets.

**Status:** works. See [Branch office](scenarios/branch-office.md).

### Give CI runners a short-lived tunnel

**Why.** CI runners are created and destroyed constantly, and should not
hold long-lived credentials.

**What pqpn does.** The controller requests a voucher per runner. The
runner enrolls, receives a host certificate, and connects in `--netns`
mode for the life of the job.

**Status:** works. See [CI runners](scenarios/ci-runners.md).

### Connect pods that have no route to the VPC

**Why.** Pods often cannot reach the IPA VPC directly.

**What pqpn does.** An L3 sidecar (or a proxy sidecar for narrow cases)
runs pqpn inside the pod's namespace, so the pod's traffic reaches the
VPC without any change to the pod.

**Status:** works. See [Kubernetes](scenarios/kubernetes.md).

### Let contractors in, time-limited

**Why.** External people need access for a fixed time, and it must stop
on its own.

**What pqpn does.** An allowlist line for the contractor's `PeerId`,
removed on a timer. Offboarding is deleting one line; the gateway stops
admitting the peer at the next reload.

**Status:** works. See [Contractors](scenarios/contractors.md).

### Connect unattended devices to one service

**Why.** Kiosks and sensors need an always-on tunnel to one internal
service and nothing else.

**What pqpn does.** Each device generates its own key at first boot and gets
one `authorized_peers` line; the gateway pushes only the service's `/32`, and
device-to-device traffic is denied.

**Status:** works. See [Edge devices](scenarios/edge-devices.md).

### Meet a CNSA 2.0 requirement

**Why.** Regulated systems may demand CNSA 2.0 algorithms.

**What pqpn does.** Suite `1024`: ML-KEM-1024, ML-DSA-87, SHA-384,
AES-256-GCM. One suite per gateway, regulated hosts pinned to it,
general hosts on the default suite.

**Status:** works. See [Compliance split](scenarios/compliance-split.md).

### Cover legacy systems without PQC

**Why.** RHEL 7/8 hosts have no ML-KEM or ML-DSA.

**What pqpn does.** Either an on-host relocatable `/opt/pqpn` bundle, or
an off-host PQPN subnet router authorized with `routes=<CIDR>` — zero
changes on the legacy host.

**Status:** works. See [Legacy clients](scenarios/legacy-clients.md).

## Planned

### Native tunnels on iOS, Windows, macOS

**Why.** These platforms have their own TUN APIs, and a VPN that only works
on Linux and Android leaves them out.

**What pqpn would do.** The I/O-free protocol core (`pqpn-proto`) and
the `PacketDevice` abstraction are ready for iOS `NEPacketTunnelProvider`,
Windows Wintun and macOS `utun`. The platform integrations themselves are
not built yet; the built-in SOCKS5/`CONNECT` proxy and the browser extension
are the available routes meanwhile.

**Status:** planned. See [Cross-platform](reference/cross-platform.md).