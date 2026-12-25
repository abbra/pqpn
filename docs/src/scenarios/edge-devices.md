# Edge devices and kiosks, one service only

A few hundred unattended Linux devices (kiosks, sensors) have no TPM and are
not enrolled in IPA. Each needs an always-on tunnel to one internal service, an
MQTT-over-TLS collector at `10.20.8.20:8883`, and nothing else. One PQPN
gateway is the only public entry point.

```mermaid
flowchart LR
    D1["Kiosk<br/>pqpn0, own key"] -->|"HTTPS/2 :443, ML-KEM + ML-DSA"| GW
    D2["Sensor<br/>pqpn0, own key"] -->|"HTTPS/2 :443"| GW
    D1 -. "denied" .- D2
    subgraph LAN["Internal network 10.20.8.0/24"]
        GW["pqpn-server<br/>pqpn-gw0, nft, NAT"] -->|"tcp/8883 only"| C["collector .20"]
    end
```

All files are in `contrib/examples/edge-devices/`,
or in `/usr/share/doc/pqpn-doc/examples/edge-devices/` with the `pqpn-doc` package.

| Concern | Choice |
|---|---|
| Admission | One `authorized_peers` line per device, written at provisioning time. No IPA, no seal ([why](#key-at-rest)). |
| Keys | Generated on the device at first boot by `provision.sh`; the private key never travels. |
| Address pool | `subnet = 10.100.0.0/22`: 1021 usable addresses for a few hundred devices. |
| Reachability | `push_routes` is the collector's `/32`; every other route stays on the device's own network. |
| Enforcement | Gateway `deny_cidrs = 0.0.0.0/0` + `allow_cidrs` for the collector (this is what blocks device-to-device), then nftables allowing `tcp/8883` and dropping the rest. |
| Return path | `masquerade` on `pqpn-gw0`; the collector needs no route back. |
| Client | Host-wide TUN (`tun = true`), run by systemd as an unprivileged user with `CAP_NET_ADMIN` only; `Restart=always`. |
| Fleet operations | `authorized-peers.sh` adds many devices idempotently and removes one. |

## 1. Gateway

Create the gateway keys and an empty `authorized_peers` (this also writes a
self-signed TLS certificate and a starter `server.toml`, which the next file
replaces):

```sh
pqpn init server --dir /etc/pqpn --hostname edge-vpn.example.test --listen 0.0.0.0:443
pqpn peer-id --identity /etc/pqpn/identity.json     # <GATEWAY_PEER_ID>, for the devices
```

`server.toml`:

```toml
{{#include ../../../contrib/examples/edge-devices/gateway/server.toml}}
```

Install `gateway-sysctl.conf` (`/etc/sysctl.d/`) and `gateway-nft.conf` (loaded
by `nftables.service`):

```text
{{#include ../../../contrib/examples/edge-devices/gateway/gateway-nft.conf:15:}}
```

Install `authorized-peers.sh` as `/usr/local/sbin/authorized-peers.sh`, open
`443/tcp`, then use the packaged unit (it already grants `CAP_NET_ADMIN` for
`pqpn-gw0`):

```sh
pqpn server --config /etc/pqpn/server.toml --check
systemctl enable --now pqpn-server.service
```

## 2. Each device (first boot)

Install `pqpn`, `provision.sh`, `client.toml` (the template, next to the
script), and `pqpn-client.service`. Run the script **at first boot on the
device, not when building the golden image**: an image would give every device
the same key and the same revocation fate.

```sh
{{#include ../../../contrib/examples/edge-devices/device/provision.sh:9:}}
```

Run it as root:

```sh
GATEWAY_PEER_ID=<GATEWAY_PEER_ID> ./provision.sh kiosk-0412 >> /var/lib/provisioning/peer.txt
```

It is idempotent (a second run keeps the key and prints the same line). Its
only output on stdout is `<peer-id> <name>`. The resulting
`/etc/pqpn/client.toml`:

```toml
{{#include ../../../contrib/examples/edge-devices/device/client.toml}}
```

The client logs a warning on every connect that the gateway's TLS certificate
does not verify against the system trust store. That is expected with the
self-signed certificate: the gateway is authenticated by the pinned
`server_peer_id` inside the tunnel.

Start the tunnel:

```sh
install -m 0644 pqpn-client.service /etc/systemd/system/
systemctl enable --now pqpn-client.service
```

```ini
{{#include ../../../contrib/examples/edge-devices/device/pqpn-client.service}}
```

`CAP_NET_ADMIN` is the whole capability set. Running as root with every
capability except it dropped (`setpriv --bounding-set=-all,+net_admin`) is
enough for `pqpn connect` with `tun = true` to open `pqpn0`, address it, and
install the pushed route. With no capability at all it stops with
`cannot open TUN pqpn0: Operation not permitted`. `DeviceAllow=/dev/net/tun`
keeps `DevicePolicy=closed` workable.

## 3. Register devices on the gateway

Collect the lines the devices printed into one file and add them all:

```sh
authorized-peers.sh add peers.txt            # or: ssh gw sudo authorized-peers.sh add < peers.txt
```

```sh
{{#include ../../../contrib/examples/edge-devices/gateway/authorized-peers.sh:1:14}}
```

Running it again with the same file changes nothing (`added 0, already present
N`). A malformed id aborts before the file is touched. The running gateway
picks the new list up within 2 seconds; no restart and no dropped tunnels.
Registering before or after the device boots makes no difference: a device that
is not yet listed is refused and retries.

For a single device, `pqpn authorize <PEER_ID> --name kiosk-0412` does the same
and is also idempotent.

## 4. Deprovision a device

```sh
authorized-peers.sh remove kiosk-0412        # by name (the `# comment`) or by peer id
```

The script deletes the line, replaces the file atomically, runs
`systemctl reload pqpn-server`, and fails loudly if the gateway logged that it
could not reload (an unparsable line anywhere in the file makes the gateway
keep its previous list, so the device would stay admitted). Also remove the
device's credentials at the collector.

### Revocation caveats

- **A reload closes the revoked device's tunnel.** The gateway notices the
  removal within about 2 s, logs `peer removed from allowlist, closing tunnel`,
  and the device's next handshake is refused.
- `authorized-peers.sh remove --restart kiosk-0412` still restarts the gateway
  (**every** tunnel drops and reconnects within about five seconds,
  `RestartSec`); it is no longer needed for this case.
- There is no admin command to close one session other than removing its line. As a stopgap the gateway logs
  `client authenticated … peer_id=… assigned_ip=…` on connect, so you can find
  the device's current virtual address and drop it in nftables
  (`nft insert rule inet pqpn_edge forward ip saddr <assigned_ip> drop`). Remove
  that rule afterwards: addresses are recycled.
- A revoked device that is still powered on retries forever (every 5 s, backing
  off to 5 min on systemd 254+). Revocation does not erase its key: if the same
  key line ever returns to `authorized_peers`, it is admitted again.

## Key at rest

`identity.json` is a plain `0600` file owned by `pqpn-edge`. Anyone who copies
it (stolen disk, root on the device) can impersonate that device from anywhere
until you remove its line. What they get is limited to what the gateway allows
any device: a TLS connection to `10.20.8.20:8883`. So per-device credentials at
the collector (client certificate or username/password) are what protect the
data; the tunnel gives network isolation and a revocable identity, not
device attestation. The collector also cannot tell devices apart by source
address: with NAT it sees the gateway, and without NAT the virtual addresses
change on every reconnect.

A **machine seal** (`kuipa protect --file`) does not improve this. It has no
device or ticket factor, so whoever holds the sealed blob can open it, and it
needs IPA/`kuipa` reachability these devices do not have. It is also not valid
for gateway admission ([host seal](../kuipa/host-seal.md)); that does not matter
here, since admission is `authorized_peers`, but it means the seal buys
nothing. If your devices did have a TPM and IPA enrollment,
use the [IPA cloud scenario](ipa-cloud.md) instead. Without a TPM, the realistic
levers are disk encryption keyed off hardware you control, tamper-resistant
enclosures, and fast revocation.

## Verify

On a device:

```sh
ip -4 addr show pqpn0                  # 10.100.x.y/32
ip route get 10.20.8.20                # dev pqpn0
ip route get 1.1.1.1                   # NOT pqpn0: other traffic stays local
nc -zv 10.20.8.20 8883                 # open
nc -zv -w3 10.20.8.20 22               # times out (nft)
```

On the gateway:

```sh
journalctl -u pqpn-server | grep 'client authenticated'   # peer_id, assigned_ip
journalctl -u pqpn-server | grep DeniedByAcl              # device-to-device / other destinations
```

## Limits

- **Not run end to end.** Run: `pqpn server --check` and `pqpn connect --check`
  on these files; the client in a rootless user+network namespace with only
  `CAP_NET_ADMIN` (tunnel up, `pqpn0` addressed, route to `10.20.8.20/32`
  installed); the gateway's `deny_cidrs`/`allow_cidrs` on a packet to a second,
  non-allowed address (logged `DeniedByAcl`, the collector address was
  forwarded); `gateway-nft.conf` loaded into a namespace; `provision.sh` and
  `authorized-peers.sh` (the latter with `systemctl`/`journalctl` stubbed);
  `systemd-analyze verify` on the unit.
- **Not run:** the unit under systemd as the `pqpn-edge` user (ambient
  capability, `DeviceAllow`, the syscall and address-family filters), the
  `useradd` path of `provision.sh`, traffic through the real nftables rules and
  NAT to a collector, MQTT itself, device-to-device denial at runtime (the
  gateway is designed to check the destination ACL before it looks up the peer), the journal check
  after `remove`, and `RestartSteps` on systemd older than 254.
- Per-device ACLs are `allow_cidrs=` / `deny_cidrs=` on the device's
  `authorized_peers` line (there is no per-group syntax; generate lines per
  class). The gateway-wide `deny_cidrs`/`allow_cidrs` still apply first.
- A device's virtual address can be pinned with `ip=` on its line (inside
  `subnet`, outside any other device's pin); without it addresses are handed
  out per connection. A reconnect while the gateway still holds the old
  session is refused until that session is dropped (at most `dead_peer_timeout_secs`,
  90 by default, for a vanished device).
- One gateway is a single point of failure unless you list `fallback_servers`
  in the profile; there is no shared state between gateways, so a fallback
  gateway needs the same `authorized_peers` and its own pool slice.
- IPv4 only here: the example sets no `ipv6_subnet`, so IPv6 pushed routes are
  skipped in `tun` mode and the collector must be reachable over IPv4.
- The gateway documents rate limiting for the `kuipa` relay only; there is none
  for failed static-peer handshakes, so a large revoked fleet retrying is plain
  load.
- A device that sits on the collector's own LAN still sends collector traffic
  through the tunnel: the pushed `/32` wins over the local subnet route.
