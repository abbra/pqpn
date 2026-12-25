# FreeIPA in the cloud, enrolled hosts worldwide

IPA servers live in a cloud VPC; enrolled servers and roaming laptops anywhere
must reach them for SSSD (LDAP), Kerberos (KDC), and DNS. One PQPN gateway
in the VPC is the only public entry point.

```mermaid
flowchart LR
    L["Laptop<br/>(on demand)"] -->|"HTTPS/2 :443, ML-KEM + ML-DSA"| GW
    S["Branch server<br/>(always on)"] -->|"HTTPS/2 :443"| GW
    subgraph VPC["Cloud VPC 10.20.0.0/24"]
        GW["pqpn-server<br/>pqpn-gw0, nft, NAT"] --> M["master1 .11"]
        GW --> R["replica1 .12"]
    end
```

All files are in `contrib/examples/ipa-cloud/`,
or in `/usr/share/doc/pqpn-doc/examples/ipa-cloud/` with the `pqpn-doc` package.

| Concern | Choice |
|---|---|
| Admission at scale | One shared kuipa seal `pqpn-vpn` for host group `vpn-clients`; `authorized_peers` stays empty ([host seal](../kuipa/host-seal.md)). |
| Reachability | `push_routes` lists only the IPA servers' `/32`s; clients keep every other route local. |
| Enforcement | Gateway `deny_cidrs = 0.0.0.0/0` + `allow_cidrs` for the IPA servers (also blocks client-to-client), then an nftables allow-list of ports. |
| Return path | `masquerade` on `pqpn-gw0`; no VPC route needed. |
| SSSD / Kerberos | Host-wide TUN (`tun = true`), so `sssd`, `kinit`, and `ssh` need no proxy; Kerberos over TCP because of the tunnel MTU. |
| Laptops | Tunnel started by a NetworkManager dispatcher script when a network appears, stopped when the last one goes. |

## 1. IPA: host group and seal

```sh
{{#include ../../../contrib/examples/ipa-cloud/ipa/setup.sh:6:21}}
```

Copy the seal id into `allow_seals` below.

## 2. Gateway

`server.toml`:

```toml
{{#include ../../../contrib/examples/ipa-cloud/gateway/server.toml}}
```

Also install `gateway-sysctl.conf` (`/etc/sysctl.d/`) and `gateway-nft.conf`
(loaded by `nftables.service`). Open `443/tcp` in the cloud security group.
Then:

```sh
pqpn server --config /etc/pqpn/server.toml --check
systemctl enable --now pqpn-server.service
```

## 3. Every enrolled host (servers and laptops)

Run as root, per host ([details](../kuipa/host-seal.md)):

```sh
kinit -k
kuipa seal device add admin/pqpn-vpn --tpm
pqpn keygen --dir /etc/pqpn
kuipa seal file admin/pqpn-vpn /etc/pqpn/identity.json --out /etc/pqpn/identity.json.sealed
shred -u /etc/pqpn/identity.json
```

`/etc/pqpn/client.toml`:

```toml
{{#include ../../../contrib/examples/ipa-cloud/clients/client.toml}}
```

SSSD and Kerberos tweaks for a host that is sometimes offline:
`sssd-ipa.conf` → `/etc/sssd/conf.d/`, `krb5-tunnel.conf` →
`/etc/krb5.conf.d/`.

## 4a. Always-on hosts

```sh
install -m 0644 pqpn-client.service /etc/systemd/system/
systemctl enable --now pqpn-client.service
```

## 4b. Roaming laptops (on demand)

Install the same `pqpn-client.service` but **do not enable** it. Install
`90-pqpn-on-demand` as `/etc/NetworkManager/dispatcher.d/90-pqpn-on-demand`
(mode `0755`):

```sh
{{#include ../../../contrib/examples/ipa-cloud/clients/90-pqpn-on-demand}}
```

Boot, resume, or a roam to new Wi-Fi starts the tunnel before the login
screen is used, so the first SSSD login is online. After the tunnel is up SSSD
leaves offline mode within `offline_timeout`. Manual control:
`systemctl start|stop pqpn-client`.

## 4c. Laptops that connect on the first packet

An alternative to the dispatcher: `pqpn connect --on-demand` creates `pqpn0`
and its routes at boot, and opens the tunnel only when something sends the
first IPv4 packet (SSSD or `kinit` toward an IPA server, usually). The packet
that triggered it is delivered, and after a drop (roam, suspend, gateway
restart) the next packet reconnects. No dispatcher script is needed: enable
`pqpn-client.service` with this profile instead.

```toml
{{#include ../../../contrib/examples/ipa-cloud/clients/client-on-demand.toml}}
```

It costs an identity per laptop. The gateway pins an address by PeerId, and
the shared seal has one PeerId for the whole fleet, so a laptop needs its own
key and its own line on the gateway:

```sh
pqpn init client --server vpn.ipa.test:443 --server-peer-id <GATEWAY_PEER_ID> --dir /etc/pqpn   # on the laptop
echo '<LAPTOP_PEER_ID> ip=10.100.0.101 allow_cidrs=10.20.0.11/32,10.20.0.12/32' \
    >> /etc/pqpn/authorized_peers                                                              # on the gateway
```

Give every laptop its own `ip=` (they must not collide) and the same `address`
in its `client.toml`. Use either this or the dispatcher on one laptop, not both.

## Verify

```sh
ip -4 addr show pqpn0            # 10.100.x.y/16
ip route get 10.20.0.11          # dev pqpn0
sssctl domain-status ipa.test    # Online
kinit alice && ldapsearch -Y GSSAPI -H ldap://master1.ipa.test -b '' -s base
```

## Limits

- **Nothing here was run end to end**; `pqpn server`/`connect --check` accept
  the configs, but the nftables rules, dispatcher script, and the host-seal
  flow were not exercised. The flow depends on your `kuipa` version
  supporting host members and TPM devices.
- A tunnel that is up stays up after a host is removed from `vpn-clients`
  until it reconnects.
- The dispatcher does not detect that the laptop is already on the corporate
  network; there the tunnel is harmless but unnecessary.
- `kuipa_host_keytab` is read by `pqpn-client.service` as root; the
  NetworkManager plugin cannot use it, so laptops use the dispatcher rather than
  a `nmcli` VPN connection.
- On-demand laptops (4c) do not use the shared seal, so the host-group
  admission and revocation by `vpn-clients` membership do not apply to them:
  revoke by removing the laptop's `authorized_peers` line. The gateway only
  pushes routes after the tunnel is open, so `routes` in the profile must
  cover everything that should trigger it. Not run against a real gateway
  with IPA; only the `--on-demand` mechanics were exercised locally.
