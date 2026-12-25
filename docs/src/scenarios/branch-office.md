# Branch offices behind a subnet router

A branch LAN (`192.168.60.0/24`) holds ordinary machines, some of them enrolled
IPA clients using SSSD and Kerberos against the cloud IPA servers
(`10.20.0.11`, `10.20.0.12`). None of them runs `pqpn`. One Linux box at the
branch runs `pqpn connect --tun` and forwards their IPA traffic through the
tunnel. A second branch (`192.168.61.0/24`) uses the same gateway.

This page extends the subnet-router mechanism of
[Protecting legacy systems](legacy-clients.md#scenario-2-off-host-pqpn-subnet-router-zero-changes-on-rhel-7--8)
with two branches, firewalling on both ends, the return path, LAN
distribution of routes, and protection of the router's own key.

```mermaid
flowchart LR
    subgraph B1["Branch 1  192.168.60.0/24"]
        H1["SSSD / Kerberos hosts"] -->|"option 121: IPA /32s via .2"| R1["router .2<br/>pqpn0, nft"]
    end
    subgraph B2["Branch 2  192.168.61.0/24"]
        H2["hosts"] --> R2["router .2<br/>pqpn0, nft"]
    end
    R1 -->|"HTTPS/2 :443, ML-KEM + ML-DSA"| GW
    R2 -->|"HTTPS/2 :443"| GW
    subgraph VPC["Cloud VPC 10.20.0.0/24"]
        GW["pqpn-server<br/>pqpn-gw0, nft, no NAT"] --> M["master1 .11"]
        GW --> R["replica1 .12"]
        RT["VPC route table<br/>192.168.60.0/24, 192.168.61.0/24 -> GW"] -.-> GW
    end
```

All files are in `contrib/examples/branch-office/`,
or in `/usr/share/doc/pqpn-doc/examples/branch-office/` with the `pqpn-doc` package.

| Concern | Choice |
|---|---|
| Admission | One `authorized_peers` line per router with `routes=<branch CIDR>`; no seal or certificate, see [the router's own key](#the-routers-own-key). |
| Addressing | Branch CIDRs are unique across the organisation and disjoint from the VPC (`10.20.0.0/24`) and the tunnel pool (`10.100.0.0/16`). |
| Return path | **No NAT** at the gateway or the router. The VPC route table sends the branch CIDRs to the gateway, see [why](#why-no-nat). |
| Reachability | `push_routes` = the IPA `/32`s, so the router's routes (and thus the LAN's) cover only IPA. |
| Enforcement | Gateway `deny_cidrs`/`allow_cidrs` (also blocks branch-to-branch), gateway nftables with a port list per branch, and a second port list on the router. |
| LAN hosts | DHCP option 121 adds the two IPA `/32`s via the router; the default gateway is untouched. |
| Router key | Plain root-only `0600` file by default; TPM/host-keytab seal as an option. |

## Why no NAT

The gateway could `masquerade` branch traffic (as in [IPA in the
cloud](ipa-cloud.md)), which needs no VPC change. Here it does not, for three
reasons:

- The IPA servers' logs (KDC, LDAP, DNS) then show the real client address,
  `192.168.60.x`, instead of one gateway address for the whole organisation.
- The source address identifies the branch, so the gateway's nftables can give
  each branch its own port list. Behind NAT all branches look alike.
- `routes=` exists for exactly this: the gateway installs
  `192.168.60.0/24 dev pqpn-gw0` in the kernel and routes replies back to the
  right router by prefix.

The cost is one VPC route per branch CIDR pointing at the gateway's network
interface, and "source/destination check" disabled on that interface (names
differ per cloud). If you cannot change the VPC routes, use the `masquerade`
fallback described at the top of `gateway-nft.conf`; the per-branch port lists
then collapse to a single list.

The router does not NAT either. If it did masquerade on `pqpn0`, the packets
would carry its tunnel address and `routes=` would be unnecessary; you would
lose the branch identity for the same reasons.

## 1. On each branch router: identity

```sh
pqpn keygen --dir /etc/pqpn
chmod 0600 /etc/pqpn/identity.json
pqpn peer-id --identity /etc/pqpn/identity.json     # send this ID to the gateway admin
```

Copy the IPA CA certificate to `/etc/pqpn/ipa-ca.crt` (it verifies the
gateway's TLS certificate) and install `pqpn`.

## 2. Gateway

`server.toml`:

```toml
{{#include ../../../contrib/examples/branch-office/gateway/server.toml}}
```

Authorize each router with the LAN behind it:

```sh
pqpn authorize <BRANCH1_PEER_ID> --name branch1-router --route 192.168.60.0/24 --config /etc/pqpn/server.toml
pqpn authorize <BRANCH2_PEER_ID> --name branch2-router --route 192.168.61.0/24 --config /etc/pqpn/server.toml
```

which produces:

```text
{{#include ../../../contrib/examples/branch-office/gateway/authorized_peers.example:6:7}}
```

Install `gateway-sysctl.conf` (`/etc/sysctl.d/`) and `gateway-nft.conf` (loaded
by `nftables.service`), open `443/tcp` in the security group, and add the VPC
routes `192.168.60.0/24` and `192.168.61.0/24` to the gateway's interface.

`gateway-nft.conf`:

```
{{#include ../../../contrib/examples/branch-office/gateway/gateway-nft.conf:12:}}
```

Branch 2 has no `80/443` in its list: its hosts are already enrolled and may
not run `ipa-client-install` or reach the web UI. Replies are accepted only for
connections a branch opened; nothing in the VPC can start a connection toward a
branch.

```sh
pqpn server --config /etc/pqpn/server.toml --check
systemctl enable --now pqpn-server.service
```

## 3. Each branch router

`/etc/pqpn/client.toml` (`branch2-router` differs only in its identity file):

```toml
{{#include ../../../contrib/examples/branch-office/router/client.toml}}
```

Install `router-sysctl.conf` (`/etc/sysctl.d/`), `router-nft.conf` (loaded by
`nftables.service`), and the unit:

```sh
install -m 0644 pqpn-branch.service /etc/systemd/system/
pqpn connect --config /etc/pqpn/client.toml --check
systemctl enable --now pqpn-branch.service
```

`pqpn-branch.service`:

```ini
{{#include ../../../contrib/examples/branch-office/router/pqpn-branch.service}}
```

`router-nft.conf` (adjust `lan_if` and `lan`):

```
{{#include ../../../contrib/examples/branch-office/router/router-nft.conf:10:}}
```

Port lists are checked twice on purpose: a LAN-side mistake on the router
cannot widen what the gateway permits, and a lost gateway rule cannot widen what
the router sends. The default `drop` also makes a tunnel outage fail closed:
without `pqpn0` the kernel would otherwise send IPA traffic out the LAN
interface toward the ISP gateway. Both nft files clamp TCP MSS to the tunnel
MTU of 1400; change all three places together if you change `mtu`.

## 4. LAN hosts

Hosts must send IPA traffic to the router and everything else where it went
before. With DHCP, publish the two IPA `/32`s as classless static routes
(option 121, plus 249 for older Windows). A client that receives option 121
ignores the default-router option, so the existing default route is repeated
inside it, which is the one line people forget.

`dnsmasq-lan.conf` (dnsmasq syntax; any DHCP server offers the same options):

```
{{#include ../../../contrib/examples/branch-office/router/dnsmasq-lan.conf:10:}}
```

The same file makes the router the LAN's DNS server and forwards only
`ipa.test` through the tunnel, so ordinary DNS is unaffected by a tunnel
outage. SSSD finds the KDC and LDAP servers through the `_kerberos`/`_ldap` SRV
records in that zone.

Without DHCP control, or for fixed addresses, use one of:

```sh
ip route add 10.20.0.11/32 via 192.168.60.2           # Linux
ip route add 10.20.0.12/32 via 192.168.60.2
route -p add 10.20.0.11 mask 255.255.255.255 192.168.60.2     # Windows
```

or a "static route" entry for each `/32` on the ISP router, if it is the DHCP
server and offers one (traffic then makes an extra hop through that router).

## The router's own key

The router is an unattended box that must come back from a power cut without a
person to type a passphrase. Its key matters more than a laptop's: anyone who
holds it is admitted as a router and may send **any source address in the
branch CIDR** to the IPA servers' allowed ports.

| | Plain file (default) | Sealed with `kuipa` |
|---|---|---|
| Storage | `/etc/pqpn/identity.json`, `root:root`, mode `0600` | `identity.json.sealed`; opened at each start with the host keytab and TPM |
| Disk image, backup, or discarded drive | Key is exposed unless the disk is encrypted | Worthless without this machine's TPM and a ticket from IPA |
| Whole box stolen | Key is usable | Also usable: the box can open its own seal, and the host keytab sits on the same disk. Only prompt revocation helps |
| Needs | Nothing | Router enrolled in IPA (host keytab), TPM, `kuipa` with host-group seals, a gateway `[kuipa]` section |
| Reconnect | Instant | Each reconnect re-opens the seal through the gateway's relay to the IPA servers: if both are unreachable the branch stays down |
| Revocation | Delete the line in `authorized_peers` | Same, or unshare the seal from the host |

Recommendation: use the plain file and encrypt the root filesystem with a
TPM-bound key (`systemd-cryptenroll --tpm2-device=auto`, independent of
`pqpn`); that gives the same protection against a lifted disk with no IPA
dependency. Choose the sealed variant when the router is already an IPA host
with a TPM and you want admission to depend on IPA group membership. The tunnel
here carries only IPA traffic, so the IPA dependency costs little extra.

Sealed variant (follows [host seal](../kuipa/host-seal.md), with a group of
routers):

```sh
# once, in IPA
ipa hostgroup-add branch-routers
ipa hostgroup-add-member branch-routers --hosts branch1-router.ipa.test --hosts branch2-router.ipa.test
kuipa seal create pqpn-branch --require device,ticket --ticket-delegation refuse
kuipa seal share pqpn-branch --group branch-routers
kuipa seal show pqpn-branch                # seal id for allow_seals
# on each router, as root
kinit -k
kuipa seal device add admin/pqpn-branch --tpm
pqpn keygen --dir /etc/pqpn
pqpn peer-id --identity /etc/pqpn/identity.json     # BEFORE shredding: needed for authorized_peers
kuipa seal file admin/pqpn-branch /etc/pqpn/identity.json --out /etc/pqpn/identity.json.sealed
shred -u /etc/pqpn/identity.json
```

Use `client-sealed.toml` instead of `client.toml`:

```toml
{{#include ../../../contrib/examples/branch-office/router/client-sealed.toml}}
```

Append to the gateway's `server.toml`:

```toml
{{#include ../../../contrib/examples/branch-office/gateway/server-kuipa.toml:3:}}
```

and add `principal=<seal owner>@IPA.TEST` (here `admin@IPA.TEST`) to each
router's line in `authorized_peers`. The router is still listed there, so its
`routes=` apply; the principal binding is what makes the gateway require a
fresh unlock for that peer. Whether the unlock records the seal owner or the
host is a `kuipa` detail; check the gateway log for the principal it reports.

## Adding or changing a branch

```sh
pqpn authorize <ID> --name branch3-router --route 192.168.62.0/24 --config /etc/pqpn/server.toml
ip route add 192.168.62.0/24 dev pqpn-gw0     # now; pqpn re-adds it itself at the next start
# add the VPC route and a gateway nft set for 192.168.62.0/24, then on the router:
systemctl restart pqpn-branch
```

`authorized_peers` reloads without a restart, and a new `routes=` is also added
to the kernel on `pqpn-gw0` at reload (routes are only added, never removed;
`ip route del` a stale one). A router's `routes=` are applied when it connects.

## Verify

On the router:

```sh
ip -4 addr show pqpn0                  # 10.100.x.y/32
ip route get 10.20.0.11                # dev pqpn0
nft list ruleset | grep -c pqpn_branch
```

On the gateway:

```sh
journalctl -u pqpn-server | grep 'client authenticated'    # one line per router
ip route show dev pqpn-gw0             # 192.168.60.0/24, 192.168.61.0/24, 10.100.0.0/16
```

On an ordinary LAN host (not the router):

```sh
ip route get 10.20.0.11                # via 192.168.60.2
ip route get 1.1.1.1                   # via 192.168.60.254, unchanged
ping -c1 10.20.0.11
kinit alice && ldapsearch -Y GSSAPI -H ldap://master1.ipa.test -b '' -s base
sssctl domain-status ipa.test          # Online
```

On `master1`, the KDC and LDAP logs name `192.168.60.x` as the client:

```sh
tcpdump -ni any host 192.168.60.0/24 and port 88
```

Negative tests: from a LAN host, `nc -vz 10.20.0.11 22` fails (not in either
port list); from branch 1, `ping 192.168.61.10` fails (gateway ACL).

## Limits

- **Nothing here was run end to end.** Checked: `pqpn server --check` and
  `pqpn connect --check` accept the configs (including the sealed and `[kuipa]`
  variants); both nft files pass `nft -c` syntax checking in a private
  namespace; `dnsmasq --test` accepts the DHCP file. Not exercised: the
  tunnel carrying packets, the nftables behaviour, the systemd unit, the VPC
  routes, IPA, `kuipa` and TPM.
- **Routes added on reload are not removed, and a connected router picks up
  changed `routes=` only when it reconnects.** With strict `rp_filter` on the
  gateway, replies or branch packets are dropped until the route exists. The
  reload logs a warning if the kernel route could not be installed (for
  example without `CAP_NET_ADMIN`).
- **Overlap is refused, not resolved.** A router whose `routes=` claim a CIDR
  that another connected peer already holds is refused at connect with a
  warning in the gateway log. Exact-CIDR matches are detected; a `/16`
  covering another router's `/24` is not.
- **Per-branch destinations** can be limited with `allow_cidrs=` /
  `deny_cidrs=` on the router's `authorized_peers` line (these apply to
  packets and to proxy TCP, including branch-to-branch). The global ACL still
  applies first.
- **Failover is per client.** A router can list `fallback_servers`, but there
  is no second router and no shared address pool between gateways.
- **Deleting a router's line closes its tunnel** at the next reload (within
  2 s) when it was admitted through `authorized_peers`, which is how this
  scenario admits routers.
- **A stolen router can spoof** any address in its branch CIDR toward the
  allowed IPA ports. Gateway nft cannot tell it from a real LAN host.
- **Only IPv4.** The example sets no `ipv6_subnet`, and its filters and routes are IPv4. IPv6 prefixes behind a branch router were not tested.
- IPA's DNS may refuse recursion or SRV queries from the branch ranges; if so
  allow them in IPA. Not checked.
- The unit runs as root with `ProtectSystem=strict`; the sealed variant, which
  starts `kuipa` and `kinit`, was not tried under these restrictions.
- DHCP option 121 is honoured by Linux, macOS, Windows 10+ and most embedded
  clients; devices that ignore it need the static route.
