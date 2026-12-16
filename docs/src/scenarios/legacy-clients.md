# Protecting legacy non-PQC systems (RHEL 7 / RHEL 8)

Older systems such as **RHEL 7** (OpenSSL 1.0.2, kernel 3.10) and **RHEL 8**
(OpenSSL 1.1.1, kernel 4.18) lack native post-quantum cryptography (ML-KEM /
ML-DSA) in their system TLS, Kerberos, and SSH stacks, leaving their network
traffic exposed to Harvest-Now-Decrypt-Later (HNDL) attacks.

`pqpn` protects these systems in two complementary ways:

```mermaid
flowchart LR
    subgraph OnHost["Scenario 1: On-host legacy client"]
        App7["RHEL 7/8 apps<br/>(SSSD, Kerberos, TLS 1.2, SSH)"] --> Tun7["/opt/pqpn/bin/pqpn --tun<br/>(private OpenSSL 3.5+/4.0)"]
    end

    subgraph OffHost["Scenario 2: Off-host PQPN subnet router"]
        Leg["Untouched RHEL 7/8 VLAN<br/>(192.168.50.0/24)"] --> Edge["Modern Linux PQPN client<br/>(pqpn --tun + ip_forward)"]
    end

    Tun7 -->|"ML-KEM + ML-DSA + AES-256-GCM<br/>over HTTPS/2"| GW["pqpn-server<br/>(tun_ifname = pqpn-gw0)"]
    Edge -->|"ML-KEM + ML-DSA + AES-256-GCM<br/>routes=192.168.50.0/24"| GW
    GW --> IPA["FreeIPA / Internal Services"]
```

## Scenario 1: On-host `pqpn` client (RHEL 7 / RHEL 8)

Because `pqpn` only needs OpenSSL 3.5+/4.0 at runtime and standard Linux
`/dev/net/tun` + `NETLINK_ROUTE` (available since Linux 2.6), it runs directly
on RHEL 7 and RHEL 8 without modifying the system OpenSSL library.

### Build a relocatable `/opt/pqpn` bundle

Build inside a container matching the target's oldest `glibc` (glibc 2.17 for
RHEL 7, glibc 2.28 for RHEL 8) with OpenSSL 3.5+/4.0 installed:

```sh
contrib/legacy/build-legacy-bundle.sh pqpn-legacy-x86_64.tar.gz
```

The bundle ships `/opt/pqpn/bin/pqpn` with `RPATH=$ORIGIN/../lib` alongside a
private copy of `libcrypto.so`, `libssl.so`, `ossl-modules/`, and a
RHEL 7/8-compatible `systemd` unit (`contrib/legacy/pqpn-client.service`).

### Install on the RHEL 7 / RHEL 8 host

```sh
tar -xzf pqpn-legacy-x86_64.tar.gz
sudo ./pqpn/install.sh
```

Create `/etc/pqpn/client.toml` with `tun = true` (host-wide `pqpn0`):

```toml
server = "vpn.ipa.test:8444"
sni = "vpn.ipa.test"
server_peer_id = "<GATEWAY_PEER_ID>"
identity = "/etc/pqpn/identity.json"
tun = true
ifname = "pqpn0"
```

Authorize the host on the gateway (`pqpn authorize <PEER_ID> --name rhel8-app`),
then start the persistent tunnel:

```sh
sudo systemctl enable --now pqpn-client.service
```

All host traffic matching the gateway's `push_routes` (for example, SSSD,
Kerberos, LDAP, SSH, and legacy TLS 1.2) now traverses `pqpn0` encrypted with
post-quantum ML-KEM + ML-DSA + AES-256-GCM.

---

## Scenario 2: Off-host PQPN subnet router (zero changes on RHEL 7 / 8)

When a legacy host or appliance cannot be modified at all, place a modern
Linux host (Fedora / RHEL 10) running `pqpn connect --tun` in front of the
legacy subnet (for example `192.168.50.0/24`).

### 1. Authorize the edge router with `routes=<CIDR>` on the gateway

On `pqpn-server`:

```sh
pqpn authorize <EDGE_CLIENT_PEER_ID> \
  --name legacy-vlan-router \
  --route 192.168.50.0/24
```

This writes `routes=192.168.50.0/24` into `authorized_peers` (live-reloaded
without restarting `pqpn-server`). When the edge router connects:

- `L3Router` accepts packets sourced from `192.168.50.0/24` (in addition to
  the router's virtual IP), while still dropping any other spoofed source.
- Return packets from FreeIPA / internal services destined for
  `192.168.50.0/24` are routed back through `pqpn-gw0` → `L3Router` → the
  edge router's encrypted tunnel — **bidirectional, zero NAT**.

### 2. Enable IP forwarding on the edge router

On the modern Linux host running `pqpn connect --tun`:

```sh
sudo sysctl -w net.ipv4.ip_forward=1
```

Point the legacy RHEL 7/8 hosts' route for the IPA / corporate subnet at the
edge router's LAN IP. Every packet between the legacy VLAN and the IPA
servers is now transparently wrapped in post-quantum PQPN on the wire.
