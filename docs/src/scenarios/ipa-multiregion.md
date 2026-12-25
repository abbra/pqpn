# FreeIPA in several regions, one gateway each

IPA servers run in three regions (eu `10.20.0.0/24`, us `10.30.0.0/24`,
ap `10.40.0.0/24`). Each region has its own PQPN gateway in front of its own
IPA servers; roaming hosts connect to one of them. The setup builds on
[FreeIPA in the cloud](ipa-cloud.md) (same seal, same host-wide TUN client);
this page covers only what changes with more than one gateway.

```mermaid
flowchart LR
    H["Roaming host"] -->|"vpn.ipa.test<br/>geo-DNS"| GE & GU & GA
    subgraph EU["eu 10.20.0.0/24 · pool 10.100.0.0/18"]
        GE["pqpn-server"] --> E["ipa-eu1, ipa-eu2"]
    end
    subgraph US["us 10.30.0.0/24 · pool 10.100.64.0/18"]
        GU["pqpn-server"] --> U["ipa-us1, ipa-us2"]
    end
    subgraph AP["ap 10.40.0.0/24 · pool 10.100.128.0/18"]
        GA["pqpn-server"] --> A["ipa-ap1, ipa-ap2"]
    end
    E -. "IPA replication, not pqpn" .- U
    U -.- A
```

All files are in `contrib/examples/ipa-multiregion/`,
or in `/usr/share/doc/pqpn-doc/examples/ipa-multiregion/` with the `pqpn-doc` package.

| Concern | Choice |
|---|---|
| Virtual addresses | Gateways share no state, so each gets a **non-overlapping slice** of `10.100.0.0/16` as `subnet`; a host reconnecting to another region gets a different address. |
| Reachability | Each gateway pushes (`push_routes`) and allows (`allow_cidrs`) only **its region's** IPA servers, and pushes them as `dns`. |
| Admission | The **same** `pqpn-vpn` seal id in every gateway's `allow_seals`; one host group, one `kuipa seal`, valid everywhere. |
| Pre-tunnel unlock | `[kuipa.servers]` lists only the region's IPA servers. |
| Gateway identity | One shared `identity.json` (one pinned `PeerId`); `kem.json` and TLS certificate are per gateway. |
| Picking a region | Default profile `client.toml` uses a geo-DNS name; `eu.toml`, `us.toml`, `ap.toml` pin one region. |
| Config upkeep | One template per file plus [`gen-regions.sh`](#3-gateway-configs); the only per-region values are name, IPA subnet, and pool slice. |
| SRV preference | IPA locations, so SSSD and Kerberos prefer the servers behind the connected gateway. |

## 1. IPA

Create the host group and the shared seal once, exactly as in
[ipa-cloud, step 1](ipa-cloud.md#1-ipa-host-group-and-seal). IPA replicates
both to every region, so no per-region seal is needed. Then define one
location per region:

```sh
{{#include ../../../contrib/examples/ipa-multiregion/ipa/locations.sh:10:}}
```

## 2. Gateway identity

The client pins the gateway `PeerId`, which is the hash of the ML-DSA key in
`identity.json`. Use one `identity.json` on all gateways and keep a separate
`kem.json` for each (the client does not pin the KEM key; the gateway signs it
into every handshake). On the first gateway:

```sh
pqpn keygen --dir /etc/pqpn
pqpn peer-id --identity /etc/pqpn/identity.json    # the <GATEWAY_PEER_ID> for all profiles
```

On the others, generate their own keys, then overwrite `identity.json` with
the first gateway's (mode `0600`):

```sh
pqpn keygen --dir /etc/pqpn
scp gw-eu:/etc/pqpn/identity.json /etc/pqpn/identity.json
```

Each gateway also needs a TLS certificate valid for `vpn.ipa.test` **and** its
own `vpn-<region>.ipa.test`, issued as in ipa-cloud.

### Shared versus separate gateway identities

| | Shared `identity.json` (chosen) | One identity per gateway |
|---|---|---|
| Client profile | One `server_peer_id`; the geo-DNS name works. | One `server_peer_id` **per region**, so a profile can only name one region; geo-DNS cannot be used, a wrong region fails the pin. |
| Compromise | The key sits in three clouds; losing any gateway lets an attacker present the fleet's gateway identity (the outer TLS certificate must still validate). | Losing one gateway exposes only that region's identity. |
| Rotation | Replace on every gateway and re-pin on every client at once. | Per region. |

Shared was chosen because the point of this layout is one profile on every
enrolled host. If your threat model rejects a replicated key, use one identity
per gateway, drop `client.toml`, and hand out only the per-region profiles with
region-specific `server_peer_id`s. Protect the key at rest with
[`kuipa protect`](../gateway/deploy.md) either way.

## 3. Gateway configs

`gateway/server.toml.in` and `gateway/gateway-nft.conf.in` are templates. The
script fills in the three per-region values:

```sh
{{#include ../../../contrib/examples/ipa-multiregion/gen-regions.sh:8:}}
```

| Region | `@NET@` (IPA servers `.11`, `.12`) | `@POOL@` (`subnet`) |
|---|---|---|
| eu | `10.20.0` | `10.100.0.0/18` |
| us | `10.30.0` | `10.100.64.0/18` |
| ap | `10.40.0` | `10.100.128.0/18` |

`./gen-regions.sh out` writes `out/eu/`, `out/us/`, `out/ap/`. The template:

```toml
{{#include ../../../contrib/examples/ipa-multiregion/gateway/server.toml.in}}
```

On each gateway install the matching `server.toml` in `/etc/pqpn/`,
`gateway-nft.conf` (loaded by `nftables.service`), and `gateway-sysctl.conf`
(`/etc/sysctl.d/`). Then:

```sh
pqpn server --config /etc/pqpn/server.toml --check
systemctl enable --now pqpn-server.service
```

The nftables template does no NAT: the IPA servers see the clients' real
virtual addresses, which is why the slices must be unique per region. In each
region add a route for that region's slice to the gateway (cloud route table,
disable source/destination check). If you cannot, add a `masquerade` rule as
in `ipa-cloud/gateway/gateway-nft.conf`; the slices can then overlap, but
IPA logs lose the per-client address. Open `443/tcp` in each region's firewall.

## 4. DNS

- `vpn-eu.ipa.test`, `vpn-us.ipa.test`, `vpn-ap.ipa.test`: plain A records,
  each to its own gateway.
- `vpn.ipa.test`: a geo- or latency-routed record over the same three
  addresses, with health checks against `443/tcp` at your DNS provider.

## 5. Hosts

Seal the identity and enrol the host exactly as in
[ipa-cloud, step 3](ipa-cloud.md#3-every-enrolled-host-servers-and-laptops).
The sealed file is the host's own and is not tied to a gateway, so it works in
every region. Install the profiles in `/etc/pqpn/` and the same
`pqpn-client.service` as ipa-cloud; it starts `client.toml`.

`client.toml` (geo-DNS, nearest gateway):

```toml
{{#include ../../../contrib/examples/ipa-multiregion/clients/client.toml}}
```

`eu.toml` (fixed region; `us.toml` and `ap.toml` differ only in the host name):

```toml
{{#include ../../../contrib/examples/ipa-multiregion/clients/eu.toml}}
```

To force a region (for example when geo-DNS routes badly, or for testing):

```sh
ln -sf us.toml /etc/pqpn/client.toml && systemctl restart pqpn-client
```

or run `pqpn connect --config /etc/pqpn/us.toml` by hand.

A profile can list `fallback_servers`, tried in order when `server` is
unreachable or refuses the handshake (all must present the pinned PeerId;
this scenario's gateways share one identity). Without that, the only failover
is the DNS layer (health-checked geo-DNS drops a dead gateway from
`vpn.ipa.test` for the next lookup). Failover is tried on each (re)connect,
not mid-session, and the tunnel gets a new virtual address from the new
gateway's slice.

## Verify

```sh
pqpn server --config out/eu/server.toml --check     # each region, Configuration OK
ip -4 addr show pqpn0            # an address inside this region's slice, e.g. 10.100.64.x/18 on us
ip route get 10.30.0.11          # dev pqpn0 when connected to us
ip route get 10.20.0.11          # NOT pqpn0: other regions are not pushed
sssctl domain-status ipa.test    # Online
dig +short vpn.ipa.test          # nearest gateway
```

## Limits

- **Nothing here was run end to end.** `pqpn server --check` on all three
  generated `server.toml` files and `pqpn connect --check` on the three
  profiles pass; the nftables rules, route-to-gateway setup, geo-DNS, IPA
  locations, shared-key copy, and the host-seal flow were not exercised, and
  `gen-regions.sh` was run only to produce the configs checked above.
- **No gateway-to-gateway state.** There is no
  shared pool, no session handover, no live migration between regions;
  switching region reconnects with a new virtual address. Whether the
  client picks up a changed geo-DNS answer on an automatic reconnect or only
  after the service restarts was not checked.
- **Sealed files list IPA servers.** `pqpn connect` forwards the unlock to
  the server names embedded in the sealed file; a regional gateway answers
  `404` for names outside its `[kuipa.servers]`. This works only if the file
  names at least one server of the region and `kuipa seal open` moves on to
  the next endpoint after a `404`. This was not verified; test it
  with your `kuipa` version.
- **Other regions are unreachable through a tunnel.** DNS SRV answers may
  still name servers in other regions; locations only reorder them, so SSSD or
  `kinit` can briefly try an unreachable server before the local one.
- **Admission is fleet-wide.** One seal id in every `allow_seals` means every
  `vpn-clients` host may use every region. To restrict a host to some regions,
  use more than one seal and list only the right ones per gateway.
- **Gateway ACL is gateway-wide.** To let users or hosts reach different
  addresses, list their principals in [access rules](../reference/configuration.md#access-rules-by-group);
  IPA groups cannot be used there yet. Ports are restricted only in nftables.
- Removing a host from `vpn-clients` stops new connections in every region, but
  a tunnel already up stays until it reconnects (as in ipa-cloud).
