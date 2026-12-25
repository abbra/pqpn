# Compliance split: a CNSA 2.0 gateway next to a general one

Some hosts must use ML-KEM-1024, ML-DSA-87, and AES-256-GCM (suite `1024`, the
[CNSA 2.0 / Category 5 suite](../concepts.md)); everything else is fine on the
default suite `768`. Two gateways run side by side. Each serves one suite,
one network, one admission path.

```mermaid
flowchart LR
    R["regulated-clients<br/>ML-DSA-87 key + IPA cert"] -->|"suite 1024"| GR
    G["vpn-clients<br/>sealed ML-DSA-65 key"] -->|"suite 768"| GG
    GR["gw-reg: pqpn-server<br/>ML-DSA-87 / ML-KEM-1024<br/>pqpn-reg0, nft"] --> E["Enclave 10.30.0.0/24<br/>ipa-reg, app1, db1"]
    GG["gw-gen: pqpn-server<br/>ML-DSA-65 / ML-KEM-768<br/>pqpn-gen0, nft"] --> I["IPA 10.20.0.11-12<br/>intranet 10.20.1.0/24"]
```

All files are in `contrib/examples/compliance-split/`,
or in `/usr/share/doc/pqpn-doc/examples/compliance-split/` with the `pqpn-doc` package.

## What pins the suite (read this first)

`server.toml` has no `suite` key. The suite is decided like this:

- The client proposes a suite in its `ClientHello` (profile `suite = 768|1024`,
  default `768`). The gateway has no list of acceptable suites and does not
  negotiate: before it looks at authorization it checks that **its own
  identity and KEM key algorithms equal the proposed suite**, and otherwise
  closes the stream.
- So a gateway serves exactly the suite its key files were generated for:
  `pqpn keygen --dir D --suite 1024` makes an ML-DSA-87 `identity.json` and an
  ML-KEM-1024 `kem.json`; the default makes ML-DSA-65 and ML-KEM-768. Both
  files must come from the same `keygen` run: a mixed pair serves no client.
- On the client, the identity key's algorithm must equal `suite`; otherwise
  `connect` fails locally with `cipher suite does not match key algorithm`.
  A host that only holds an ML-DSA-87 key therefore cannot form a 768 session
  at all, whichever gateway it contacts.
- There is no fallback and no downgrade path: a mismatch is an error.

Observed in a local test (1024 and 768 gateways, 1024 and
768 clients, all authorized):

| Client key / `suite` | Gateway | Result |
|---|---|---|
| ML-DSA-87 / 1024 | 1024 | connected |
| ML-DSA-65 / 768 | 768 | connected |
| ML-DSA-65 / 768 | 1024 | `http/2 error: stream error received: stream no longer needed` |
| ML-DSA-87 / 1024 | 768 | `http/2 error: stream error received: stream no longer needed` |
| ML-DSA-87 / 768, or ML-DSA-65 / 1024 | either | `protocol error: cipher suite does not match key algorithm` (never sent) |

What this gives you, and what it does not:

| Guarantee | Basis |
|---|---|
| Every session on `gw-reg` uses suite 1024. | Gateway keys; confirmed in a local test. |
| A 768 client is refused by `gw-reg` even if it is in `authorized_peers` or holds a valid certificate. | Suite check runs before authorization. |
| A host holding only ML-DSA-87 material cannot use `gw-gen`. | Same, in the other direction. |
| **Not guaranteed:** that a regulated host uses `gw-reg` for regulated traffic. | The client chooses the gateway. Enforce it in the network: the enclave accepts only `gw-reg`. |
| **Not guaranteed:** that a regulated host holds no 768 key. | pqpn has no notion of "regulated". The IPA split (below) and your issuance policy do. |
| **Not guaranteed:** that the whole path is CNSA 2.0. | See [Limits](#limits). |

## Design choices

| Concern | Regulated (`gw-reg`) | General (`gw-gen`) |
|---|---|---|
| Suite | 1024, from `keygen --suite 1024` | 768, from plain `keygen` |
| Host group | `regulated-clients` (`*.reg.ipa.test`) | `vpn-clients` |
| Admission | ML-DSA-87 FreeIPA host certificate: `client_ca` + `allowed_san_suffixes` | Shared kuipa seal `pqpn-vpn`, `allow_realms = ["IPA.TEST"]` ([host seal](../kuipa/host-seal.md)) |
| Reachability | Three `/32`s in the enclave; deny `0.0.0.0/0`, allow those | IPA servers + `10.20.1.0/24`; enclave never pushed or allowed |
| Virtual pool | `10.101.0.0/24` | `10.100.0.0/16` |
| Port filter | nftables, per service | nftables, IPA ports + ssh/https |
| Client mode | Host-wide TUN | Host-wide TUN |

The ACL (`deny_cidrs`/`allow_cidrs`) is gateway-wide.
[access rules](../reference/configuration.md#access-rules-by-group) can differ
per principal, but one gateway would still hold the traffic and logs of both
sides, so the split is by gateway: different ACLs, different pools, separate logs. A virtual
address in a log tells you which gateway, hence which suite.

## 1. IPA: host groups, issuance policy, seal

```sh
{{#include ../../../contrib/examples/compliance-split/ipa/setup.sh:11:37}}
```

Copy the seal id into `general/server.toml`. Hosts must be in one group only;
the automember exclusion keeps `*.reg.ipa.test` out of `vpn-clients` so a
regulated host cannot open the general seal.

## 2. Regulated gateway

On `gw-reg.ipa.test`:

```sh
pqpn keygen --dir /etc/pqpn --suite 1024
pqpn peer-id --identity /etc/pqpn/identity.json      # -> <REGULATED_GATEWAY_PEER_ID>
```

Create `cert.pem`/`key.pem` for the outer TLS listener as usual (see
[deploying a gateway](../gateway/deploy.md)). `/etc/ipa/ca-regulated.crt` is
the PEM of the CA that signs the ML-DSA-87 host profile. `server.toml`:

```toml
{{#include ../../../contrib/examples/compliance-split/regulated/server.toml}}
```

Install `gateway-sysctl.conf` (`/etc/sysctl.d/`) and `regulated/gateway-nft.conf`:

```sh
{{#include ../../../contrib/examples/compliance-split/regulated/gateway-nft.conf:5:}}
```

Then:

```sh
pqpn server --config /etc/pqpn/server.toml --check
systemctl enable --now pqpn-server.service
```

## 3. General gateway

On `gw-gen.ipa.test`: `pqpn keygen --dir /etc/pqpn` (default suite), peer id as
above (`<GENERAL_GATEWAY_PEER_ID>`), the same sysctl file, and
`general/gateway-nft.conf`. `server.toml`:

```toml
{{#include ../../../contrib/examples/compliance-split/general/server.toml}}
```

Check and start it the same way. Use two hosts: the packaged unit hardcodes
`/etc/pqpn/server.toml`, and the two gateways need different keys, ports or
addresses, TUN names, and pools.

## 4. Regulated hosts

Generate an ML-DSA-87 key and request a host certificate with the regulated
profile ([commands](../kuipa/dynamic-admission.md)):

```sh
openssl genpkey -algorithm ML-DSA-87 -out /etc/pqpn/host.key
chmod 600 /etc/pqpn/host.key
openssl req -new -key /etc/pqpn/host.key -subj "/CN=$(hostname -f)" \
  -addext "subjectAltName=DNS:$(hostname -f)" -out /etc/pqpn/host.csr
ipa cert-request /etc/pqpn/host.csr --principal="host/$(hostname -f)" \
  --profile-id pqpnMLDSA87 --certificate-out=/etc/pqpn/host.crt
```

`/etc/pqpn/client.toml`:

```toml
{{#include ../../../contrib/examples/compliance-split/clients/regulated-client.toml}}
```

## 5. General hosts

As in [fleet admission](../kuipa/host-seal.md), with the default suite:

```sh
kinit -k
kuipa seal device add admin/pqpn-vpn --tpm
pqpn keygen --dir /etc/pqpn
kuipa seal file admin/pqpn-vpn /etc/pqpn/identity.json --out /etc/pqpn/identity.json.sealed
shred -u /etc/pqpn/identity.json
```

`/etc/pqpn/client.toml`:

```toml
{{#include ../../../contrib/examples/compliance-split/clients/general-client.toml}}
```

## 6. Run the tunnel (both classes)

```sh
install -m 0644 pqpn-client.service /etc/systemd/system/
systemctl enable --now pqpn-client.service
```

with `clients/pqpn-client.service`:

```ini
{{#include ../../../contrib/examples/compliance-split/clients/pqpn-client.service:2:}}
```

## Verify

```sh
# Regulated host: the client logs the suite it established.
journalctl -u pqpn-client | grep 'tunnel established'   # suite=ML-KEM-1024/ML-DSA-87/AES-256-GCM
ip route get 10.30.0.22                                  # dev pqpn0
ip route get 10.20.0.11                                  # not via pqpn0

# Gateway: certificate admission and session, correlated by peer_id.
journalctl -u pqpn-server | grep -E 'authorized via CA-signed|client authenticated'
```

Negative checks worth doing once: point a general host's profile at
`gw-reg.ipa.test` (expect `stream no longer needed`, see the table above) and a
regulated host's at `gw-gen`; from a regulated host, `curl` an IP outside the
enclave and expect no route or a drop.

## Audit

What the gateway writes at the default `info` level:

| Event | Message and fields |
|---|---|
| start | `PQPN HTTPS/2 gateway listening` `local`, `gateway_peer_id` |
| certificate admission | `client authorized via CA-signed ML-DSA certificate` `peer_id`, `cn`, `dns` |
| seal admission (`gw-gen`) | `client authorized dynamically via kuipa seal unlock` `peer_id`, `principal`, `ipeq_version`, `has_device` |
| session | `client authenticated` / `client disconnected` `session_id`, `peer_id`, `assigned_ip` |
| bad certificate (warn) | `client certificate verification failed`, `rejected client certificate: SAN/CN does not match allowed_san_suffixes` |
| ACL (warn) | `dropped L3 packet`, `outbound TcpOpen blocked by gateway ACL` |

Gaps to plan around:

- **The suite is not logged by the gateway.** It is implied by which gateway's
  journal the entry is in; the client logs `suite=...` on its side. Ship
  `gw-reg` logs under their own tag.
- **Refused connections are invisible at `info`.** An unauthorized peer and a
  suite mismatch both end in a `DEBUG` line (`gateway tunnel stream ended`
  with the error), seen only with `pqpn server -v` or `RUST_LOG`. Run `-v`
  for an audit that must record refusals, and expect volume. Source
  addresses of refused clients are not logged at `info` either; capture
  them at nftables (`log` on `tcp dport 443`) if you need them.
- The shared-seal path logs the seal owner as the principal, not the host
  ([host seal](../kuipa/host-seal.md#limits)); `gw-reg` has no such gap, since
  the certificate's `cn`/`dns` names the host.

## Limits

- **Nothing here was run end to end.** The two `server.toml`s and two client
  profiles pass `pqpn server --check` and `pqpn connect --check`, and the
  suite behaviour in the table was observed on loopback (debug build, proxy
  mode). The nftables rules, systemd units, FreeIPA commands (`caacl-*`,
  automember exclusion, `cert-request --profile-id`), the ML-DSA-87
  certificate profile and issuing CA, `kuipa` sealing and the pre-tunnel
  relay, and admission by certificate against a real IPA CA were **not**
  exercised. Importing an ML-DSA-87 profile (`ipa certprofile-import`) needs
  a CA that can sign it; `pqpnMLDSA87` is a placeholder.
- **This is not a compliance claim.** pqpn's tunnel uses suite 1024
  algorithms, but the outer TLS 1.3 layer (OpenSSL, selection governed by the
  host's crypto policy; pqpn pins no groups or certificate algorithm) and the
  gateway TLS certificate in this example are outside what the suite setting
  controls. Whether the OpenSSL build or the whole product meets your
  authority's requirements is for you to establish.
- **No OCSP and no CA-algorithm check on client certificates.**
  `client_ca` chains are verified for signature, validity, and trust, and the
  leaf key must equal the handshake key; the CA's own signature algorithm is
  not required to be ML-DSA-87. Revocation is checked only if you set
  `client_crl` (a local CRL file, fail closed; see the authorization page), and
  this scenario does not. Removing a host from `regulated-clients` does not
  stop a certificate it already holds: revoke it in a CRL you distribute, use
  short validity, or remove the CA. An established tunnel
  also stays up until it reconnects.
- **The regulated gateway cannot see "regulated".** It admits whoever holds a
  valid certificate under `allowed_san_suffixes`; keeping 768 keys and the
  general seal off regulated hosts is IPA policy, not something pqpn checks.
- **No shared state between gateways.** Clients may list `fallback_servers`,
  but pools, ACLs, and authorized peers are per gateway. Per-peer ACLs exist
  only for lines in `authorized_peers`; there is no per-IPA-group ACL for
  certificate-admitted hosts, which is why there are two gateways.
- **Seal admission on `gw-reg` is not configured.** A `[kuipa]` section there
  would enable seal admission and the pre-tunnel relay for ML-DSA-87
  identities; sealing a 1024 key was not tried here. With
  `require_fresh_unlock = true` it would also demand an unlock from
  certificate holders.
- **Two gateways on one host** (different `listen`, `tun_ifname`, `subnet`,
  and a custom unit) is plausible but was not tried.
