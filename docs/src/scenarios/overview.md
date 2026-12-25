# Scenarios overview

The pages in this chapter are worked deployments. Each one pairs a short
design discussion with complete configuration files under `contrib/examples/`
(in `/usr/share/doc/pqpn-doc/examples/` with the `pqpn-doc` package),
pulled into the page, and ends with a `Limits` section that says what was and
was not exercised. Start from the question you are answering, not from the
order of the pages.

Most of them share one running example: a FreeIPA domain `ipa.test` whose
servers sit in a private network, reached through one or more `pqpn-server`
gateways. They differ in **who connects** and **how the gateway decides to
admit them**.

## Choosing a scenario

| You have | Read | Admission | Client data plane |
|---|---|---|---|
| Old systems without ML-KEM or ML-DSA (RHEL 7/8) | [Legacy clients](legacy-clients.md) | allowlist | `--tun` on the host, or a modern subnet router |
| IPA servers in a cloud, enrolled hosts and laptops everywhere | [FreeIPA in the cloud](ipa-cloud.md) | shared kuipa host seal | `--tun` |
| Blank VMs that must enroll before they can reach IPA | [Blank VM to fleet member](ipa-bootstrap.md) | seal, plus kuipa bootstrap | `--tun` |
| One gateway is not enough | [Gateway pool](ipa-gateway-pool.md) | as above | `--tun` |
| Several regions, each with its own IPA servers | [Multi-region](ipa-multiregion.md) | as above | `--tun`, `fallback_servers` |
| A branch LAN of ordinary machines | [Branch office](branch-office.md) | allowlist with `routes=` | `--tun` subnet router |
| IPA admins on unmanaged workstations | [Admin access](admin-access.md) | passkey-protected seal | `--netns` |
| Ephemeral CI runners | [CI runners](ci-runners.md) | host certificate from a voucher enrollment | `--netns` |
| Hosts that need ML-KEM-1024 and ML-DSA-87 | [Compliance split](compliance-split.md) | one suite per gateway | `--tun` |
| External people, time-limited | [Contractors](contractors.md) | allowlist line, removed on a timer | `--netns` |
| Pods with no route to the IPA VPC | [Kubernetes](kubernetes.md) | allowlist | `--tun` in a sidecar |
| Unattended devices, one service only | [Edge devices](edge-devices.md) | allowlist | `--tun` |
| Port 443 already owned by Nginx, Apache, HAProxy, Envoy or Caddy | [Fronting TLS proxy](fronting-proxy.md) | allowlist (L7) or any (L4) | any |

## Building blocks the pages reuse

- **Admission.** An `authorized_peers` allowlist (one PeerId per line, with
  optional `principal=`, `routes=`, `allow_cidrs=`, `deny_cidrs=`, `ip=`),
  FreeIPA CA-signed client certificates, or `kuipa` seals. The
  [FreeIPA and kuipa chapter](../kuipa/overview.md) explains the mechanisms;
  the scenarios choose between them.
- **Data plane.** `--tun` is host-wide and needs root. `--netns` gives a
  rootless private namespace for one command. The default proxy mode needs
  neither, but only carries TCP. See [client modes](../reference/commands.md).
- **Enforcement.** The gateway's destination ACL and per-peer policy decide
  *where* a client may go. pqpn does no NAT and no port filtering, so the
  pages that need either pair the gateway with nftables.
- **Resilience.** A dead-peer timeout, client `fallback_servers`, a shared
  virtual-IP pool and a layer-4 load balancer (with PROXY protocol) cover
  gateway failure. The pool and multi-region pages show how these combine.

## What these pages are not

They are examples, not tested runbooks. The configurations are accepted by
`pqpn server --check` and `pqpn connect --check`, and the pqpn mechanisms they
rely on are covered by tests. The one exception is
[Fronting TLS proxy](fronting-proxy.md), which has an automated
end-to-end test. The other pages were not run
end to end against real FreeIPA, kuipa, TPMs, load balancers or Kubernetes,
although the kuipa seal and bootstrap mechanisms have a live FreeIPA suite
(see [Testing and FreeIPA CI](../development/ci.md)). Each page's `Limits`
section lists what remains unverified. Names such as `ipa.test`, the example
CIDRs and `<GATEWAY_PEER_ID>` are placeholders.
