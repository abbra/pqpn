# CI runners and build farms

Ephemeral runners (VMs or containers, in several clouds, no root inside jobs)
must reach a few internal services: the artifact store (`10.20.5.10:443`), git
over ssh (`10.20.5.11:22`), and IPA (DNS, LDAP, KDC) for Kerberos service
tickets. Nothing is exposed publicly except one PQPN gateway.

```mermaid
flowchart LR
    subgraph A["Cloud A"]
        R1["runner<br/>pqpn-job"]
    end
    subgraph B["Cloud B"]
        R2["runner<br/>pqpn-job"]
    end
    R1 -->|"HTTPS/2 :443, ML-KEM + ML-DSA"| GW
    R2 -->|"HTTPS/2 :443"| GW
    subgraph VPC["Internal VPC 10.20.0.0/16"]
        GW["pqpn-server<br/>pqpn-ci0, nft, NAT"] --> ART["artifacts .5.10:443"]
        GW --> GIT["git .5.11:22"]
        GW --> IPA["IPA .1.11 / .1.12"]
    end
```

All files are in `contrib/examples/ci-runners/`,
or in `/usr/share/doc/pqpn-doc/examples/ci-runners/` with the `pqpn-doc` package.

| Concern | Choice |
|---|---|
| Runner identity | No per-runner entry on the gateway. At first boot the runner redeems a **single-use, name-bound, leased IPA voucher** ([bootstrap](../kuipa/bootstrap.md)), enrols, and obtains an ML-DSA host certificate; jobs then authenticate with it (`client_ca`). |
| Jobs have no root | `pqpn connect --netns` ([netns](../client/netns.md)): a user + network namespace for one command; no `CAP_NET_ADMIN`. Boot-time enrolment is root and happens before any job runs. |
| Reachability | `push_routes` is four `/32`s; the namespace has no other uplink. Gateway `deny_cidrs = 0.0.0.0/0` + `allow_cidrs` for the same four hosts; nftables restricts ports. |
| Pool | One `/20` per trust level (4093 virtual IPs), see [Pool sizing](#pool-sizing-and-churn). |
| Trust levels | One gateway per level (release, pull request), each with its own host-name suffix, pool, TUN, and allow-list. |
| Wrapping | Only the steps that need internal services go through `pqpn-job`; checkout and package downloads use the runner's own network. |

## 1. IPA: host group, DNS names, voucher key

```sh
{{#include ../../../contrib/examples/ci-runners/ipa/setup.sh}}
```

A voucher is a post-quantum blind signature naming one host
(`--fqdn`), a realm, an IPA server, and a lifetime. It is single use. With
`--lease-hours` the realm stops issuing the host tickets after that time and
removes the host an hour later, so a runner that is never deleted ages out of
IPA.

## 2. Gateway

`server.toml` (release runners):

```toml
{{#include ../../../contrib/examples/ci-runners/gateway/server.toml}}
```

`gateway-nft.conf` carries the port filter and NAT for both trust levels:

```nft
{{#include ../../../contrib/examples/ci-runners/gateway/gateway-nft.conf:7:}}
```

Install `gateway-sysctl.conf` (`/etc/sysctl.d/`) and load the nft file. Open
`443/tcp` (and `8443/tcp` for the PR gateway) in the cloud firewall **only to the
runner clouds' egress ranges**. Then:

```sh
pqpn server --config /etc/pqpn/server.toml --check
systemctl enable --now pqpn-server.service
pqpn peer-id --identity /etc/pqpn/identity.json     # bake into the runner image
```

The PR gateway is the same file with a different suffix, pool, TUN, and
allow-list (see [Trust boundary](#trust-boundary)):

```toml
{{#include ../../../contrib/examples/ci-runners/gateway/server-pr.toml:9:}}
```

### Pool sizing and churn

`subnet = "10.100.0.0/20"` has 4096 addresses; `.0`, `.1` (gateway), and the
broadcast address are reserved, leaving **4093**. The gateway
hands them out like this (see also [Routing and ACLs](../gateway/routing.md)):

- A runner gets one virtual IP when its handshake completes and a `/32` route
  for it. Extra `--shards` connections of the same runner share the address.
- When the peer disconnects, the gateway removes the route and returns the
  address to the pool.
- Addresses are handed out **in turn**, starting over at the end and skipping
  those in use. A freed address is therefore not reused until all others had
  their turn, up to 4093 allocations later. Runner churn does not recycle an address quickly, so logs
  keyed by virtual IP stay unambiguous for a while, but it is not a guarantee.
- The pool lives in gateway memory. After a gateway restart the runners'
  tunnels are gone and new ones get fresh addresses.
- Each runner uses a virtual IP twice, once for the boot tunnel and once per
  job step (each `pqpn-job` is a separate connect and a separate address, in
  sequence). The pool only runs short through **sessions the gateway still
  considers alive**: a runner VM that is deleted without closing its
  connection keeps its address until the gateway notices. The gateway probes
  each tunnel with a keepalive and drops one that sends nothing for 90 s
  (`dead_peer_timeout_secs`), so a vanished runner frees its
  address within about a minute and a half. Size with margin: the
  `/20` suits a few hundred concurrent runners; use a `/18` or `/16`
  (`10.100.0.0/16`, as in the other examples) for thousands.
- When the pool is exhausted the handshake fails with *virtual IP pool
  exhausted* and `pqpn-job` exits non-zero. Let the CI job retry the step.

## 3. Controller: issue a voucher per runner

The autoscaler (or whatever creates runners) runs this for each new runner and
puts the output into that runner's user-data. It needs `voucher.jwk` and the
quota file, so it is a trusted component:

```sh
{{#include ../../../contrib/examples/ci-runners/controller/issue-voucher.sh}}
```

`kuipa-voucher quota` counts every voucher ever signed, not live ones; raise it
as the farm churns.

## 4. Runner image and boot

The image contains `pqpn`, `kuipa`, `ipa-client`, a `runner` user, the CI agent
(`ci-runner.service`, **not** enabled), the two scripts below, and these
configs with the gateway's peer id filled in:

`/etc/pqpn/bootstrap.toml`, used once by root at boot:

```toml
{{#include ../../../contrib/examples/ci-runners/runner/bootstrap.toml}}
```

`/etc/pqpn/client.toml`, used by every job step:

```toml
{{#include ../../../contrib/examples/ci-runners/runner/client.toml}}
```

Only secrets travel in the cloud-init user-data:

```yaml
{{#include ../../../contrib/examples/ci-runners/runner/cloud-init.yaml}}
```

`/usr/local/sbin/pqpn-runner-bootstrap` (root, once):

```sh
{{#include ../../../contrib/examples/ci-runners/runner/pqpn-runner-bootstrap}}
```

The outer part opens a tunnel with `--kuipa-voucher-file`; the gateway admits
it because `kuipa enroll` just got a `200 OK` for that voucher on the same
connection. Inside it, `ipa-client-install` finishes enrolment and the host
requests a certificate for a key that belongs to `runner`. The CI agent starts
only afterwards.

## 5. Jobs

`/usr/local/bin/pqpn-job`:

```sh
{{#include ../../../contrib/examples/ci-runners/runner/pqpn-job}}
```

The wrapped command runs in a private namespace whose only interface is
`pqpn0` and whose `/etc/resolv.conf` is the pushed IPA DNS. It cannot reach the
Internet, so wrap single steps, not the whole job. The workspace on disk is
shared with the rest of the job.

GitHub Actions:

```yaml
{{#include ../../../contrib/examples/ci-runners/jobs/github-actions.yml}}
```

GitLab CI:

```yaml
{{#include ../../../contrib/examples/ci-runners/jobs/gitlab-ci.yml}}
```

The tunnel is reachability only. Authorisation is still the service's: the
artifact store takes a token from the CI secret store, git a deploy key, and
Kerberos a keytab or ticket the job is given. The `ldap-check` step shows
`kinit` reaching the KDC through the tunnel.

## Trust boundary

**Anything that runs as `runner` can use the tunnel with that runner's
rights.** A compromised job can run `pqpn-job` itself, read `~/.pqpn/host.key`
and `host.crt` (pqpn needs to read them as that user), and open any connection
the gateway allows. The tunnel does not know which build step is "legitimate".
What bounds the damage is what the gateway lets a runner of that level reach:

| Lever | Where | Effect |
|---|---|---|
| `allow_cidrs` | `server.toml` | Which hosts, per gateway. Also blocks runner-to-runner traffic. |
| nftables | `gateway-nft.conf` | Which ports, per TUN (`iifname`), so per trust level. PQPN does no port filtering. |
| Separate gateway per level | `server-pr.toml` | Own host-name suffix (`allowed_san_suffixes`, `allow_enrollment_suffixes`), own pool and TUN. A PR runner's certificate is not accepted by the release gateway. |
| Voucher `--fqdn` and `--hostgroup` | `issue-voucher.sh` | The controller decides which level a runner may join; a voucher is single use and expires. |
| Cloud firewall | `443/tcp` | Only the runners' clouds can reach the gateway at all. |
| Service-side auth | artifact store, git, IPA | Read-only versus write, per-job tokens. A port allow-list cannot say "read only". |
| One job per runner | autoscaler | The key and certificate die with the VM; never mix trust levels on one runner. |

Things that are *not* separated: the pushed routes are a convenience, not a
control (the gateway ACL and nftables are); the boot stage needs IPA's HTTPS
port (certificate request), so every runner can reach it afterwards; and the
user-data (with the already spent voucher) stays readable from the cloud
metadata service by the job unless you block it for the `runner` user.

## Verify

```sh
kuipa-voucher show < voucher.txt                        # fqdn, hostgroup, lease, bound:false
# on a fresh runner, as `runner`:
pqpn-job -- ip -4 addr show pqpn0                       # 10.100.x.y/32
pqpn-job -- ip route                                    # four /32 routes via pqpn0
pqpn-job -- curl -fsS --cacert /etc/ipa/ca.crt https://artifacts.ipa.test/
pqpn-job -- ssh -o BatchMode=yes git@git.ipa.test true
pqpn-job -- curl -m 5 https://example.com               # fails: no uplink
pqpn-job -- nc -zv -w 5 10.20.5.11 443                  # fails: not in the allow-list
# on the gateway:
nft list table inet pqpn_ci                             # counters on the drop rule
```

## Limits

- **Nothing here was run end to end.** What was run: `pqpn server --check`
  and `pqpn connect --check` accept every TOML (with placeholder paths);
  `nft -c -f gateway-nft.conf` in a throwaway network namespace accepts the
  ruleset (it was not loaded); `kuipa-voucher request | sign | finish` works
  offline and `kuipa-voucher show` prints the expected claims; the shell
  scripts pass `sh -n` and the YAML parses.
- **Untested:** `kuipad add-voucher-key`, the voucher join, the lease and
  host-group semantics, `ipa-client-install` on a runner, a host requesting an
  ML-DSA certificate for its own principal (the [FreeIPA CI](../development/ci.md) does this
  with an admin ticket), user namespaces on your runner image, nftables rules live,
  systemd, cloud-init, and the GitHub/GitLab snippets.
- **The OTP-less enrollment string** (`ipa-ku1:IPA.TEST:<anchor>:<expiry>`)
  is accepted by `pqpn` when a voucher is given, but no command is known to
  print it; take it from your `kuipa`/IPA deployment.
- **Vouchers are bearer secrets until used.** `pqpn connect` can pass
  `kuipa_ephemeral_key` (`--kuipa-ephemeral-key`) to `kuipa enroll`, so a
  voucher issued with `--binding` can be used. This scenario's templates do not
  bind; see `kuipa enroll --help` for the key and `--binding` flow. Without it, a voucher that leaks from user-data before first use can
  enrol another host with that name; the single use, the short `--days`, and
  the name bound by `--fqdn` limit it.
- **The job credential is a readable key.** The gateway checks the certificate
  chain and validity window, and revocation only if you set `client_crl` (a
  local CRL file; this scenario does not). Without it, a key stolen by a job
  can be used from anywhere until the certificate expires, even after the host
  is gone from IPA. Use a short-lived certificate profile if your CA has one and
  the cloud firewall allow-list above.
- Per-runner ACLs exist only for peers listed in `authorized_peers`
  (`allow_cidrs=`/`deny_cidrs=`). Certificate-admitted runners get the
  gateway-wide `allow_cidrs`, `deny_cidrs` and `push_routes`, and can be limited by
  the names in their certificates with [access rules](../reference/configuration.md#access-rules-by-group). Pools are per gateway unless `shared_pool_dir` is set (see the
  gateway-pool page), and nothing else is shared, so each trust level needs its
  own gateway. Rate limits are
  per client address, so runners behind one cloud NAT share them.
- The pushed DNS servers are IPA's, so a job can resolve any internal name in
  the IPA zone even though it can only connect to four hosts. `--netns` needs
  unprivileged user namespaces, which many container runtimes disable by
  default; container executors need `pqpn`, the key, and `/dev/net/tun` inside
  the container. IPv4 only (the example sets no `ipv6_subnet`). A 4-hour lease also caps Kerberos use on the
  runner.
