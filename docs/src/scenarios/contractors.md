# Contractors and temporary access

External contractors work on their **own laptops** (not IPA-enrolled, no root
needed) and may reach **one project subnet**, `10.20.7.0/26`, for a fixed
period. A dedicated PQPN gateway admits each contractor by name, and access
ends on a date.

```mermaid
flowchart LR
    C["Contractor laptop<br/>sealed identity, netns"] -->|"HTTPS/2 :443, ML-KEM + ML-DSA"| GW
    C -. "(1) kuipa unlock, relayed" .-> GW
    subgraph NET["Your network"]
        GW["contractor gateway<br/>pqpn-gw0, nft, NAT"] -->|"ssh, https only"| P["project 10.20.7.0/26"]
        GW -. "kuipad" .-> IPA["IPA master1"]
    end
```

All files are in `contrib/examples/contractors/`,
or in `/usr/share/doc/pqpn-doc/examples/contractors/` with the `pqpn-doc` package.

| Concern | Choice |
|---|---|
| Who may connect | One `authorized_peers` line per contractor, `principal=<user>@IPA.TEST`. No `allow_seals`/`allow_realms`, so no IPA user is admitted without a line. |
| Proof of presence | `require_fresh_unlock = true`: every connection needs a live kuipa unlock by that principal on the same HTTPS/2 connection. |
| Key on their laptop | The ML-DSA identity is sealed to the contractor's own kuipa seal, device-bound (TPM or security key), seal lifetime = engagement length. |
| Time limit | Authoritative: the `authorized_peers` line is removed on the end date (`at` job). Defence in depth: IPA principal expiry and seal `--expires`. |
| Reachability | `push_routes` is the project `/26`; gateway `deny_cidrs = 0.0.0.0/0` + `allow_cidrs` the `/26` (also blocks contractor-to-contractor); nftables allows only 22 and 443. |
| Why a dedicated gateway | The ACL is gateway-wide. A second audience (employees, another project) needs a second gateway. |
| Contractor side | `netns = true`: rootless, and only the shell `pqpn connect` opens can use the tunnel. |

## What the gateway checks

Exactly these rules apply:

- A peer in `authorized_peers` **with** `principal=P` is admitted only if `P`
  completed a `200 OK` kuipa unlock on the **same HTTPS/2 connection** at most
  `fresh_unlock_ttl_secs` (default 60) ago. The record's principal is the
  *seal owner*. This check runs whether or not `require_fresh_unlock` is set.
- A peer **without** `principal=` is admitted when `require_fresh_unlock` is
  off, and **always refused** when it is on. That is why this example turns it
  on: a line pasted without `principal=` fails closed.
- For such a peer the gateway checks only the principal. `allow_seals`,
  `allow_realms`, `require_device`, and `min_ipeq_version` are **not**
  evaluated; they apply to dynamic admission and certificates. Device and
  factor requirements come from the seal itself, enforced by `kuipad`.
- Bindings are verified by the kuipa relay. `pqpn server` builds it when
  `[kuipa]` has servers (as here), `require_fresh_unlock`, or a `principal=`
  line is present at startup. A gateway started with none of these and later
  given a `principal=` line **refuses** that peer (and closes its tunnel),
  logging that it has no relay to verify the binding; restart with `[kuipa]`
  configured. Keep the `[kuipa]` section.
- `authorized_peers` is re-read within about 2 s: removing a line closes that
  peer's tunnel (see Limits for peers admitted other ways).

## 1. Gateway

`server.toml`:

```toml
{{#include ../../../contrib/examples/contractors/gateway/server.toml}}
```

Install `gateway-sysctl.conf` (`/etc/sysctl.d/`) and `gateway-nft.conf`
(loaded by `nftables.service`):

```sh
{{#include ../../../contrib/examples/contractors/gateway/gateway-nft.conf:10:}}
```

Install `offboard.sh` as `/usr/local/sbin/offboard.sh`, create an empty
`/etc/pqpn/authorized_peers` readable by the `pqpn` user, open `443/tcp`, then:

```sh
pqpn server --config /etc/pqpn/server.toml --check
systemctl enable --now pqpn-server.service
```

## 2. IPA: create the account

As an IPA administrator (`kinit admin`):

```sh
ipa/onboard.sh contractor1 30
```

```sh
{{#include ../../../contrib/examples/contractors/ipa/onboard.sh:12:18}}
```

It prints the one-time password, the contractor's `client.toml`, and the
gateway commands for step 4. `--principal-expiration` ends the Kerberos
principal on the last day. Optionally give the `contractors` group a short
password lifetime with `ipa pwpolicy-add contractors --priority 1 --maxlife 30`.

`client.toml` (printed by the script, saved as `~/.config/pqpn/project.toml`):

```toml
{{#include ../../../contrib/examples/contractors/clients/client.toml}}
```

## 3. Contractor laptop, once

This needs the KDC and `kuipad` once, for the password change and for
creating the seal: do it at your office, or over any path to IPA you already
have. (pqpn's relay only carries unlocks, not `kuipa seal create`.)

```sh
kinit contractor1@IPA.TEST              # forces the password change
mkdir -p ~/.config/pqpn/project && cd ~/.config/pqpn/project
pqpn keygen --dir .                     # prints the peer-id: send it to the admin
kuipa seal create pqpn-project --require device --expires 30
kuipa seal device add pqpn-project --tpm        # or --passkey for a security key
kuipa seal file pqpn-project identity.json --out identity.json.sealed
shred -u identity.json
```

Use the same number of days as in `onboard.sh`. Afterwards the laptop holds
only the sealed key; `kem.json` is not needed by the client.

## 4. Gateway: authorize and schedule the end

Run the commands `onboard.sh` printed, as root on the contractor gateway:

```sh
pqpn authorize <CONTRACTOR_PEER_ID> --name contractor1 \
    --principal contractor1@IPA.TEST --config /etc/pqpn/server.toml
echo "/usr/local/sbin/offboard.sh contractor1 --now" | at "23:59 2027-01-31"
```

The gateway picks the line up within 2 seconds (or on `systemctl reload`).
The `--name` is the label `offboard.sh` matches on.

## 5. Contractor connects

```sh
pqpn connect project                    # shell in a namespace with the tunnel
ssh dev@10.20.7.10                      # inside that shell
```

## Verify

```sh
# contractor, inside the shell
ip route                                # 10.20.7.0/26 via pqpn0, nothing else
curl -m3 https://10.20.7.10/            # works (443)
curl -m3 http://10.20.7.10:8080/        # times out (nft)
ping -c1 10.20.0.11                     # fails (ACL): other networks unreachable

# gateway
journalctl -u pqpn-server | grep -i 'kuipa seal recovery succeeded'
```

After `offboard.sh contractor1`, `pqpn connect project` must be rejected.

## Offboarding

Early or on the end date (the `at` job runs the first command):

```sh
/usr/local/sbin/offboard.sh contractor1 --now   # gateway: remove line, restart
ipa user-disable contractor1                    # IPA: no more tickets
kuipa seal revoke pqpn-project                  # contractor's seal; or let --expires lapse
```

Removing the line and reloading stops new connections **and closes the
tunnel** of a peer admitted through `authorized_peers` (the gateway logs
`peer removed from allowlist, closing tunnel`). `--now` additionally restarts
the service, which ends every session on this gateway; it is now only a
belt-and-braces step, for example when the tunnel was admitted by a kuipa
seal or a certificate instead of this file.

## Limits

- **Nothing here was run end to end.** `pqpn server --check` and
  `pqpn connect --check` accept the configs, `nft -c` accepted the ruleset in a
  throwaway user namespace, and the scripts were run with a stubbed `ipa` and
  `systemctl`. Not exercised: `kuipa` (seal create/open, relay), FreeIPA,
  `at`, the live nftables rules, systemd, a real tunnel.
- **Tunnels not admitted through `authorized_peers` survive** a reload and
  user disablement, as do tunnels of peers kept in the file. Removing the line
  closes its tunnel within about 2 s; the `at` job still relies on `offboard.sh`
  having run. There is no maximum tunnel lifetime in pqpn.
- **Per-user ACLs** are `allow_cidrs=` / `deny_cidrs=` on the contractor's
  `authorized_peers` line, so contractors of different projects can share a
  gateway; `push_routes` stays gateway-wide, and `routes=` is for subnets
  *behind* a peer, not an allow-list.
- **IPA expiry may not stop the tunnel.** It was not verified whether `kuipad`
  refuses an unlock for an expired or disabled principal when the seal needs
  only a `device` factor. Treat the `authorized_peers` line as the control and
  IPA expiry and seal `--expires` as backups. Adding `ticket` to the seal
  (`--require device,ticket`) ties unlocks to a live Kerberos login, but the
  laptop then needs a TGT before it is connected, which this example does not
  provide.
- A contractor's gateway-bound principal proves they unlocked *a* seal of
  theirs, not that it holds the connecting key; the key itself is bound to the
  `PeerId` in the line.
- The scheduled removal is an `at` job on one host: if `atd` is down or the
  gateway is rebuilt, the access does not expire by itself. Check
  `authorized_peers` against your contractor list periodically.
- The laptop is the contractor's. Sealing the key and `netns` limit what
  leaves the tunnel, not what runs on the machine, and anything they run
  inside the namespace can reach the project ports.
- Seal creation needs a one-time path to IPA (step 3), which is outside pqpn.
