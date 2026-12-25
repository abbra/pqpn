# Admin access with a FIDO2 passkey

IPA admins work from unmanaged or personal workstations: no TPM, no host
keytab, no enrollment. They need SSH to a bastion subnet in the cloud
(`10.20.9.0/28`) and nothing else. A dedicated PQPN gateway admits only an
unlock of a **passkey seal**, so a stolen laptop or a copied key file is not
enough: the admin's FIDO2 security key (touch, and PIN if set) is needed too.

```mermaid
flowchart LR
    A["Admin workstation<br/>pqpn connect --netns<br/>and FIDO2 key"] -->|"HTTPS/2 :443, ML-KEM + ML-DSA"| GW
    A -.->|"kuipa relay: passkey unlock"| GW
    subgraph VPC["Cloud VPC 10.20.0.0/16"]
        GW["admin gateway<br/>pqpn-adm0, nft, NAT"] -->|"tcp/22 only"| B["bastions<br/>10.20.9.0/28"]
        GW -.-> K["kuipad on IPA servers"]
    end
```

All files are in `contrib/examples/admin-access/`,
or in `/usr/share/doc/pqpn-doc/examples/admin-access/` with the `pqpn-doc` package.

| Concern | Choice |
|---|---|
| Admission | A dedicated kuipa seal `pqpn-bastion`, shared with the IPA user group `bastion-admins`; `allow_seals` names only that seal and `min_ipeq_version = 3` demands a passkey assertion. `authorized_peers` stays empty. |
| Workstation | No root, no TPM, no host keytab: `pqpn connect --netns` (or the local proxy) and a security key. |
| Gateway | A separate admin gateway: `deny_cidrs`, `allow_cidrs` and `push_routes` are gateway-wide, so another seal on the fleet gateway could not get a tighter ACL. [access rules](../reference/configuration.md#access-rules-by-group) can limit principals, but not seals. |
| Reachability | `push_routes` and `allow_cidrs` list only `10.20.9.0/28`; the ACL also blocks admin-to-admin traffic. |
| Port limit | nftables allows `tcp/22` to the bastions, for netns clients (`forward`) and proxy clients (`output`, user `pqpn`). |
| Return path | `masquerade` on `pqpn-adm0`; the bastions need no route to the VPN pool. |

**Compared with the [fleet host seal](ipa-cloud.md):** there, the seal is shared
with a *host group* and opened by the host itself using its Kerberos host ticket
and a TPM-bound device key, so it identifies machines and needs no human. Here,
the seal is shared with a *user group*, and the opener is a person on a machine
IPA does not manage: the second factor is the person's FIDO2 passkey instead of
a TPM and a host keytab.

## 1. IPA: user group and seal

```sh
{{#include ../../../contrib/examples/admin-access/ipa/setup.sh:6:17}}
```

Copy the seal id into `allow_seals` below.

## 2. Gateway

`server.toml`:

```toml
{{#include ../../../contrib/examples/admin-access/gateway/server.toml}}
```

Install `gateway-sysctl.conf` (`/etc/sysctl.d/`) and `gateway-nft.conf` (loaded
by `nftables.service`):

```nft
{{#include ../../../contrib/examples/admin-access/gateway/gateway-nft.conf:9:}}
```

Open `443/tcp` in the cloud security group, then:

```sh
pqpn server --config /etc/pqpn/server.toml --check
systemctl enable --now pqpn-server.service
```

## 3. Each admin's workstation

Install `pqpn` and `kuipa`, copy `/etc/ipa/ca.crt`, and plug in the security
key. Then, once:

```sh
kuipa seal device add admin/pqpn-bastion --passkey   # wraps the device key with the key's hmac-secret
pqpn keygen --dir ~/.config/pqpn/admin
kuipa seal file admin/pqpn-bastion ~/.config/pqpn/admin/identity.json \
    --out ~/.config/pqpn/admin/identity.json.sealed
shred -u ~/.config/pqpn/admin/identity.json
```

(`admin/` is the seal owner; use the name `kuipa seal list` shows.) The
profile, `~/.config/pqpn/admin.toml`:

```toml
{{#include ../../../contrib/examples/admin-access/clients/admin.toml}}
```

Every connect opens the seal through the gateway relay: `kuipa` asks for the
key's PIN (a terminal prompt) and waits for the touch. To avoid the prompt,
point `kuipa_passkey_pin_file` at a tmpfs file; the touch is still required.

## 4. Using it

Rootless L3, one command:

```sh
pqpn connect admin -- ssh alice@10.20.9.4
```

Or through `~/.ssh/config`, in either mode:

```sshconfig
{{#include ../../../contrib/examples/admin-access/clients/ssh_config}}
```

`ssh bastion` starts a tunnel in a private namespace for that connection and
`ControlPersist` keeps it for later sessions, so there is one touch per
8 hours rather than per command. With the proxy, start
`pqpn connect admin --proxy` in a terminal once, then `ssh bastion-proxy`.

On a GNOME desktop the profile can also be a NetworkManager connection
(`pqpn nm add admin`, [NetworkManager](../client/networkmanager.md)); setting
the `kuipa-ask-passkey-pin` key to `yes` makes the desktop secret agent ask for
the PIN. That route is a host-wide tunnel, not the rootless one.

## Removing an admin

```sh
kuipa seal unshare pqpn-bastion --user bob
```

or remove `bob` from `bastion-admins`. New connections are refused at once; a
tunnel that is already up stays until it reconnects.

## Verify

```sh
pqpn connect admin -- ip -4 addr show pqpn0        # 10.101.0.x/32
pqpn connect admin -- ip route                      # 10.20.9.0/28 dev pqpn0
pqpn connect admin -- nc -zv 10.20.9.4 22           # succeeds
pqpn connect admin -- nc -zv -w 3 10.20.9.4 443     # refused or times out (nft)
pqpn connect admin -- nc -zv -w 3 10.20.0.11 389    # unreachable (no route)
ssh bastion hostname
```

Unplug the key or answer the PIN wrongly: `pqpn connect` must fail before any
tunnel is up.

## Limits

- **Nothing here was run end to end.** `pqpn server --check`,
  `pqpn connect --check` (netns and `--proxy`), and `nft -c` (in a throwaway
  namespace, with another user in place of `pqpn`) accepted the files. The
  passkey flow, the kuipa relay, IPA, FIDO2 hardware, nftables enforcement, and
  `ssh` through `ProxyCommand` were not exercised.
- `kuipa seal create --require device,passkey` follows the
  [sealed identities](../kuipa/sealed-identities.md) page. The `kuipa` CLI used
  to write this lists only `device` and `ticket` under `--require`; check the
  spelling for your version. The gateway's `min_ipeq_version = 3` rejects an
  unlock without a passkey assertion either way.
- Whether `kuipa` can open the seal for a user with no Kerberos ticket (the
  pre-tunnel case) depends on your `kuipa` and realm; this seal does not require
  `ticket`.
- A PIN or touch prompt inside `ProxyCommand` shares the terminal with `ssh`;
  if it misbehaves, use the proxy mode, or start a netns shell once with
  `pqpn connect admin` and run `ssh` inside.
- Admission is bound to the user's group membership and device, not to the
  `PeerId` presented, and the gateway log may show the seal owner rather than
  the opening admin (as for the host seal); accountability comes from the
  bastions' own SSH and SSSD logs.
- Only `tcp/22` is allowed; ICMP to the bastions is dropped, so `ping` fails.
- Client-side failover exists (`fallback_servers`), but only between gateways
  you run; keep a break-glass route (for example a cloud serial console)
  outside PQPN anyway.
- A tunnel opened through a kuipa seal or a client certificate (not through a
  line in `authorized_peers`) stays up after revocation until it reconnects.
  Lines in `authorized_peers` close their tunnels on reload.
