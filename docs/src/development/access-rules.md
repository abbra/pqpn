# Proposal: access rules by group

Status: accepted. [Steps 1 and 2](#steps) are implemented and described in the
[configuration reference](../reference/configuration.md#access-rules-by-group); the rest is
not. The proposal extends the `[access]` section
of `server.toml` so that an administrator can say "the DBAs reach the database on port
5432, and nobody else does", with groups that may come from FreeIPA.

## What existed before

`[access]` names resources (CIDRs) and groups (lists of principals) and says which group
may reach which resource. At start and when a peers file changes, the gateway turns this
into the `allow_cidrs` of each device and checks them for every packet and every proxied
TCP connection. `pqpn access check` previews a decision without a running gateway.

## What is wrong or missing

The first four leave a device with more access than the administrator would expect.

| | Before step 1 | Consequence |
|---|---|---|
| 1 | Rules apply only to devices with `principal=` in a peers file | A device admitted by certificate or by a `kuipa` unlock is **unrestricted**, even if its user is in a group |
| 2 | A person in a group that has no `allow` entry is treated like a person in no group | **Unrestricted**. Deleting a group's last rule opens everything to its members |
| 3 | A device no rule mentions is unrestricted, and this cannot be changed | A forgotten device reaches everything |
| 4 | Browser proxy tokens are checked against the gateway-wide ACL only | A token reaches what its owner's device may not |
| 5 | A resource has no ports | "Only PostgreSQL on this host" cannot be said |
| 6 | The policy of the *sender* is checked for every packet, replies too | A restricted device cannot answer a device outside its resources, so others cannot use what it shares with `pqpn share` |
| 7 | Membership is a list of principals, and a principal in a peers file needs `kuipa` | No groups without `kuipa`, no FreeIPA groups |
| 8 | `[access]` is read only at start | A change needs a restart, which drops every tunnel |
| 9 | The preview leaves out ports, the gateway-wide ACL and live state | It can say ALLOWED for traffic that the gateway drops |

## Proposed configuration

```toml
[access]
default = "deny"          # for devices that are in no group; "allow" lets them reach everything

[access.resources]
web = ["10.0.6.0/24"]                                            # every port, as today
db = { nets = ["10.0.5.10/32"], ports = ["tcp/5432"] }
voip = { nets = ["10.0.7.0/24"], ports = ["tcp/5061", "udp/10000-20000"] }

[access.groups]
staff = ["alice@CORP.EXAMPLE"]                                   # as today
dba = { members = ["bob@CORP.EXAMPLE"], ipa_group = "dba" }      # both are added up
kiosks = { ipa_hostgroup = "kiosks" }
phones = {}                                                      # only devices marked groups=phones

[access.allow]
staff = ["web"]
dba = ["web", "db"]
kiosks = ["web"]
phones = ["voip"]
```

A device can also be put into a group directly, without `kuipa` or FreeIPA:
`pqpn invite --group phones`, or `groups=phones` on its `authorized_peers` line. This is an
attribute rather than a list of names in `[access.groups]`, because names are not unique
and can be changed.

## Rules

1. The gateway-wide ACL and the device's `deny_cidrs` always win.
2. A device with its own `allow_cidrs` is limited to those, whatever its groups. As today,
   this is the way to make an exception for one device.
3. Otherwise a device may reach what any of its groups may reach.
4. A device that is in a group is never unrestricted. If its groups grant nothing, it
   reaches nothing.
5. A device in no group gets `default`. If `[access]` has any rule and `default` is missing,
   it is `deny`.

There are no deny rules between groups, so the order of rules never matters.

**Identity.** The gateway remembers who a session belongs to when it admits it: the
`principal=` of the peers file, the principal of the `kuipa` unlock, or the names in the
verified certificate. A name counts only if it was verified for this connection. This
closes gap 1.

**Replies.** Permission is needed to open a connection, not to answer one. When the gateway
delivers a packet to a restricted device that could not answer it by its rules, it remembers the
addresses, protocol and ports, and lets the answers through: for 3 minutes after the last packet,
and for 3 hours with TCP, which is longer than the usual time to the first keepalive. Only TCP,
UDP, ping, and ICMP errors about a remembered packet count as answers, and a TCP packet that opens
a connection never does. The table has a fixed size per session and forgets what was used least
recently. Unrestricted devices do not use it. `deny_cidrs` also stops replies.

**Ports.** They apply to TCP and UDP. ICMP is allowed to every address of a resource, so that
`ping` and path MTU discovery work. If the port cannot be read (later IP fragments, IPv6
extension headers), a resource with ports does not match.

**Browser tokens.** A token can carry groups too. One without groups gets `default`.

Name lookups through the gateway's own DNS (`dns_stub`) are answered before these checks and
keep working. Any other DNS server that the gateway pushes must be a resource.

## FreeIPA groups

The gateway asks SSSD on its own host, so the host must be enrolled. SSSD already handles
nested groups, caching and authentication, and the gateway needs no IPA credentials.

- `ipa_group`: the groups of the user, by principal.
- `ipa_hostgroup`: the netgroup that FreeIPA keeps for each host group, by host name.

Lookups happen on admission and every 5 minutes for connected devices, never per packet.
If SSSD does not answer, the last answer is used for up to an hour; after that, the device is
in no FreeIPA group. A device that was never looked up is not in one either.

Alternatives: LDAP from the gateway needs credentials, TLS and nested-group code of our own.
Groups inside `kuipa` replies would be better signed, but `kuipa` does not send them.

To verify first: that SSSD finds a user by principal in both cases (own realm, trusted AD
domain), that the netgroup of a host group is visible, and which SELinux rule the confined
service needs to reach SSSD.

## Changing rules

`systemctl reload pqpn-server` reads `[access]` again. If it is invalid, the old rules stay and
the error is logged. After a reload, open proxied TCP connections that are no longer allowed
are closed, and the reply table of each device whose limits changed is emptied, so removing access
works at once.

## Previewing

```console
$ pqpn access check --peer alice-laptop --dest 10.0.5.10 --port 5432
DENIED: alice@CORP.EXAMPLE is in staff, which may not reach db (10.0.5.10 tcp/5432)

$ pqpn access diff --config server.toml.new
alice-laptop   loses  db (tcp/5432)
kiosk-3        gains  web
2 devices change, 14 stay the same
```

- `access check` covers all rules above, including the gateway-wide ACL.
- `access diff` compares a new file with the one in use, for every known device.
- `pqpn manage access check` asks the running gateway, with its live sessions and FreeIPA
  groups. Administrators and observers may ask about any device, others only about their own.
- Later, a **Check Access** page in Manage Gateway uses the same call.

All of them must call the function that the router uses, so that the preview cannot disagree
with the gateway.

## Steps

Each is one pull request that is useful by itself.

1. **Close the gaps** (done): identity from every kind of admission, rules 4 and 5, browser
   tokens, and an `access check` that covers all of it. This closes gaps 1 to 4, and 9 except
   for ports and live state.
2. **Replies and ports** (done). Together, because ports cannot work without the reply table.
   This closes gaps 5 and 6. Packets in a row that belong to one connection are decided once, so
   limits cost next to nothing for bulk traffic. If every packet belongs to another connection,
   one that a limited device receives costs about 35 ns more (`cargo bench --bench router`).
3. **Groups on devices** (`--group`, `groups=`), reload and `access diff`.
4. **FreeIPA groups**, after the checks above.
5. **Management call and GUI page.**

## Not included

- Rules by time or by the strength of the login.
- Host names as resources: their addresses change, and the gateway sees only addresses.
- Showing users only the routes they may use. A client would still be sent every route.
- Filtering what hosts behind the gateway send to devices. That stays with the firewall.

## Decisions

1. `default` is `deny` when `[access]` has rules. It cuts off devices that worked before until
   they are put into a group, but there was no release yet, and a forgotten device is noticed.
2. A device's own `allow_cidrs` replace its groups instead of adding to them, so that they can
   also give one device less.
3. `ipa_group` and `ipa_hostgroup` may require an enrolled gateway host.
