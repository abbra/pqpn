# Managing a gateway

A running gateway can be watched and changed from another device, without a shell
on its host: with `pqpn manage`, in the
[desktop editor](../client/editor.md#manage-a-gateway) or in the
[browser extension](../client/browser.md#built-in-tools).

## Roles

What a device may do depends on where its `PeerId` is listed in `server.toml`:

| Role | Setting | May do |
|---|---|---|
| Administrator | `admin_peers` | Everything below, and make changes |
| Observer | `observer_peers` | See all devices, sessions, invites and statistics |
| Member | `member_peers` | Create invites valid for at most 24 hours |
| Any other device | – | See its own devices, and look up names |

## With `pqpn manage`

Configure `observer_peers` and/or `admin_peers` in `server.toml`:

```toml
observer_peers = [
    "<64-hex-char-monitoring-peer-id>",
]
admin_peers = [
    "<64-hex-char-admin-peer-id>",
]
```

Then run `pqpn manage` using a client profile (`~/.config/pqpn/client.toml` or
`-p <profile>`):

```sh
# Read-only observability (observer or admin)
pqpn manage info
pqpn manage sessions list
pqpn manage peers list
pqpn manage --json router
pqpn manage tokens list
pqpn manage stats
pqpn manage invites list

# Live administration (admin only)
pqpn manage sessions kick --peer-id <64-hex-char-peer-id>
pqpn manage peers add <64-hex-char-peer-id>
pqpn manage tokens create
pqpn manage tokens revoke <64-hex-char-digest>
pqpn manage invites create --name alice-phone --ttl 15
pqpn manage invites revoke <64-hex-char-hash>
pqpn manage peers suspend <64-hex-char-peer-id>
pqpn manage enrollments approve <64-hex-char-peer-id>

# Raw RPC call
pqpn manage raw gateway.info
```

All subcommands are listed under [Commands](../reference/commands.md#pqpn-manage);
the protocol is described in [Gateway API](../reference/gateway-api.md).
