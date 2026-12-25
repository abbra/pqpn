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
pqpn manage peers suspend <64-hex-char-peer-id>   # until `peers resume`
pqpn manage peers revoke <64-hex-char-peer-id>    # for good
pqpn manage enrollments approve <64-hex-char-peer-id>

# Raw RPC call
pqpn manage raw gateway.info
```

### Block a lost or stolen device

- **Suspend** it if it may turn up again. It is disconnected and refused until
  you resume it.
- **Revoke** it if it will not. It is disconnected and refused for good, whether
  it was let in by `authorized_peers`, an invite, a certificate or kuipa. Its
  entry in `join_dir/peers` is deleted. Pending invites that it created or that
  were to replace it are cancelled, so revoke first and then invite the
  replacement.

Some things are left for you to do after revoking a device:

- If you use kuipa or client certificates, also block the user's account, seal
  or certificate if someone else may have it. pqpn refuses this device, but
  another device could still be enrolled with them.
- Revoke browser tokens that were used on the device: a token does not belong to
  a device.
- Delete its line in `authorized_peers`, if it has one. The device is refused
  even with the line there.

To let the same device join again, use a new profile name with `pqpn join`: the
revoked profile keeps its revoked identity.

Revoked devices are kept in `join_dir/revoked`, or in the file that
`revoked_file` names. No command removes a device from it. If you revoked the
wrong one, stop the gateway, delete the device's line from that file, start the
gateway and invite the device again. The gateway does not start if it cannot read
this file, because it would let revoked devices back in. `pqpn gateway-config backup`
includes the file. After restoring an older backup, revoke the devices again that
you revoked since.

All subcommands are listed under [Commands](../reference/commands.md#pqpn-manage);
the protocol is described in [Gateway API](../reference/gateway-api.md).
