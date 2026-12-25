# NetworkManager

On a Linux desktop, PQPN connections can be managed like any other VPN: in GNOME
Settings, with `nmcli`, or in the PQPN editor for GNOME and KDE Plasma.

## 1. Install the `NetworkManager` plugin

```sh
sudo dnf install NetworkManager-pqpn NetworkManager-pqpn-gnome
sudo systemctl restart NetworkManager
```

`NetworkManager-pqpn` is the plugin itself. `NetworkManager-pqpn-gnome` adds
**PQPN** to GNOME Settings and `nm-connection-editor`; reopen GNOME Settings after
installing it. To install from source instead, see
[Building from source](../development/building.md#networkmanager-plugin).

## 2. Add and manage connections

```sh
pqpn join --nm                    # asks for the invite link, registers in NetworkManager
# or manually from an existing profile:
pqpn init client --server vpn.example.com:8444 --server-peer-id <GW_ID> --name work
pqpn nm add work                  # references ~/.config/pqpn/work.toml
# or copy all settings inline into NetworkManager's vpn.data:
pqpn nm add work --inline
# for you only: no administrator password needed, ends when you log out
pqpn nm add work --only-me

nmcli connection up pqpn-work
nmcli connection down pqpn-work
pqpn nm list
pqpn nm remove pqpn-work
```

For headless provisioning (Ansible, Kickstart, RPMs), generate a standalone
`.nmconnection` keyfile:

```sh
pqpn nm keyfile work --inline --out pqpn-work.nmconnection
```

## 3. GNOME Settings and `nm-connection-editor`

Choose **PQPN** in **GNOME Settings → Network → VPN → "+"** or in
`nm-connection-editor`. Both can import and export `.toml` profiles.

![PQPN connections under VPN in GNOME Settings](images/gnome-settings-vpn.png)

![PQPN VPN editor from the NetworkManager plugin](images/nm-plugin-editor.png)

The **IPv4 exit node** setting can follow the gateway and profile routes
(the default for existing connections), force the IPv4 default route through
the VPN, or prevent that default route even if advertised. More-specific routes
still apply. An exit requires gateway forwarding and authorization; it is not a
kill switch.

IPv6 is not covered by this control. If the gateway assigns an IPv6 address
([`ipv6_subnet`](../gateway/routing.md#ipv6-dual-stack)), the plugin sets it up with the
IPv6 routes and DNS servers the gateway sends, including a default route if it sends `::/0`.
Other IPv6 traffic uses the underlying network. The MTU must be at least 1280. A connection added
by an older version has IPv6 disabled; allow it with
`nmcli connection modify pqpn-work ipv6.method auto`.

### If the gateway goes away

When the gateway restarts or stops answering, the connection stays up and the plugin
tries to reconnect, first after a second and then at least every 15 seconds or so.
Programs do not have to be restarted, but their open connections may break. Meanwhile
the routes stay, so traffic meant for the VPN waits instead of going around it.

After 5 minutes the plugin gives up and NetworkManager ends the connection. To keep
trying until you disconnect:

```bash
nmcli connection modify pqpn-work vpn.persistent yes
```

It gives up sooner if trying again is no use:

- The gateway refuses this device, for example because it was suspended or revoked.
- The gateway has another identity than before.
- The key is [protected](#prompts-for-protected-keys) and you would have to type a
  passphrase or PIN again. Connect again yourself then. A key bound to this computer
  opens without you. For a security key that needs only a touch, you are asked once.

A silent gateway is noticed after 90 seconds, one that closes the connection at once.
This is not a kill switch: when the plugin gives up, traffic uses your normal connection.

## 4. The PQPN editor

[The PQPN editor](editor.md) joins gateways, changes settings and adds connections
to NetworkManager for you.

## Supported `vpn.data` keys

| Key | Description |
|---|---|
| `config` | Path to a `pqpn` TOML client profile. |
| `gateway` | Gateway `host:port`. |
| `sni` | TLS SNI / HTTP/2 authority. |
| `server-peer-id` | Pinned gateway ML-DSA `PeerId`. |
| `identity` | Path to client `identity.json`, PKCS#8 PEM key, or `.sealed` file. |
| `ca-cert` | Optional PEM CA bundle for outer TLS verification (default: the system trust store). |
| `suite` | `768` (default) or `1024`. |
| `shards` | Parallel tunnel connections (`1`–`16`, default `1`). |
| `routes` | Comma-separated extra CIDRs (IPv6 ones need an IPv6 address from the gateway). |
| `exit-node` | `yes` forces the IPv4 default route; `no` suppresses it; omitted follows gateway and profile routes. |
| `kuipa-bin`, `kuipa-passphrase-file`, `kuipa-passkey-pin-file`, `kuipa-request`, `kuipa-host-keytab` | `kuipa seal open` options. |
| `kuipa-passphrase-flags`, `kuipa-passkey-pin-flags`, `kuipa-password-flags`, `kuipa-response-flags` | `2`: ask each time and never store the answer. `pqpn nm add` sets them. Without them NetworkManager drops the answer of a user who may not change the connection. |
| `kuipa-ask-passphrase`, `kuipa-ask-passkey-pin` | Set `yes` to pre-request `kuipa-passphrase` / `kuipa-passkey-pin` via `NetworkManager` `NeedSecrets`. |

## Whose files a connection uses

### Connections for one user

`pqpn nm add --only-me` (and the desktop editor) limit a connection to you, through
`connection.permissions`. The plugin starts as root, creates the TUN device, then
permanently becomes that user before it opens the profile, keys and certificates or
runs `kuipa`. So such a connection reaches only files you can read yourself, and
`kuipa_host_keytab` does not work with it. NetworkManager 1.56 and later start these
connections only with a plugin that declares this; after updating from an older
`NetworkManager-pqpn`, restart NetworkManager or the computer.

### Connections for all users

An administrator adds a connection for all users. The tunnel is the system's and stays up
when the user logs out, but the profile, keys and `kuipa` seal can still be a user's,
for example a seal bound to the TPM or to their FIDO2 token.

If a user controls the profile or another file the connection names, the plugin
becomes that user after creating the TUN device, exactly as above. That is so if they own
the file, a directory above it or a symbolic link on the way. The user's profile
can therefore not make root read a file or run a program, and all files it names must be
readable by that user.

The plugin stays root only if root controls all of them, as with a profile in `/etc/pqpn`.
It refuses files of root that others can write to.

Any user of the computer may be able to activate such a connection. The factors of the
seal still apply, and prompts go to whoever activates it.

## Prompts for protected keys

If a connection's key is [protected with `kuipa`](../kuipa/sealed-identities.md),
the desktop asks for the passphrase, PIN or one-time code when you connect, and
shows notices such as "Touch your security key". The answer is not stored. With
`nmcli`, use `nmcli --ask connection up`.

How the plugin works is described in
[NetworkManager plugin internals](../development/networkmanager-plugin.md).
