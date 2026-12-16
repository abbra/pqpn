# Fleet admission with a shared host seal

Listing every machine in `authorized_peers`, or issuing every host a certificate,
does not scale to a large organisation. With a **shared `kuipa` seal** the
gateway needs one setting, the seal's id, and IPA decides which hosts may open
it:

- one seal, `pqpn-vpn`, whose policy requires a **registered device** and the
  opener's **Kerberos ticket**;
- the seal is shared with an IPA **host group** (`vpn-clients`);
- every member host registers its own device (its **TPM**) and seals its PQPN
  identity key to the seal;
- the gateway admits any connection that completes a fresh `200 OK` unlock of
  that seal's id, with a registered device, on the same HTTPS/2 connection.

Opening the seal takes the host's own ticket (from its host keytab) *and* its TPM
bound device key, so a copy of the sealed file alone is worthless. (A plain
*machine seal*, `kuipa protect --file`, has neither factor: whoever holds the
blob gets a `200`, so it cannot be used for admission.)

## 1. Once, in IPA

Run as the administrator who will own the seal:

```sh
kinit admin
ipa hostgroup-add vpn-clients
ipa hostgroup-add-member vpn-clients --hosts laptop1.ipa.test --hosts laptop2.ipa.test
# or give the group an automember rule so enrolled hosts join it themselves.

kuipa seal create pqpn-vpn --require device,ticket --ticket-delegation refuse
kuipa seal share pqpn-vpn --group vpn-clients
kuipa seal show pqpn-vpn        # note the seal "id" (32 hex characters)
```

## 2. Once, on the gateway

```toml
# /etc/pqpn/server.toml
[kuipa]
ca_cert = "/etc/ipa/ca.crt"
allow_seals = ["<seal id>"]     # the one VPN seal for the whole fleet
require_device = true           # a registered device is part of the proof

[kuipa.servers]
"master1.ipa.test" = "https://master1.ipa.test"
```

`authorized_peers` can stay empty. Restart `pqpn-server` once; adding hosts later
needs no gateway change.

## 3. On each host (root)

```sh
kinit -k                                        # the host's ticket, for kuipa seal
kuipa seal device add admin/pqpn-vpn --tpm      # this host's TPM-bound device key

pqpn keygen --dir /etc/pqpn
kuipa seal file admin/pqpn-vpn /etc/pqpn/identity.json \
    --out /etc/pqpn/identity.json.sealed
shred -u /etc/pqpn/identity.json
```

A shared seal is named `OWNER/NAME`. Then point the profile at the sealed file and
the host keytab:

```toml
# /etc/pqpn/client.toml
server = "vpn.ipa.test:8444"
server_peer_id = "<GATEWAY_PEER_ID>"
identity = "/etc/pqpn/identity.json.sealed"
kuipa_host_keytab = "/etc/krb5.keytab"
tun = true
```

```sh
pqpn connect --config /etc/pqpn/client.toml
```

`pqpn` takes a ticket for the host with `kinit -k -t <keytab>` into a private
credential cache, passes it to `kuipa seal open`, and removes it afterwards.
Run it as root from a system service (`pqpn-client.service`). The confined
`NetworkManager` helper does not read the host keytab.

## Removing a host

```sh
kuipa seal unshare pqpn-vpn --host laptop1.ipa.test     # drops its device too
```

or remove it from the host group. New connections from that host are refused at
once; a tunnel that is already up stays until it reconnects.

## Limits

- Admission is bound to the member host's ticket and device, not to the
  `PeerId` the host presents: a member host could connect with a different key,
  but a non-member cannot connect at all.
- The gateway log shows the seal owner as the principal, not the host.
- Test the sequence on a lab realm first: it depends on your `kuipa` version
  supporting host members and TPM devices for `kuipa seal` as root.
