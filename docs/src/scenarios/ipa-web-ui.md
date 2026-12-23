# FreeIPA Web UI through a PQPN gateway

A desktop that has no route to the FreeIPA server of its own opens the Web UI
in Firefox through a gateway. Firefox runs in the profile's rootless namespace
(`pqpn open`), so the browser has no network except the tunnel and the rest of
the desktop is not affected.

This was run end to end on three ci-freeipa VMs (Fedora 45, SELinux
enforcing): `master1` (FreeIPA server), `client1` (PQPN gateway on the same
subnet as `master1`) and `client2` (GNOME desktop with a PQPN profile).

![Firefox showing the FreeIPA Web UI, opened with pqpn open](images/ipa-web-ui.png)

## Gateway (client1)

Push a route to the server, allow it, let the kernel forward and masquerade, so
`master1` needs no route back to the VPN subnet:

```toml
# server.toml
subnet = "10.100.0.0/24"
push_routes = ["10.100.0.0/24", "192.168.100.10/32"]
allow_cidrs = ["10.100.0.0/24", "192.168.100.10/32"]
dns_stub = true
dns_zones = { "ipa.test" = ["192.168.100.10"] }
```

```sh
sysctl -w net.ipv4.ip_forward=1
nft add table ip pqpnnat
nft 'add chain ip pqpnnat post { type nat hook postrouting priority 100 ; }'
nft add rule ip pqpnnat post ip saddr 10.100.0.0/24 oifname enp0s3 masquerade
```

`dns_zones` lets the client resolve `master1.ipa.test` through the gateway
without any other DNS setting.

## Client (client2)

The Web UI uses the IPA CA, so put it in the system trust store (Firefox on
Fedora reads it):

```sh
scp master1:/etc/ipa/ca.crt /etc/pki/ca-trust/source/anchors/ipa-test-ca.crt
update-ca-trust
```

Then start Firefox through the profile:

```sh
pqpn open client -- firefox --new-instance https://master1.ipa.test/ipa/ui/
```

Inside the namespace the only interface is `pqpn0` (`10.100.0.x/32`), the
routes are `10.100.0.0/24` and `192.168.100.10`, and `/etc/resolv.conf` points
at the gateway (`10.100.0.1`). A `curl` in the same namespace returned HTTP 200
with certificate verification on. The browser showed the padlock, and the admin
login and the Hosts list worked.

`--new-instance` makes Firefox start a separate process even when one is
already running on the desktop. Without it, a running Firefox would take the
request and open it outside the tunnel; `pqpn open` also refuses to start when
it finds the same application running.

## Limits

- The client is not enrolled in IPA; only the Web UI is reached. Enrolment,
  Kerberos and SSSD over the tunnel are in [From blank VM to enrolled fleet
  member](ipa-bootstrap.md) and were not run here.
- `pqpn open` needs the NetworkManager connection for the same profile to be
  down in this setup: the VMs have a second (management) NIC and the host route
  NetworkManager adds for the gateway sends the open session to the wrong NIC.
- The Firefox policy file used to skip first-run pages is a test convenience.
