#!/bin/sh
# /usr/local/sbin/pqpn-bootstrap-inner.sh
# Runs as root INSIDE the bootstrap tunnel (`pqpn connect --tun -- <this>`):
# pqpn0 is up, /etc/krb5.keytab and /etc/ipa/ca.crt were installed by
# `kuipa enroll`, and only the IPA servers are reachable.
set -eu

IPA_SERVER=master1.ipa.test
GW_PEER_ID=${GW_PEER_ID:?set by cloud-init}
SEAL=admin/pqpn-vpn            # OWNER/NAME of the shared seal

# 1. Become a regular IPA client. ipa-client-install wipes /etc/krb5.keytab
#    before importing --keytab, so hand it a copy.
cp -a /etc/krb5.keytab /root/host.keytab
ipa-client-install --unattended --keytab=/root/host.keytab \
    --server="$IPA_SERVER" --domain=ipa.test --realm=IPA.TEST \
    --ca-cert-file=/etc/ipa/ca.crt --no-ntp
rm -f /root/host.keytab

# 2. Switch from the one-time enrollment credential to the fleet seal. The
#    automember rule has already put this host into `vpn-clients`.
kinit -k
kuipa seal device add "$SEAL" --tpm
pqpn keygen --dir /etc/pqpn
kuipa seal file "$SEAL" /etc/pqpn/identity.json --out /etc/pqpn/identity.json.sealed
shred -u /etc/pqpn/identity.json

# 3. Permanent profile and service (same as the ipa-cloud example).
cat > /etc/pqpn/client.toml <<TOML
server = "vpn.ipa.test:443"
sni = "vpn.ipa.test"
server_peer_id = "$GW_PEER_ID"
ca_cert = "/etc/ipa/ca.crt"
identity = "/etc/pqpn/identity.json.sealed"
kuipa_host_keytab = "/etc/krb5.keytab"
tun = true
ifname = "pqpn0"
TOML
install -m 0644 /usr/local/share/pqpn/pqpn-client.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable pqpn-client.service      # started by cloud-init after we exit

# 4. Burn the bootstrap material.
rm -f /root/enroll.txt /etc/pqpn/bootstrap.toml
