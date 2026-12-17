#!/bin/sh
# One-time FreeIPA setup for fleet admission to the PQPN gateway.
# Run on any enrolled IPA host as the administrator who will own the seal.
set -eu

kinit admin

# Every machine that may use the VPN lives in this host group.
ipa hostgroup-add vpn-clients --desc "Hosts admitted to the PQPN gateway"

# New enrolments join automatically; adjust the regex to your naming scheme.
ipa automember-add vpn-clients --type=hostgroup
ipa automember-add-condition vpn-clients --type=hostgroup \
    --key=fqdn --inclusive-regex='^.*\.ipa\.test$'
ipa automember-rebuild --type=hostgroup

# One seal for the whole fleet: opening it needs the host's Kerberos ticket and
# a registered (TPM-bound) device key.
kuipa seal create pqpn-vpn --require device,ticket --ticket-delegation refuse
kuipa seal share pqpn-vpn --group vpn-clients
kuipa seal show pqpn-vpn      # copy the 32-hex "id" into server.toml allow_seals

# Optional: a certificate for the gateway's outer TLS listener from the IPA CA
# (clients verify it with ca_cert = /etc/ipa/ca.crt):
#   ipa service-add HTTP/vpn.ipa.test
#   ipa-getcert request -K HTTP/vpn.ipa.test -k /etc/pqpn/key.pem -f /etc/pqpn/cert.pem
