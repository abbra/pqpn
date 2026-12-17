#!/bin/sh
# One-time FreeIPA setup for passkey-gated admin access to the bastion gateway.
# Run on any enrolled IPA host as the administrator who will own the seal.
set -eu

kinit admin

# Only members of this user group may open the seal.
ipa group-add bastion-admins --desc "Admins allowed onto the bastion subnet"
ipa group-add-member bastion-admins --users alice --users bob

# A seal of its own, separate from any fleet seal: the admin gateway admits
# only this seal id. An unlock needs a registered device key and the user's
# FIDO2 passkey (the gateway also insists on min_ipeq_version = 3).
kuipa seal create pqpn-bastion --require device,passkey
kuipa seal share pqpn-bastion --group bastion-admins
kuipa seal show pqpn-bastion   # copy the 32-hex "id" into server.toml allow_seals
