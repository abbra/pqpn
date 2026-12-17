#!/bin/sh
# One-time FreeIPA setup for the compliance split. Run on an enrolled IPA host
# as the administrator who will own the seal.
#
# Two host groups decide which gateway a host is meant for:
#   regulated-clients  ML-DSA-87 host certificate, regulated gateway (suite 1024)
#   vpn-clients        shared kuipa seal,           general gateway   (suite 768)
# A host belongs to exactly one of them.
set -eu

kinit admin

# --- regulated: certificate admission ----------------------------------------
ipa hostgroup-add regulated-clients --desc "Hosts that must use suite 1024 (CNSA 2.0)"
ipa hostgroup-add-member regulated-clients --hosts ws1.reg.ipa.test --hosts job1.reg.ipa.test

# Only this group may be issued the ML-DSA-87 host profile. Importing that
# profile (`ipa certprofile-import`) needs a CA that can sign ML-DSA-87 and is
# not covered here; pqpnMLDSA87 is a placeholder for whatever you named it.
ipa caacl-add regulated-mldsa87
ipa caacl-add-host regulated-mldsa87 --hostgroups regulated-clients
ipa caacl-add-profile regulated-mldsa87 --certprofiles pqpnMLDSA87
ipa caacl-add-ca regulated-mldsa87 --cas ipa

# --- general: shared seal -----------------------------------------------------
ipa hostgroup-add vpn-clients --desc "Hosts admitted to the general PQPN gateway"
ipa automember-add vpn-clients --type=hostgroup
ipa automember-add-condition vpn-clients --type=hostgroup \
    --key=fqdn --inclusive-regex='^.*\.ipa\.test$'
# Regulated hosts also match the pattern above; keep them out.
ipa automember-add-condition vpn-clients --type=hostgroup \
    --key=fqdn --exclusive-regex='^.*\.reg\.ipa\.test$'
ipa automember-rebuild --type=hostgroup

kuipa seal create pqpn-vpn --require device,ticket --ticket-delegation refuse
kuipa seal share pqpn-vpn --group vpn-clients
kuipa seal show pqpn-vpn      # copy the 32-hex "id" into general/server.toml allow_seals
