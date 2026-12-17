#!/bin/sh
# Pre-create a host in IPA and print its kuipa enrollment string.
# Usage: provision-host.sh laptop42.ipa.test      (needs `kinit admin`)
# The automember rule from ../ipa-cloud/ipa/setup.sh puts the host into
# `vpn-clients` as soon as it exists, so its fleet seal works after enrollment.
set -eu
fqdn=${1:?usage: $0 FQDN}
ipa host-add "$fqdn" --random --force |
    sed -n 's/^ *Enrollment string: *//p'
