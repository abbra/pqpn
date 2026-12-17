#!/bin/sh
# Print a single-use voucher for one runner host: issue-voucher.sh FQDN > voucher.txt
# Run by the CI autoscaler/controller when it creates the runner, and put the
# output into that runner's user-data. The controller needs voucher.jwk, so it
# is a trusted component: whoever can run this can add hosts to the realm.
set -eu
fqdn=${1:?usage: $0 FQDN}
dir=${VOUCHER_DIR:-/etc/pqpn-ci}
state=$(mktemp)
trap 'rm -f "$state"' EXIT

# --lease-hours: the KDC stops issuing tickets to the host after 4 hours and the
# realm removes it an hour later, so a runner that is never deleted ages out.
# --days 1: an unused voucher dies the day it was made.
# Request and sign are separate roles in kuipa-voucher (the issuer never sees
# the secret); here one trusted controller plays both.
kuipa-voucher request --public "$dir/voucher.pub" --realm IPA.TEST --fqdn "$fqdn" \
    --server master1.ipa.test --hostgroup ci-runners --days 1 --lease-hours 4 \
    --state "$state" |
    kuipa-voucher sign --key "$dir/voucher.jwk" --quota "$dir/voucher.quota" |
    kuipa-voucher finish --state "$state"
