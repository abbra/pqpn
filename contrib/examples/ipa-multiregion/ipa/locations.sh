#!/bin/sh
# One-time, in addition to the host group and seal of ../../ipa-cloud/ipa/setup.sh
# (the seal `pqpn-vpn` is created once and is valid in every region).
#
# IPA locations make the DNS server a client queries answer with the SRV records
# of its own region first. Clients get a regional DNS server pushed by their
# gateway, so a host connected to the US gateway prefers the US KDC and LDAP.
set -eu

kinit admin
for r in eu us ap; do
    ipa location-add "$r"
    for n in 1 2; do
        ipa server-mod "ipa-$r$n.ipa.test" --location="$r"
    done
done
# Then restart named on the modified servers (ipactl restart) so they publish
# the location records.
