#!/bin/sh
# Expand the gateway templates into <outdir>/<region>/{server.toml,gateway-nft.conf}.
# Ship each directory to its own region's gateway. Usage: ./gen-regions.sh [outdir]
set -eu
here=$(dirname "$0")
out=${1:-out}

# region  IPA subnet (first 3 octets; servers are .11 and .12)  virtual pool slice
# The slices must never overlap: the gateways share no state and would hand out
# the same address twice.
while read -r r net pool; do
    mkdir -p "$out/$r"
    for f in server.toml gateway-nft.conf; do
        sed -e "s|@R@|$r|g" -e "s|@NET@|$net|g" -e "s|@POOL@|$pool|g" \
            "$here/gateway/$f.in" >"$out/$r/$f"
    done
done <<EOT
eu 10.20.0 10.100.0.0/18
us 10.30.0 10.100.64.0/18
ap 10.40.0 10.100.128.0/18
EOT
