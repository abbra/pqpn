#!/bin/bash
# filter-vendor-fedora.sh — identify vendored crates replaceable by Fedora packages
#
# Scans a cargo vendor directory, queries the currently configured dnf repos
# for crate() provides, and records crates that Fedora ships at the exact
# locked version into system-crates.txt.  Crate directories remain in vendor/
# so one SRPM builds across Fedora releases and EPEL 10.
#
# Usage:
#   ./filter-vendor-fedora.sh VENDOR_DIR [OUTPUT_FILE]

set -euo pipefail

if [[ $# -lt 1 ]] || [[ "$1" == "--help" ]] || [[ "$1" == "-h" ]]; then
    sed -n '/^# Usage:/,/^[^#]/{ /^[^#]/q; s/^# \{0,2\}//; p }' "$0"
    exit 2
fi

VENDOR_DIR="$1"
OUTPUT="${2:-system-crates.txt}"

if [[ ! -d "$VENDOR_DIR" ]]; then
    printf 'error: %s: directory not found\n' "$VENDOR_DIR" >&2
    exit 2
fi

_provides_tmp=$(mktemp -t filter-vendor-fedora.XXXXXX)
trap 'rm -f "$_provides_tmp"' EXIT

printf 'Fetching crate() provides from dnf repos... '
dnf repoquery --provides --quiet --refresh 2>/dev/null \
    | grep '^crate(' | sort -u > "$_provides_tmp" || true
printf 'done (%d provides).\n' "$(wc -l < "$_provides_tmp")"

matched=0
total=0
: > "$OUTPUT"

for cargo_toml in "$VENDOR_DIR"/*/Cargo.toml; do
    crate_dir=$(dirname "$cargo_toml")

    name=$(sed -n '/^\[package\]/,/^\[/{/^name *= *"/{s/.*= *"//;s/".*//;p;q}}' "$cargo_toml")
    version=$(sed -n '/^\[package\]/,/^\[/{/^version *= *"/{s/.*= *"//;s/".*//;p;q}}' "$cargo_toml")

    if [[ -z "$name" ]] || [[ -z "$version" ]]; then
        continue
    fi

    total=$(( total + 1 ))
    provide="crate(${name}) = ${version}"

    if grep -qF "$provide" "$_provides_tmp"; then
        cksum=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1])).get('package',''))" \
            "$crate_dir/.cargo-checksum.json" 2>/dev/null || true)
        printf '%s %s %s\n' "$name" "$version" "$cksum" >> "$OUTPUT"
        matched=$(( matched + 1 ))
    fi
done

sort -o "$OUTPUT" "$OUTPUT"
printf 'Recorded %d / %d vendored crates replaceable by Fedora packages.\n' "$matched" "$total"
