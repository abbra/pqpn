#!/bin/bash
# check-crate-deps.sh — query dnf repos for crates listed in Cargo.lock
#
# Usage:
#   ./check-crate-deps.sh [Cargo.lock]

set -euo pipefail

LOCKFILE="${1:-Cargo.lock}"

if [[ ! -f "$LOCKFILE" ]]; then
    printf 'error: %s: file not found\n' "$LOCKFILE" >&2
    exit 2
fi

readarray -t CRATES < <(awk '
    /^\[\[package\]\]/ {
        if (name != "" && version != "" && registry)
            print name " " version
        name = ""; version = ""; registry = 0
        next
    }
    /^name = /              { sub(/^name = "/, ""); sub(/"$/, ""); name = $0 }
    /^version = /           { sub(/^version = "/, ""); sub(/"$/, ""); version = $0 }
    /^source = "registry\+/ { registry = 1 }
    END {
        if (name != "" && version != "" && registry)
            print name " " version
    }
' "$LOCKFILE" | sort -u)

total=${#CRATES[@]}
if [[ $total -eq 0 ]]; then
    printf 'No crates.io entries found in %s.\n' "$LOCKFILE"
    exit 0
fi

printf 'Fetching crate() provides from dnf repos (refreshing metadata)... '
_provides_tmp=$(mktemp -t check-crate-deps.XXXXXX)
trap 'rm -f "$_provides_tmp"' EXIT
dnf repoquery --provides --quiet --refresh 2>/dev/null \
    | grep '^crate(' | sort -u > "$_provides_tmp" || true
printf 'done (%d provides).\n\n' "$(wc -l < "$_provides_tmp")"

printf 'Checking %d registry crates from %s:\n\n' "$total" "$LOCKFILE"

found=0
mismatch=0
missing=0
declare -a mismatch_list=()
declare -a missing_list=()

for entry in "${CRATES[@]}"; do
    name="${entry%% *}"
    ver="${entry##* }"
    provide="crate(${name}) = ${ver}"

    if grep -qF "$provide" "$_provides_tmp"; then
        printf '  ok  %s\n' "$provide"
        found=$(( found + 1 ))
    else
        avail_ver=$(grep -F "crate(${name}) = " "$_provides_tmp" \
                    | grep -v '/' \
                    | awk '{print $NF}' | sort -V | tail -1 || true)
        if [[ -n "$avail_ver" ]]; then
            printf ' ver  %s  (repo has: %s)\n' "$provide" "$avail_ver"
            mismatch=$(( mismatch + 1 ))
            mismatch_list+=( "${name}: need ${ver}, repo has ${avail_ver}" )
        else
            printf ' ---  %s\n' "$provide"
            missing=$(( missing + 1 ))
            missing_list+=( "$provide" )
        fi
    fi
done

printf '\n%d / %d crates at exact version; %d version mismatch; %d absent.\n' \
    "$found" "$total" "$mismatch" "$missing"

if [[ ${#mismatch_list[@]} -gt 0 ]]; then
    printf '\nVersion mismatch:\n'
    printf '  %s\n' "${mismatch_list[@]}"
fi

if [[ ${#missing_list[@]} -gt 0 ]]; then
    printf '\nNot available (dev/platform-only or vendored):\n'
    printf '  %s\n' "${missing_list[@]}"
fi

if [[ "${#missing_list[@]}" -gt 0 ]]; then
    exit 1
fi
