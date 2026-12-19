#!/bin/sh
set -eu

status=0
for file in "$(dirname "$0")"/*.spthy; do
    for lemma in $(sed -n 's/^lemma \([A-Za-z_][A-Za-z0-9_]*\).*/\1/p' "$file"); do
        printf '%s (%s): ' "$file" "$lemma"
        if output=$(systemd-run --user --scope -q -p MemoryMax=3G -p MemorySwapMax=0 -p TasksMax=64 \
            timeout 45s tamarin-prover --quit-on-warning --prove="$lemma" "$file" +RTS -N1 -RTS 2>&1); then
            if line=$(printf '%s\n' "$output" | grep -E "^  $lemma \((exists-trace|all-traces)\): verified "); then
                printf '%s\n' "$line"
            else
                printf '%s\n' "$output"
                status=1
            fi
        else
            code=$?
            printf 'prover exited %s\n' "$code"
            status=1
        fi
    done
done
exit "$status"
