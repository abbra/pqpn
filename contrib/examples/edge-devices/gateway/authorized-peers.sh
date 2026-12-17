#!/bin/sh
# Bulk-edit /etc/pqpn/authorized_peers on the gateway. Run as root.
#
#   authorized-peers.sh add [FILE]                       # default: stdin
#       FILE lines: <peer-id> [device name]   (what device/provision.sh prints)
#       Idempotent: ids already present are skipped. A malformed line aborts
#       the run before the file is touched.
#   authorized-peers.sh remove [--restart] <peer-id|name>...
#       Deletes the matching lines, then reloads the gateway. --restart also
#       drops live tunnels (see "Revocation" in the scenario page).
#
# The file is replaced atomically so the gateway never reads a half-written
# list. (A line it cannot parse makes it keep its previous list.)
set -eu

PEERS=${PEERS:-/etc/pqpn/authorized_peers}
UNIT=${UNIT:-pqpn-server.service}

cmd=${1:?usage: $0 add [FILE] | remove [--restart] <peer-id|name>...}
shift

exec 9>"$PEERS.lock"
flock 9
tmp=$(mktemp "$PEERS.XXXXXX")
trap 'rm -f "$tmp"' EXIT
cp -p "$PEERS" "$tmp"   # keep owner and mode: the pqpn user must still read it

case $cmd in
add)
    awk -v peers="$PEERS" -v out="$tmp" '
        BEGIN {
            while ((getline l < peers) > 0) {
                sub(/#.*/, "", l); split(l, f, " ")
                if (f[1] != "") have[tolower(f[1])] = 1
            }
        }
        /^[ \t]*(#|$)/ { next }
        {
            id = tolower($1)
            if (length(id) != 64 || id ~ /[^0-9a-f]/) {
                printf "line %d: not a 64-hex-digit peer id: %s\n", NR, $1 > "/dev/stderr"
                bad = 1; next
            }
            if (id in have) { skipped++; next }
            have[id] = 1; added++
            name = $0; sub(/^[^ \t]+[ \t]*/, "", name)
            print id (name != "" ? "  # " name : "") >> out
        }
        END {
            if (!bad) printf "added %d, already present %d\n", added, skipped
            exit bad
        }' "${1:--}"
    mv "$tmp" "$PEERS"   # the gateway picks it up within 2 s
    ;;
remove)
    restart=
    if [ "${1:-}" = --restart ]; then restart=1; shift; fi
    [ $# -gt 0 ] || { echo "remove: nothing to remove" >&2; exit 2; }
    : > "$tmp"
    TARGETS=$(printf '%s\n' "$@") awk -v out="$tmp" '
        BEGIN {
            n = split(ENVIRON["TARGETS"], t, "\n")
            for (i = 1; i <= n; i++) { want[t[i]] = 1; want[tolower(t[i])] = 1 }
        }
        {
            text = $0; sub(/#.*/, "", text); split(text, f, " ")
            name = ""
            if (index($0, "#")) { name = $0; sub(/^[^#]*#[ \t]*/, "", name); sub(/[ \t]+$/, "", name) }
            id = tolower(f[1])
            if (id != "" && id in want) { hit[id] = 1; removed++; next }
            if (name != "" && name in want) { hit[name] = 1; removed++; next }
            print >> out
        }
        END {
            for (i = 1; i <= n; i++)
                if (!(t[i] in hit) && !(tolower(t[i]) in hit))
                    printf "not found: %s\n", t[i] > "/dev/stderr"
            printf "removed %d line(s)\n", removed
        }' "$PEERS"
    mv "$tmp" "$PEERS"
    if [ -n "$restart" ]; then
        systemctl restart "$UNIT"
    else
        systemctl reload "$UNIT"
        # An unparsable line elsewhere in the file makes the gateway keep the old
        # list, which would leave the removed device admitted.
        sleep 1
        if journalctl -u "$UNIT" --since -10s -o cat | grep -q 'failed to reload authorized peers'; then
            echo "gateway did NOT reload $PEERS; the removed peer is still admitted" >&2
            exit 1
        fi
    fi
    ;;
*)
    echo "unknown command: $cmd" >&2
    exit 2
    ;;
esac
