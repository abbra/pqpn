#!/bin/sh
# usage: offboard.sh <name> [--now]      (root, on the contractor gateway)
# Removes the contractor's authorized_peers line and reloads the gateway.
# Tunnels that are already up are NOT dropped by a reload; --now restarts the
# service instead, which ends every session (acceptable: this gateway only
# serves contractors, and the others reconnect on their own).
set -eu
name=${1:?usage: offboard.sh <name> [--now]}
case $name in *[!a-z0-9_-]*) echo "bad name: $name" >&2; exit 2 ;; esac
f=/etc/pqpn/authorized_peers

grep -q "# $name\$" "$f" || { echo "no authorized_peers line for $name" >&2; exit 1; }
sed -i "/[[:space:]]# $name\$/d" "$f"

if [ "${2:-}" = --now ]; then
    systemctl restart pqpn-server.service
else
    systemctl reload pqpn-server.service
    echo "$name can no longer connect. An open tunnel stays up until it drops; rerun with --now to cut it." >&2
fi
echo "Now disable the IPA user:  ipa user-disable $name" >&2
