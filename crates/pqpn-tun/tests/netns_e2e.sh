#!/bin/sh
# Manual end-to-end check of `pqpn connect --netns` as an unprivileged user.
#
# Starts a local gateway, then (1) shows the interface/routes/DNS a command
# sees inside the private namespace and (2) proves plain TCP (no proxy) between
# two namespaced peers through the gateway's L3 router.
#
# Requires: openssl, iproute2, python3, /dev/net/tun and unprivileged user
# namespaces. Run from the repository root after `cargo build`.
set -eu
BIN=${BIN:-target/debug/pqpn}
D=$(mktemp -d)
GW=
trap '[ -n "$GW" ] && kill $GW 2>/dev/null; rm -rf "$D"' EXIT

$BIN keygen --dir "$D/srv" >/dev/null
$BIN keygen --dir "$D/cli" >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -keyout "$D/key.pem" -out "$D/cert.pem" 2>/dev/null
SRV_ID=$($BIN peer-id --identity "$D/srv/identity.json")

$BIN server --listen 127.0.0.1:18443 --identity "$D/srv/identity.json" \
    --kem "$D/srv/kem.json" --tls-cert "$D/cert.pem" --tls-key "$D/key.pem" \
    --allow-any --dns 10.100.0.1 >"$D/gw.log" 2>&1 &
GW=$!
sleep 1

connect() {  # honours SHARDS=N
    $BIN connect --server 127.0.0.1:18443 --server-peer-id "$SRV_ID" \
        --identity "$D/cli/identity.json" --netns ${SHARDS:+--shards $SHARDS} -- "$@"
}

echo "== namespace view =="
connect sh -c 'ip -4 addr show pqpn0; ip -4 route; cat /etc/resolv.conf; id -u' 2>&1 |
    grep -v -e INFO -e warning

cat >"$D/server.py" <<EOF
import re, socket, subprocess
ip = re.search(r"inet (\S+)/", subprocess.check_output(["ip", "-4", "-o", "addr", "show", "pqpn0"], text=True)).group(1)
open("$D/b.ip", "w").write(ip)
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 9000)); s.listen()
c, _ = s.accept(); c.sendall(b"hello-from-B\n"); c.close()
EOF
cat >"$D/client.py" <<EOF
import socket
ip = open("$D/b.ip").read().strip()
s = socket.create_connection((ip, 9000), 5)
print("A received:", s.recv(64))
EOF

echo "== peer-to-peer TCP =="
connect python3 "$D/server.py" >/dev/null 2>&1 &
sleep 2
connect python3 "$D/client.py" 2>&1 | grep "A received" || { echo FAILED; exit 1; }
