#!/bin/sh
# Throughput/latency benchmark of the rootless L3 tunnel with netperf.
#
# Starts a local gateway and two namespaced peers (`pqpn connect --netns`);
# peer B runs `netserver`, peer A runs netperf against B's virtual IP, so every
# packet crosses: A's TUN -> PQ tunnel -> gateway L3 router -> PQ tunnel -> B's TUN.
#
# Usage (repo root, after `cargo build --release`):
#   BIN=target/release/pqpn DURATION=10 sh crates/pqpn-tun/tests/netperf_bench.sh
# Requires: netperf, netserver, (optional) iperf3, openssl, iproute2, unprivileged user namespaces.
set -eu
BIN=${BIN:-target/release/pqpn}
DURATION=${DURATION:-10}
QUICK=${QUICK:-}   # QUICK=1: only iperf3 TCP (1 and 4 streams)
PORT=${PORT:-18443}
D=$(mktemp -d)
GW=
SRV=
trap '[ -n "${KEEP_LOG:-}" ] && { echo "== gateway log"; tail -5 "$D/gw.log"; echo "== B log"; tail -5 "$D/b.log"; }; [ -n "$SRV" ] && kill $SRV 2>/dev/null; [ -n "$GW" ] && kill $GW 2>/dev/null; rm -rf "$D"' EXIT

$BIN keygen --dir "$D/srv" >/dev/null
$BIN keygen --dir "$D/cli" >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -keyout "$D/key.pem" -out "$D/cert.pem" 2>/dev/null
SRV_ID=$($BIN peer-id --identity "$D/srv/identity.json")

RUST_LOG=warn $BIN server --listen 127.0.0.1:$PORT --identity "$D/srv/identity.json" \
    --kem "$D/srv/kem.json" --tls-cert "$D/cert.pem" --tls-key "$D/key.pem" \
    --allow-any ${MTU:+--mtu $MTU} >"$D/gw.log" 2>&1 &
# (set KEEP_GW_LOG=1 to print gateway stderr at exit)
GW=$!
sleep 1

connect() {
    RUST_LOG=warn $BIN connect --server 127.0.0.1:$PORT --server-peer-id "$SRV_ID" \
        --identity "$D/cli/identity.json" --netns ${SHARDS:+--shards $SHARDS} -- "$@"
}

cat >"$D/b.sh" <<EOF
ip -4 -o addr show pqpn0 | sed 's/.*inet \([0-9.]*\).*/\1/' > "$D/b.ip"
iperf3 -s --idle-timeout 120 >/dev/null 2>&1 &
exec netserver -D -4 -p 12865
EOF
connect sh "$D/b.sh" >"$D/b.log" 2>&1 &
SRV=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$D/b.ip" ] && break; sleep 0.5; done
sleep 1
B=$(cat "$D/b.ip")
echo "peer B netserver at $B (through gateway $SRV_ID)"

cat >"$D/a.sh" <<EOF
t=$DURATION
if [ -n "$QUICK" ]; then
  iperf3 -c $B -t \$t -P 1 -f m | tail -4
  iperf3 -c $B -t \$t -P 4 -f m | tail -4
  ip -s link show pqpn0 | tail -4
  exit 0
fi
echo "--- TCP_STREAM (bulk throughput, 10^6 bit/s)"
netperf -H $B -t TCP_STREAM -l \$t -P 0 -- -m 16384
echo "--- TCP_MAERTS (reverse direction, 10^6 bit/s)"
netperf -H $B -t TCP_MAERTS -l \$t -P 0
echo "--- TCP_RR (1-byte request/response, transactions/s)"
netperf -H $B -t TCP_RR -l \$t -P 0 -- -r 1,1
echo "--- TCP_CRR (connect+request+close, transactions/s)"
netperf -H $B -t TCP_CRR -l \$t -P 0
echo "--- UDP_RR (1-byte request/response, transactions/s)"
netperf -H $B -t UDP_RR -l \$t -P 0 -- -r 1,1
if command -v iperf3 >/dev/null; then
  echo "--- iperf3 TCP, 4 parallel streams"
  iperf3 -c $B -t \$t -P 4 -f m | tail -4
  echo "--- iperf3 UDP rate sweep (1200-byte datagrams; loss/jitter at offered load)"
  for rate in 50M 200M 500M 1G; do
    printf "offered %5s: " \$rate
    iperf3 -c $B -u -b \$rate -l 1200 -t \$t -f m | grep -E 'receiver'
  done
fi
EOF
connect sh "$D/a.sh" 2>&1 | grep -v -e '^$'
