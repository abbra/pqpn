#!/usr/bin/env bash
# android-iperf.sh — iperf3 from the Android emulator through the tunnel.
#
# Builds an Android iperf3 (podman, NDK), the debug APK and the host `pqpn`,
# runs a gateway with a real TUN device in an unprivileged user+network
# namespace, relays the emulator to it, joins from the app and benchmarks:
# no VPN (the emulator's own ceiling), then through PQPN. Needs podman,
# /dev/kvm, python3, unshare and a host iperf3.
#
# The emulator's user-mode network caps at a few hundred Mbit/s (qemu burns
# the CPU), so the baseline run is what the tunnel numbers must be read
# against. Environment: PODMAN, PORT (default 18444), SECS (default 10).

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
PODMAN="${PODMAN:-podman}"
PORT="${PORT:-18444}"
BASE_PORT=$((PORT + 100))
IMAGE=pqpn-android-emulator
command -v iperf3 >/dev/null || { echo "host iperf3 is required" >&2; exit 1; }

tmp=$(mktemp -d)
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; rm -rf "$tmp"' EXIT

if [[ ! -x target/android-iperf3/iperf3 ]]; then
    "$PODMAN" run --rm --security-opt label=disable -v "$PWD:/src" pqpn-android-build \
        /src/contrib/android/build-iperf3.sh
fi
./contrib/ci/android-build.sh apk
cargo build -p pqpn-cli
"$PODMAN" build -q -t "$IMAGE" -f contrib/android/Containerfile.emulator contrib/android >/dev/null
pqpn=$PWD/target/debug/pqpn

"$pqpn" init server --hostname 10.0.2.2 --dir "$tmp/srv" --listen "127.0.0.1:$PORT" >/dev/null
echo 'join_dir = "join"' >>"$tmp/srv/server.toml"

# The emulator reaches the host's 0.0.0.0:$PORT; the gateway lives in a
# namespace of its own (a TUN needs privileges), so two small relays join the
# two over a unix socket.
cat >"$tmp/relay.py" <<'PY'
import asyncio, os, sys
mode, sock, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
async def pipe(r, w):
    try:
        while d := await r.read(262144):
            w.write(d); await w.drain()
    finally:
        w.close()
async def serve(connect, listen):
    async def h(r, w):
        r2, w2 = await connect()
        await asyncio.gather(pipe(r, w2), pipe(r2, w))
    s = await listen(h)
    await s.serve_forever()
if mode == "host":   # TCP in, unix out
    asyncio.run(serve(lambda: asyncio.open_unix_connection(sock),
                      lambda h: asyncio.start_server(h, "0.0.0.0", port)))
else:                # unix in, TCP out (inside the namespace)
    asyncio.run(serve(lambda: asyncio.open_connection("127.0.0.1", port),
                      lambda h: asyncio.start_unix_server(h, sock)))
PY
cat >"$tmp/ns.sh" <<EOF
ip link set lo up
trap 'kill \$(jobs -p) 2>/dev/null' EXIT TERM
$pqpn server --config $tmp/srv/server.toml --tun-ifname pqpn-gw0 >$tmp/gateway.log 2>&1 &
python3 $tmp/relay.py ns $tmp/relay.sock $PORT &
for _ in \$(seq 50); do ip addr show pqpn-gw0 2>/dev/null | grep -q 10.100.0.1 && break; sleep 0.2; done
iperf3 -s -B 10.100.0.1 >$tmp/iperf-gw.log 2>&1 &
wait
EOF
unshare -Urn sh "$tmp/ns.sh" &
pids+=($!)
python3 "$tmp/relay.py" host "$tmp/relay.sock" "$PORT" &
pids+=($!)
iperf3 -s -p "$BASE_PORT" >"$tmp/iperf-host.log" 2>&1 &
pids+=($!)
for _ in $(seq 100); do grep -q "listening" "$tmp/gateway.log" 2>/dev/null && break; sleep 0.2; done
grep -q "listening" "$tmp/gateway.log" || { cat "$tmp/gateway.log" >&2; echo "gateway did not start" >&2; exit 1; }

invite=$("$pqpn" invite --config "$tmp/srv/server.toml" --server "10.0.2.2:$PORT" \
    --ca-cert "$tmp/srv/cert.pem" --name iperf 2>/dev/null | head -1)

"$PODMAN" run --rm --network host --device /dev/kvm --security-opt label=disable \
    -v "$PWD:/src" -e "INVITE=$invite" -e "BASE_PORT=$BASE_PORT" -e "SECS=${SECS:-10}" \
    -e ANDROID_ADB_SERVER_PORT=$((20000 + RANDOM % 20000)) "$IMAGE" /src/contrib/android/iperf-bench.sh
