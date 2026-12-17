#!/usr/bin/env bash
# android-emulator-test.sh — join and connect from the APK, in a headless
# emulator, against a throwaway local gateway.
#
# Needs podman and /dev/kvm. The emulator runs in a container on the host
# network, so the emulator's 10.0.2.2 reaches the gateway on 127.0.0.1.
# Builds the APK (android-build.sh apk) and the host `pqpn` (cargo) first.
#
# Environment: PODMAN (default podman), PORT (default 18444)

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
PODMAN="${PODMAN:-podman}"
PORT="${PORT:-18444}"
IMAGE=pqpn-android-emulator

./contrib/ci/android-build.sh apk
cargo build -p pqpn-cli
"$PODMAN" build -q -t "$IMAGE" -f contrib/android/Containerfile.emulator contrib/android >/dev/null

pqpn=$PWD/target/debug/pqpn
tmp=$(mktemp -d)
trap 'kill "${gw:-}" 2>/dev/null || true; rm -rf "$tmp"' EXIT

"$pqpn" init server --hostname 10.0.2.2 --dir "$tmp/srv" --listen "127.0.0.1:$PORT" >/dev/null
echo 'join_dir = "join"' >>"$tmp/srv/server.toml"
"$pqpn" server --config "$tmp/srv/server.toml" >"$tmp/gateway.log" 2>&1 &
gw=$!
sleep 1
invite=$("$pqpn" invite --config "$tmp/srv/server.toml" --server "10.0.2.2:$PORT" \
    --ca-cert "$tmp/srv/cert.pem" --name emulator 2>/dev/null | head -1)

rm -rf target/emulator-artifacts
rc=0
"$PODMAN" run --rm --network host --device /dev/kvm --security-opt label=disable \
    -v "$PWD:/src" -e "INVITE=$invite" -e ANDROID_ADB_SERVER_PORT=$((20000 + RANDOM % 20000)) "$IMAGE" /src/contrib/android/emulator-test.sh || rc=$?

echo "--- gateway log"
cat "$tmp/gateway.log"
cp "$tmp/gateway.log" target/emulator-artifacts/gateway.log
echo "artifacts: target/emulator-artifacts"
grep -q "device joined with an invite" "$tmp/gateway.log" || { echo "gateway never saw the join"; rc=1; }
grep -q "client disconnected" "$tmp/gateway.log" || { echo "gateway never saw the disconnect"; rc=1; }
[[ $(grep -c "client authenticated" "$tmp/gateway.log") -ge 3 ]] || { echo "gateway did not authenticate the device on connect and after both network changes"; rc=1; }
exit "$rc"
