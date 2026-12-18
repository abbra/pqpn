#!/usr/bin/env bash
# android-emulator-test.sh — join and connect from the APK, in a headless
# emulator, against a throwaway local gateway.
#
# Needs podman and /dev/kvm. The emulator runs in a container on the host
# network, so the emulator's 10.0.2.2 reaches the gateway on 127.0.0.1.
# Builds the APK (android-build.sh apk) and the host `pqpn` (cargo) first.
#
# Environment: PODMAN (default podman), PORT (default 18444),
# VARIANT=release to test the R8-minified build (signed with a throwaway key).

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
PODMAN="${PODMAN:-podman}"
PORT="${PORT:-18444}"
IMAGE=pqpn-android-emulator

VARIANT="${VARIANT:-debug}"
tmp=$(mktemp -d)
trap 'kill "${gw:-}" "${gw2:-}" 2>/dev/null || true; rm -rf "$tmp"' EXIT

if [[ "$VARIANT" == release ]]; then
    "$PODMAN" run --rm --security-opt label=disable -v "$tmp:/k" pqpn-android-build \
        keytool -genkeypair -keystore /k/test.jks -storepass testtest -alias pqpn -keyalg RSA \
        -keysize 2048 -validity 2 -dname CN=test >/dev/null 2>&1
    PQPN_KEYSTORE="$tmp/test.jks" PQPN_KEYSTORE_PASSWORD=testtest ./contrib/ci/android-build.sh release
else
    ./contrib/ci/android-build.sh apk
fi
cargo build -p pqpn-cli
"$PODMAN" build -q -t "$IMAGE" -f contrib/android/Containerfile.emulator contrib/android >/dev/null

pqpn=$PWD/target/debug/pqpn

"$pqpn" init server --hostname 10.0.2.2 --dir "$tmp/srv" --listen "127.0.0.1:$PORT" >/dev/null
echo 'join_dir = "join"' >>"$tmp/srv/server.toml"
"$pqpn" server --config "$tmp/srv/server.toml" >"$tmp/gateway.log" 2>&1 &
gw=$!
sleep 1
invite=$("$pqpn" invite --config "$tmp/srv/server.toml" --server "10.0.2.2:$PORT" \
    --ca-cert "$tmp/srv/cert.pem" --name emulator 2>/dev/null | head -1)

# A second gateway for the multi-connection part of the test.
"$pqpn" init server --hostname 10.0.2.2 --dir "$tmp/srv2" --listen "127.0.0.1:$((PORT + 1))" >/dev/null
echo 'join_dir = "join"' >>"$tmp/srv2/server.toml"
"$pqpn" server --config "$tmp/srv2/server.toml" >"$tmp/gateway2.log" 2>&1 &
gw2=$!
sleep 1
invite2=$("$pqpn" invite --config "$tmp/srv2/server.toml" --server "10.0.2.2:$((PORT + 1))" \
    --ca-cert "$tmp/srv2/cert.pem" --name emulator 2>/dev/null | head -1)

rm -rf target/emulator-artifacts
rc=0
"$PODMAN" run --rm --network host --device /dev/kvm --security-opt label=disable \
    -v "$PWD:/src" -e "INVITE=$invite" -e "INVITE2=$invite2" -e "APK=/src/android/app/build/outputs/apk/$VARIANT/app-$VARIANT.apk" -e ANDROID_ADB_SERVER_PORT=$((20000 + RANDOM % 20000)) "$IMAGE" /src/contrib/android/emulator-test.sh || rc=$?

echo "--- gateway log"
cat "$tmp/gateway.log"
cp "$tmp/gateway.log" target/emulator-artifacts/gateway.log
cp "$tmp/gateway2.log" target/emulator-artifacts/gateway2.log
echo "artifacts: target/emulator-artifacts"
grep -q "device joined with an invite" "$tmp/gateway.log" || { echo "gateway never saw the join"; rc=1; }
grep -q "client disconnected" "$tmp/gateway.log" || { echo "gateway never saw the disconnect"; rc=1; }
grep -q "client authenticated" "$tmp/gateway2.log" || { echo "second gateway never authenticated the device"; rc=1; }
[[ $(grep -c "connection joined as data shard" "$tmp/gateway.log") -eq 3 ]] || { echo "expected 3 extra data shards after choosing 4 parallel connections"; rc=1; }
[[ $(grep -c "client authenticated" "$tmp/gateway.log") -ge 4 ]] || { echo "gateway did not authenticate the device on connect, both network changes and the split-profile switch"; rc=1; }
exit "$rc"
