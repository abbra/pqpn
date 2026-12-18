#!/usr/bin/env bash
# Runs inside the emulator container (see contrib/ci/android-iperf.sh): boot
# the emulator, join with $INVITE, connect, and run iperf3 from the phone to
# the gateway's TUN address, plus a no-VPN run to the host as the emulator's
# own network ceiling. Needs ./iperf3 in $IPERF and a server on the gateway
# (10.100.0.1) and on the host ($BASE_PORT).
set -euo pipefail

APK=${APK:-/src/android/app/build/outputs/apk/debug/app-debug.apk}
IPERF=${IPERF:-/src/target/android-iperf3/iperf3}
PKG=li.vda.pqpn
SECS=${SECS:-10}
: "${INVITE:?}" "${BASE_PORT:?}"

adb start-server
adb get-state >/dev/null 2>&1 || emulator -avd pqpn -no-window -no-audio -no-snapshot -no-boot-anim -no-metrics \
    -gpu swiftshader_indirect -accel on >/tmp/emulator.log 2>&1 &
OUT=/src/target/emulator-artifacts
mkdir -p "$OUT"
log() { echo "[iperf] $*" >&2; }
fail() { log "FAIL: $*"; exit 1; }

adb wait-for-device
for _ in $(seq 120); do
    [[ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" == 1 ]] && break
    sleep 2
done
sleep 10
adb shell input keyevent 82

find_node() {
    adb shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1 || return 1
    adb exec-out cat /sdcard/ui.xml | python3 -c '
import re, sys, xml.etree.ElementTree as ET
pat = re.compile(sys.argv[1])
for n in ET.parse(sys.stdin).iter("node"):
    if pat.fullmatch(n.get("text", "")):
        x1, y1, x2, y2 = map(int, re.findall(r"\d+", n.get("bounds")))
        print((x1 + x2) // 2, (y1 + y2) // 2)
        sys.exit(0)
sys.exit(1)' "$1" 2>/dev/null
}
wait_for() {
    for _ in $(seq "${2:-30}"); do
        if xy=$(find_node "$1"); then echo "$xy"; return 0; fi
        sleep 2
    done
    fail "timed out waiting for '$1'"
}
tap() { xy=$(wait_for "$1" "${2:-30}"); adb shell input tap $xy; }
# Text of the first node matching $1, for the statistics lines.
text_of() { adb exec-out cat /sdcard/ui.xml | grep -o "text=\"$1[^\"]*\"" | head -1; }

adb uninstall "$PKG" >/dev/null 2>&1 || true
adb install -r "$APK" >/dev/null
adb shell pm grant "$PKG" android.permission.POST_NOTIFICATIONS
adb push "$IPERF" /data/local/tmp/iperf3 >/dev/null
adb shell chmod +x /data/local/tmp/iperf3
run() { adb shell /data/local/tmp/iperf3 "$@" | grep -E 'sender|receiver|SUM' | tail -2 | sed 's/^/    /'; }

log "baseline, no VPN: emulator -> host (the emulator's own network ceiling)"
log "  upload"; run -c 10.0.2.2 -p "$BASE_PORT" -t "$SECS"
log "  download"; run -c 10.0.2.2 -p "$BASE_PORT" -t "$SECS" -R

adb shell am start -a android.intent.action.VIEW -d "'$INVITE'" "$PKG" >/dev/null
tap 'Join'
wait_for 'Not connected' 60 >/dev/null
tap 'Connect'
tap 'OK' 15
wait_for 'Connected \(.*\)' 60 >/dev/null
log "connected through PQPN"

log "tunnel, upload";           run -c 10.100.0.1 -t "$SECS"
log "tunnel, download";         run -c 10.100.0.1 -t "$SECS" -R
log "tunnel, upload, 4 streams"; run -c 10.100.0.1 -t "$SECS" -P 4

# The app's own view while a transfer is running.
(adb shell /data/local/tmp/iperf3 -c 10.100.0.1 -t 8 -R >/dev/null &)
sleep 5
find_node '.* received .*' >/dev/null
log "app shows: $(text_of '↓')  /  $(text_of '[0-9.]* [KMG]\?B received')"
adb exec-out screencap -p >"$OUT/iperf-download.png" 2>/dev/null || true
