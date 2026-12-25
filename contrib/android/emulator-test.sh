#!/usr/bin/env bash
# Runs inside the emulator container (see contrib/ci/android-emulator-test.sh):
# boot the emulator, install the APK, join with $INVITE through the deep link,
# connect, and check the UI reaches "Connected". Gateway-side checks are made
# by the caller.
set -euo pipefail

APK=${APK:-/src/android/app/build/outputs/apk/debug/app-debug.apk}
PKG=li.vda.pqpn
: "${INVITE:?}"

# One adb client starting the server: two at once race for the port.
adb start-server

# Reuse a running emulator (handy while iterating).
adb get-state >/dev/null 2>&1 || emulator -avd pqpn -no-window -no-audio -no-snapshot -no-boot-anim -no-metrics \
    -gpu swiftshader_indirect -accel on >/tmp/emulator.log 2>&1 &

OUT=/src/target/emulator-artifacts
mkdir -p "$OUT"
shot() { adb exec-out screencap -p >"$OUT/$1.png" 2>/dev/null || true; }
# Whatever the outcome, keep the app's logcat and the final screen.
trap 'shot final; adb logcat -d >"$OUT/logcat.txt" 2>&1 || true' EXIT

log() { echo "[emu-test] $*" >&2; }
fail() { log "FAIL: $*"; adb exec-out cat /sdcard/ui.xml | head -c 3000 >&2 || true; adb logcat -d -t 200 | grep -iE "pqpn|AndroidRuntime|VpnService" | tail -40 >&2 || true; exit 1; }

adb wait-for-device
for _ in $(seq 120); do
    [[ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" == 1 ]] && break
    sleep 2
done
sleep 10
adb shell input keyevent 82  # dismiss the keyguard
shot 1-booted
log "booted"

# Dump the UI and print the centre of the first node (the last with PICK=-1)
# whose text matches the anchored regex $1; exit 1 if none does.
find_node() {
    adb shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1 || return 1
    adb exec-out cat /sdcard/ui.xml | python3 -c '
import re, sys, xml.etree.ElementTree as ET
pat = re.compile(sys.argv[1])
found = [n for n in ET.parse(sys.stdin).iter("node") if pat.fullmatch(n.get("text", ""))]
if not found:
    sys.exit(1)
x1, y1, x2, y2 = map(int, re.findall(r"\d+", found[int(sys.argv[2])].get("bounds")))
print((x1 + x2) // 2, (y1 + y2) // 2)' "$1" "${PICK:-0}" 2>/dev/null
}

# Wait for a node matching $1 (default 60 s); fail early on an error banner.
wait_for() {
    for _ in $(seq "${2:-30}"); do
        if xy=$(find_node "$1"); then echo "$xy"; return 0; fi
        if find_node 'Could not connect' >/dev/null; then fail "app reported an error while waiting for $1"; fi
        sleep 2
    done
    fail "timed out waiting for '$1'"
}

tap() { xy=$(wait_for "$1" "${2:-30}"); shot "tap-$1"; adb shell input tap $xy; log "tapped $1"; }

# The join flow: review, let the gateway prove its identity and scope, then confirm.
join() { tap 'Review invitation'; tap 'Verify gateway'; wait_for 'Confirm routing scope' 30 >/dev/null; shot join-scope; tap 'Join'; }

adb uninstall "$PKG" >/dev/null 2>&1 || true  # start without a stored profile
adb install -r "$APK" >/dev/null
adb shell pm grant "$PKG" android.permission.POST_NOTIFICATIONS
adb shell am start -a android.intent.action.VIEW -d "'$INVITE'" "$PKG" >/dev/null
join
wait_for 'Not connected' 60 >/dev/null
shot 3-joined
log "joined"

# The always-on/lockdown guidance dialog opens and closes.
tap 'Always-on VPN and lockdown'
wait_for 'Open VPN settings' 15 >/dev/null
shot 3b-always-on
tap 'Close'

tap 'Connect'
tap 'OK' 15  # system VPN consent dialog
wait_for 'Connected \(.*\)' 60 >/dev/null
shot 5-connected
log "connected: $(adb shell dumpsys connectivity | grep -m1 -o 'VPN[^ ]* .*' || true)"

# Stay up for more than one keepalive probe interval (30 s), then check it is still connected.
sleep 40
find_node 'Connected \(.*\)' >/dev/null || fail "tunnel dropped"
# Traffic through the tunnel shows up as throughput and totals on the home screen.
adb shell ping -c 5 -W 2 10.100.0.1 >/dev/null || true
wait_for '.* received .* sent .* up .*' 15 >/dev/null || fail "no traffic statistics on the home screen"
shot 6-still-connected

# Network change: Wi-Fi off moves the underlying network to mobile data, back
# on moves it to Wi-Fi. Each switch must bring the tunnel back by itself.
for state in disable enable; do
    adb shell svc wifi "$state"
    sleep 5
    wait_for 'Connected \(.*\)' 40 >/dev/null
    shot "7-wifi-$state"
    log "wifi $state: still connected"
done
tap 'Disconnect'
wait_for 'Not connected' 15 >/dev/null

# Quick Settings tile: toggle through the tile service (consent is already granted).
TILE=$PKG/$PKG.PqpnTileService
adb shell cmd statusbar add-tile "$TILE" >/dev/null || true
adb shell cmd statusbar click-tile "$TILE"
wait_for 'Connected \(.*\)' 60 >/dev/null
shot 8-tile-connected
adb shell cmd statusbar click-tile "$TILE"
wait_for 'Not connected' 15 >/dev/null
log "tile toggled the VPN"

# Disconnect while the handshake hangs must stop the service now, not after
# the 30 s connect timeout: drop traffic to the gateway, connect, disconnect.
adb root >/dev/null; adb wait-for-device
adb shell iptables -I OUTPUT -d 10.0.2.2 -j DROP
tap 'Connect'
wait_for 'Connecting\.\.\.' 15 >/dev/null
sleep 3
tap 'Disconnect'
wait_for 'Not connected' 5 >/dev/null
for _ in $(seq 10); do
    adb shell dumpsys activity services "$PKG" | grep -q PqpnVpnService || break
    sleep 1
done
! adb shell dumpsys activity services "$PKG" | grep -q PqpnVpnService || fail "service still alive 10 s after Disconnect mid-handshake"
adb shell iptables -D OUTPUT -d 10.0.2.2 -j DROP
log "disconnect cancelled a stuck handshake"

# A refused connection is explained in words, and connecting again still works.
adb shell iptables -I OUTPUT -d 10.0.2.2 -p tcp -j REJECT --reject-with tcp-reset
tap 'Connect'
refused=
for _ in $(seq 15); do  # not wait_for: it treats any error on screen as a failure
    if find_node 'The gateway is not accepting connections(.|\n)*' >/dev/null; then refused=1; break; fi
    sleep 2
done
[ -n "$refused" ] || fail "a refused connection is not explained"
shot 8b-refused
adb shell iptables -D OUTPUT -d 10.0.2.2 -p tcp -j REJECT --reject-with tcp-reset
tap 'Connect'
wait_for 'Connected \(.*\)' 60 >/dev/null
tap 'Disconnect'
wait_for 'Not connected' 15 >/dev/null
log "a refused connection is explained"

# A second split profile on the same connection: only Chrome goes through the VPN.
tap 'Manage'
tap 'Split profiles'
tap 'New profile'
tap 'Only selected apps'
tap 'Chrome'
sleep 1  # let the checkbox redraw before the screenshot
shot 9-split-profile
tap 'Done'
tap 'Profile 2'  # the chip on the connection card
tap 'Connect'
wait_for 'Connected \(.*\)' 60 >/dev/null
uid=$(adb shell pm list packages -U com.android.chrome | grep -o 'uid:[0-9]*' | cut -d: -f2)
uids=$(adb shell dumpsys connectivity | grep -io 'uids[^ ]*: *<[^>]*>' | grep -m1 -F "$uid" || true)
log "chrome uid $uid; vpn uids: $uids"
[[ "$uids" == *"$uid"* && "$uids" != *"0-99999"* ]] || fail "VPN is not limited to Chrome"

# Picking another split profile on the running connection reconnects with it.
tap 'All apps'
sleep 8
wait_for 'Connected \(.*\)' 60 >/dev/null
adb shell dumpsys connectivity | grep -io 'uids[^ ]*: *<[^>]*>' | grep -q "$uid" && fail "split profile did not change on the running connection"
log "switching split profile reconnected"

# Four parallel connections on the running connection: it reconnects, and the
# gateway (checked by the caller) sees three extra data shards.
tap 'Manage'
shot 9a-manage
tap 'Performance \(Battery saver\)'
wait_for 'Faster presets.*' 15 >/dev/null
shot 9b-shards
tap 'Fast \(4\)'
sleep 8
wait_for 'Connected \(.*\)' 60 >/dev/null
log "reconnected with 4 shards"

# A second connection, to another gateway, while the first is up.
adb shell am start -a android.intent.action.VIEW -d "'$INVITE2'" "$PKG" >/dev/null
join
wait_for 'Connected \(.*\)' 30 >/dev/null; sleep 2  # home screen is back
adb shell input swipe 540 1800 540 600  # the second card is below the fold
wait_for 'Waiting for approval' 15 >/dev/null
shot 10-waiting
tap 'Switch here'
adb shell input swipe 540 600 540 1800
wait_for 'Not approved yet' 60 >/dev/null
shot 10a-not-approved
log "a device that is not approved yet is told so"

# The caller approves this device and shares a web page with it.
touch "$OUT/approve"
for _ in $(seq 60); do [[ -s "$OUT/approved" ]] && break; sleep 1; done
[[ -s "$OUT/approved" ]] || fail "the device was not approved"
adb shell input swipe 540 1800 540 600
PICK=-1 tap 'Connect'
adb shell input swipe 540 600 540 1800
wait_for 'Connected \(.*\)' 60 >/dev/null
wait_for 'wiki' 15 >/dev/null
wait_for 'From joined laptop .* minutes left' 15 >/dev/null
shot 10b-second-connection
page=$(adb shell "(printf 'GET / HTTP/1.0\r\n\r\n'; sleep 3) | nc -w 10 $(cat "$OUT/approved") 8000" || true)
[[ "$page" == *"hello from the laptop"* ]] || fail "the shared page cannot be opened: $page"
tap 'Open'
sleep 4
shot 10c-open
adb shell dumpsys activity activities | grep -m1 -i ResumedActivity | grep -q "$PKG" && fail "Open did not leave the app"
adb shell am start "$PKG/.MainActivity" >/dev/null
wait_for 'Connected \(.*\)' 15 >/dev/null
adb shell input swipe 540 1800 540 600
sleep 2
find_node 'Waiting for approval' >/dev/null && fail "still marked as waiting after the approval"
log "switched to the second connection, approved, and saw what is shared"
tap 'Disconnect'
adb shell input swipe 540 600 540 1800
wait_for 'Not connected' 15 >/dev/null
adb shell cmd uimode night yes; sleep 3; shot 11-dark
tap 'Always-on VPN and lockdown'
wait_for 'Open VPN settings' 15 >/dev/null
shot 11b-dark-dialog
tap 'Close'
adb shell cmd uimode night no
log "PASS"
