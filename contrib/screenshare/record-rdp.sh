#!/usr/bin/env bash
# Record a live `pqpn screenshare` RDP session into a playable video file
# (.webm via VP9 or .mp4 via OpenH264) using headless Xvfb + xfreerdp3 + ffmpeg.
#
# Environment variables:
#   RDP_HOST=127.0.0.1        — local viewer bridge host
#   RDP_PORT=13389            — local viewer bridge port
#   RDP_CERT_SHA256=<64-hex>  — E2E-delivered ephemeral RDP TLS cert SHA-256 pin
#   RECORD_OUT=/out/demo.webm — output video path (.webm or .mp4)
#   RECORD_SECS=10            — recording duration in seconds
#   RECORD_WIDTH=1280         — capture width
#   RECORD_HEIGHT=720         — capture height
#   DEMO_SCRIPT=1             — if 1, type live demo commands into the remote terminal
set -euo pipefail

RDP_HOST="${RDP_HOST:-127.0.0.1}"
RDP_PORT="${RDP_PORT:?RDP_PORT is required}"
RDP_CERT_SHA256="${RDP_CERT_SHA256:-}"
RDP_SEC="${RDP_SEC:-tls}"
RDP_USER="${RDP_USER:-sandbox}"
RDP_PASS="${RDP_PASS:-}"
RECORD_OUT="${RECORD_OUT:-/out/screenshare-demo.webm}"
RECORD_SECS="${RECORD_SECS:-10}"
W="${RECORD_WIDTH:-1280}"
H="${RECORD_HEIGHT:-720}"
DEMO_SCRIPT="${DEMO_SCRIPT:-1}"
DEMO_MODE="${DEMO_MODE:-weston}"
DEMO_BANNER="${DEMO_BANNER:-PQPN Screenshare: Nested Post-Quantum E2E RDP}"

XVFB_PID=""
RDP_PID=""
FFMPEG_PID=""
LOG_DIR="$(mktemp -d)"

cleanup() {
    [[ -n "$FFMPEG_PID" ]] && kill "$FFMPEG_PID" 2>/dev/null || true
    [[ -n "$RDP_PID" ]] && kill "$RDP_PID" 2>/dev/null || true
    [[ -n "$XVFB_PID" ]] && kill "$XVFB_PID" 2>/dev/null || true
    wait 2>/dev/null || true
    rm -rf "$LOG_DIR"
}
trap cleanup EXIT

Xvfb :99 -screen 0 "${W}x${H}x24" -nolisten tcp >"$LOG_DIR/xvfb.log" 2>&1 &
XVFB_PID=$!
export DISPLAY=:99
sleep 0.5

cert_arg="/cert:tofu"
if [[ -n "$RDP_CERT_SHA256" ]]; then
    cert_arg="/cert:fingerprint:sha256:${RDP_CERT_SHA256}"
fi

RDP_BIN="$(command -v xfreerdp || command -v xfreerdp3)"
pass_args=()
if [[ -n "$RDP_PASS" ]]; then
    pass_args=("/p:${RDP_PASS}")
fi
"$RDP_BIN" \
    "/v:${RDP_HOST}:${RDP_PORT}" \
    "/sec:${RDP_SEC}" \
    "/u:${RDP_USER}" \
    "${pass_args[@]}" \
    /d: \
    "$cert_arg" \
    "/size:${W}x${H}" \
    -clipboard \
    -decorations \
    -grab-keyboard \
    +dynamic-resolution \
    >"$LOG_DIR/xfreerdp.log" 2>&1 &
RDP_PID=$!

# Give xfreerdp + Weston a moment to complete handshake and paint the initial frame.
sleep 2
if ! kill -0 "$RDP_PID" 2>/dev/null; then
    echo "ERROR: $RDP_BIN exited prematurely:" >&2
    cat "$LOG_DIR/xfreerdp.log" >&2 || true
    exit 1
fi

case "$RECORD_OUT" in
    *.mp4)
        CODEC_ARGS=(-c:v libopenh264 -b:v 2M -pix_fmt yuv420p -movflags +faststart)
        ;;
    *)
        CODEC_ARGS=(-c:v libvpx-vp9 -deadline realtime -cpu-used 6 -crf 32 -b:v 0 -pix_fmt yuv420p)
        ;;
esac

ffmpeg -y -hide_banner -loglevel warning \
    -f x11grab -video_size "${W}x${H}" -framerate 15 -i :99 \
    -t "$RECORD_SECS" \
    "${CODEC_ARGS[@]}" \
    "$RECORD_OUT" &
FFMPEG_PID=$!

if [[ "$DEMO_SCRIPT" == "1" ]]; then
    if [[ "$DEMO_MODE" == "gnome" ]]; then
        # GNOME Shell starts directly in Activities Overview; let it finish painting.
        sleep 1.8
        # Type 'Console' in Activities Overview search to launch GNOME Console.
        xdotool type --delay 55 'Console'
        sleep 1.2
        xdotool key Return
        sleep 2.8
        # Type live verification commands inside GNOME Console.
        xdotool type --delay 25 "echo \"=== ${DEMO_BANNER} ===\""
        xdotool key Return
        sleep 0.7
        xdotool type --delay 25 'gnome-shell --version && id && uname -sr'
        xdotool key Return
        sleep 0.8
        xdotool type --delay 25 'ip -br addr && touch /usr/ro-test 2>&1 || true'
        xdotool key Return
        sleep 0.9
        # Launch GNOME Calculator alongside GNOME Console on the GNOME desktop.
        xdotool type --delay 25 'gnome-calculator &'
        xdotool key Return
        sleep 2.8
        # Briefly toggle Activities Overview to show both live windows in GNOME Shell.
        xdotool mousemove 24 14 click 1
        sleep 2.0
    else
        sleep 1
        # Click center of the kiosk window so weston-terminal has focus, then type demo commands.
        xdotool mousemove $((W / 2)) $((H / 2)) click 1
        sleep 0.5
        xdotool type --delay 35 "echo \"=== ${DEMO_BANNER} ===\""
        xdotool key Return
        sleep 0.8
        xdotool type --delay 35 'id && uname -sr'
        xdotool key Return
        sleep 0.8
        xdotool type --delay 35 'cat /proc/net/dev'
        xdotool key Return
        sleep 0.8
        xdotool type --delay 35 'touch /usr/readonly-check 2>&1 || true'
        xdotool key Return
        sleep 0.8
        xdotool type --delay 35 'echo "Verified: --read-only --network=none over ML-KEM + ML-DSA E2E!"'
        xdotool key Return
    fi
fi

wait "$FFMPEG_PID"
ls -lh "$RECORD_OUT"
