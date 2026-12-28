#!/bin/sh
# Entrypoint for the rootless `pqpn screenshare` Weston RDP sandbox container.
#
# Expected bind mounts (prepared by `pqpn screenshare host`):
#   /run/pqpn-tls/tls.crt   — ephemeral per-session TLS cert (0444/0400)
#   /run/pqpn-tls/tls.key   — ephemeral per-session TLS key  (0400)
#   /run/pqpn-ipc           — private 0700 dir where `rdp.sock` is created
#
# Environment knobs:
#   PQPN_WIDTH=1280         — initial RDP output width
#   PQPN_HEIGHT=720         — initial RDP output height
#   PQPN_SHELL=kiosk        — "kiosk" (kiosk-shell.so) or "desktop" (desktop-shell.so)
#   PQPN_PERSISTENT=0       — if 0, exit container when the launched app exits
set -eu

WIDTH="${PQPN_WIDTH:-1280}"
HEIGHT="${PQPN_HEIGHT:-720}"
SHELL_MODE="${PQPN_SHELL:-kiosk}"
PERSISTENT="${PQPN_PERSISTENT:-0}"
TLS_CERT="${PQPN_TLS_CERT:-/run/pqpn-tls/tls.crt}"
TLS_KEY="${PQPN_TLS_KEY:-/run/pqpn-tls/tls.key}"
IPC_SOCK="${PQPN_IPC_SOCK:-/run/pqpn-ipc/rdp.sock}"

case "$SHELL_MODE" in
    kiosk)   SHELL_PLUGIN="kiosk-shell.so" ;;
    desktop) SHELL_PLUGIN="desktop-shell.so" ;;
    *)
        echo "unsupported PQPN_SHELL=$SHELL_MODE (expected kiosk or desktop)" >&2
        exit 2
        ;;
esac

if [ ! -r "$TLS_CERT" ] || [ ! -r "$TLS_KEY" ]; then
    echo "missing ephemeral RDP TLS cert/key at $TLS_CERT / $TLS_KEY" >&2
    exit 2
fi

mkdir -p "$XDG_RUNTIME_DIR"
chmod 0700 "$XDG_RUNTIME_DIR"

# Minimal weston.ini in tmpfs so --read-only rootfs works cleanly.
WESTON_INI="$XDG_RUNTIME_DIR/weston.ini"
cat > "$WESTON_INI" <<EOF
[core]
shell=${SHELL_PLUGIN}
idle-time=0

[rdp]
tls-cert=${TLS_CERT}
tls-key=${TLS_KEY}
EOF

weston_pid=""
socat_pid=""
app_pid=""

cleanup() {
    rm -f "$IPC_SOCK"
    [ -n "$app_pid" ] && kill "$app_pid" 2>/dev/null || true
    [ -n "$socat_pid" ] && kill "$socat_pid" 2>/dev/null || true
    [ -n "$weston_pid" ] && kill "$weston_pid" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# Start Weston RDP compositor bound strictly to container-local loopback.
weston \
    --config="$WESTON_INI" \
    --backend=rdp \
    --address=127.0.0.1 \
    --port=3389 \
    --width="$WIDTH" \
    --height="$HEIGHT" \
    --socket=wayland-0 &
weston_pid=$!

# Wait for Wayland display socket.
i=0
while [ ! -S "$XDG_RUNTIME_DIR/wayland-0" ]; do
    if ! kill -0 "$weston_pid" 2>/dev/null; then
        echo "weston exited before creating wayland-0" >&2
        wait "$weston_pid"
        exit 1
    fi
    i=$((i + 1))
    if [ "$i" -ge 100 ]; then
        echo "timed out waiting for weston wayland-0" >&2
        exit 1
    fi
    sleep 0.1
done

export WAYLAND_DISPLAY=wayland-0

# Bridge the bind-mounted 0600 Unix socket to Weston's loopback RDP port.
socat \
    "UNIX-LISTEN:${IPC_SOCK},fork,mode=0600,unlink-early" \
    "TCP:127.0.0.1:3389" &
socat_pid=$!

# Launch the session application (if provided).
if [ "$#" -gt 0 ]; then
    "$@" &
    app_pid=$!
    if [ "$PERSISTENT" = "0" ]; then
        # Single-app mode: exit as soon as the app or compositor exits.
        while kill -0 "$app_pid" 2>/dev/null && kill -0 "$weston_pid" 2>/dev/null; do
            sleep 0.2
        done
        exit 0
    fi
fi

wait "$weston_pid"
