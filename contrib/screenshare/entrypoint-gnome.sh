#!/bin/sh
# Entrypoint for the rootless `pqpn screenshare` GNOME desktop RDP sandbox.
#
# Expected bind mounts (prepared by `pqpn screenshare host`):
#   /run/pqpn-tls/tls.crt   — ephemeral per-session TLS cert (0444/0400)
#   /run/pqpn-tls/tls.key   — ephemeral per-session TLS key  (0400)
#   /run/pqpn-ipc           — private 0700 dir where `rdp.sock` is created
set -eu

WIDTH="${PQPN_WIDTH:-1280}"
HEIGHT="${PQPN_HEIGHT:-720}"
TLS_CERT="${PQPN_TLS_CERT:-/run/pqpn-tls/tls.crt}"
TLS_KEY="${PQPN_TLS_KEY:-/run/pqpn-tls/tls.key}"
IPC_SOCK="${PQPN_IPC_SOCK:-/run/pqpn-ipc/rdp.sock}"
PQPN_BACKEND="${PQPN_BACKEND:-ironrdp}"
PQPN_AUDIO="${PQPN_AUDIO:-1}"
RDP_USER="${PQPN_RDP_USER:-sandbox}"

if [ "$PQPN_BACKEND" != "ironrdp" ] && { [ ! -r "$TLS_CERT" ] || [ ! -r "$TLS_KEY" ]; }; then
    echo "missing ephemeral RDP TLS cert/key at $TLS_CERT / $TLS_KEY" >&2
    exit 2
fi
if [ "$PQPN_BACKEND" != "ironrdp" ] && [ ! -r /run/pqpn-tls/rdp.pass ] && [ -z "${PQPN_RDP_PASS:-}" ]; then
    echo "missing ephemeral RDP password at /run/pqpn-tls/rdp.pass" >&2
    exit 2
fi

mkdir -p "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_CACHE_HOME"
chmod 0700 "$XDG_RUNTIME_DIR"

export WAYLAND_DISPLAY=wayland-0
export XDG_CURRENT_DESKTOP=GNOME
export XDG_SESSION_TYPE=wayland
export GDK_BACKEND=wayland
export QT_QPA_PLATFORM=wayland
export MOZ_ENABLE_WAYLAND=1
export MOZ_DISABLE_CONTENT_SANDBOX=1
export MOZ_DISABLE_RDD_SANDBOX=1
export MOZ_DISABLE_GMP_SANDBOX=1
export MOZ_DISABLE_SOCKET_PROCESS_SANDBOX=1
export MOZ_DISABLE_UTILITY_SANDBOX=1
export GLYCIN_DISABLE_SANDBOX=i-know-the-risks
export PULSE_SERVER="unix:${XDG_RUNTIME_DIR}/pulse/native"
export MUTTER_DEBUG_DUMMY_MODE_SPECS="${WIDTH}x${HEIGHT}"

export PQPN_BACKEND PQPN_AUDIO
# Run the entire GNOME session inside a container-private D-Bus session bus.
exec dbus-run-session -- sh -eu -c '
WIDTH="$1"; HEIGHT="$2"; TLS_CERT="$3"; TLS_KEY="$4"; IPC_SOCK="$5"; RDP_USER="$6"
shift 6

export DBUS_SYSTEM_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS"

# Configure GNOME desktop preferences in the keyfile GSettings store.
gsettings set org.gnome.desktop.session idle-delay 0 || true
gsettings set org.gnome.desktop.screensaver lock-enabled false || true
gsettings set org.gnome.desktop.lockdown disable-lock-screen true || true
gsettings set org.gnome.desktop.notifications show-banners false || true
gsettings set org.gnome.desktop.interface enable-animations false || true
gsettings set org.gnome.shell welcome-dialog-last-shown-version "99.0" || true
gsettings set org.gnome.shell favorite-apps "[\"org.mozilla.firefox.desktop\", \"org.gnome.Nautilus.desktop\", \"org.gnome.Console.desktop\", \"org.gnome.Calculator.desktop\"]" || true
gsettings set org.gnome.desktop.background picture-uri "file:///usr/share/backgrounds/gnome/adwaita-l.jxl" 2>/dev/null || true
gsettings set org.gnome.desktop.background picture-uri-dark "file:///usr/share/backgrounds/gnome/adwaita-d.jxl" 2>/dev/null || true

if [ "$PQPN_BACKEND" != "ironrdp" ]; then
    if [ -r /run/pqpn-tls/rdp.pass ]; then
        RDP_PASS="$(tr -d "\r\n" < /run/pqpn-tls/rdp.pass)"
    else
        RDP_PASS="${PQPN_RDP_PASS:-}"
    fi
    if [ -z "$RDP_PASS" ]; then
        echo "empty ephemeral RDP password" >&2
        exit 2
    fi
    # Configure headless gnome-remote-desktop RDP server with ephemeral per-session TLS cert.
    grdctl --headless rdp set-tls-cert "$TLS_CERT" || true
    grdctl --headless rdp set-tls-key "$TLS_KEY" || true
    grdctl --headless rdp set-credentials "$RDP_USER" "$RDP_PASS" || true
    unset RDP_PASS PQPN_RDP_PASS
    gsettings set org.gnome.desktop.remote-desktop.rdp tls-cert "$TLS_CERT" || true
    gsettings set org.gnome.desktop.remote-desktop.rdp tls-key "$TLS_KEY" || true
    gsettings set org.gnome.desktop.remote-desktop.rdp view-only false || true
    gsettings set org.gnome.desktop.remote-desktop.rdp screen-share-mode "mirror-primary" || true
    gsettings set org.gnome.desktop.remote-desktop.rdp.headless enable true || true
    gsettings set org.gnome.desktop.remote-desktop.rdp.headless negotiate-port false || true
fi

pw_pid=""
wp_pid=""
pwp_pid=""
grd_pid=""
shell_pid=""
socat_pid=""
app_pid=""

cleanup() {
    rm -f "$IPC_SOCK"
    for p in "$app_pid" "$socat_pid" "$grd_pid" "$shell_pid" "$pwp_pid" "$wp_pid" "$pw_pid"; do
        [ -n "$p" ] && kill "$p" 2>/dev/null || true
    done
    wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# Start PipeWire + WirePlumber + pipewire-pulse for Mutter ScreenCast frames and RDPSND audio.
pipewire >/tmp/pipewire.log 2>&1 &
pw_pid=$!
sleep 0.5
wireplumber >/tmp/wireplumber.log 2>&1 &
wp_pid=$!
sleep 0.5
pipewire-pulse >/tmp/pipewire-pulse.log 2>&1 &
pwp_pid=$!
sleep 0.3

# Start headless GNOME Shell; in native IronRDP mode create a virtual monitor directly.
if [ "$PQPN_BACKEND" = "ironrdp" ]; then
    gnome-shell \
        --wayland \
        --no-x11 \
        --headless \
        --virtual-monitor "${WIDTH}x${HEIGHT}" \
        --wayland-display="$WAYLAND_DISPLAY" \
        >/tmp/gnome-shell.log 2>&1 &
else
    gnome-shell \
        --wayland \
        --no-x11 \
        --headless \
        --wayland-display="$WAYLAND_DISPLAY" \
        >/tmp/gnome-shell.log 2>&1 &
fi
shell_pid=$!

i=0
while [ ! -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" ]; do
    if ! kill -0 "$shell_pid" 2>/dev/null; then
        echo "gnome-shell exited before creating $WAYLAND_DISPLAY:" >&2
        cat /tmp/gnome-shell.log >&2 || true
        exit 1
    fi
    i=$((i + 1))
    if [ "$i" -ge 200 ]; then
        echo "timed out waiting for gnome-shell $WAYLAND_DISPLAY" >&2
        cat /tmp/gnome-shell.log >&2 || true
        exit 1
    fi
    sleep 0.1
done

# Give GNOME Shell a moment to register org.gnome.Mutter.ScreenCast & RemoteDesktop on D-Bus.
sleep 1.5

if [ "$PQPN_BACKEND" = "ironrdp" ]; then
    if [ ! -x /usr/local/bin/pqpn ]; then
        echo "PQPN_BACKEND=ironrdp requested, but /usr/local/bin/pqpn is missing or not executable" >&2
        exit 2
    fi
    audio_flag=""
    if [ "$PQPN_AUDIO" = "0" ]; then
        audio_flag="--no-audio"
    fi
    /usr/local/bin/pqpn screenshare serve-desktop \
        --socket "$IPC_SOCK" \
        --geometry "${WIDTH}x${HEIGHT}" \
        $audio_flag \
        >/tmp/pqpn-serve-desktop.log 2>&1 &
    grd_pid=$!
    i=0
    while [ ! -S "$IPC_SOCK" ]; do
        if ! kill -0 "$grd_pid" 2>/dev/null; then
            echo "pqpn serve-desktop exited prematurely:" >&2
            cat /tmp/pqpn-serve-desktop.log >&2 || true
            exit 1
        fi
        i=$((i + 1))
        if [ "$i" -ge 150 ]; then
            echo "timed out waiting for $IPC_SOCK" >&2
            cat /tmp/pqpn-serve-desktop.log >&2 || true
            exit 1
        fi
        sleep 0.1
    done
else
    # Legacy gnome-remote-desktop headless daemon bound to loopback RDP port 3389.
    /usr/libexec/gnome-remote-desktop-daemon --headless --rdp-port 3389 >/tmp/grd.log 2>&1 &
    grd_pid=$!

    i=0
    while ! socat -T 0.2 /dev/null TCP:127.0.0.1:3389 2>/dev/null; do
        if ! kill -0 "$grd_pid" 2>/dev/null; then
            echo "gnome-remote-desktop-daemon exited prematurely:" >&2
            cat /tmp/grd.log >&2 || true
            exit 1
        fi
        i=$((i + 1))
        if [ "$i" -ge 150 ]; then
            echo "timed out waiting for gnome-remote-desktop on 127.0.0.1:3389" >&2
            cat /tmp/grd.log >&2 || true
            exit 1
        fi
        sleep 0.1
    done

    socat \
        "UNIX-LISTEN:${IPC_SOCK},fork,mode=0600,unlink-early" \
        "TCP:127.0.0.1:3389,nodelay" &
    socat_pid=$!
fi

# Optionally launch initial desktop applications (e.g. gnome-console / kgx).
if [ "$#" -gt 0 ]; then
    sleep 1
    "$@" >/tmp/app.log 2>&1 &
    app_pid=$!
fi

# Exit cleanly if either GNOME Shell or the RDP bridge dies.
while kill -0 "$shell_pid" 2>/dev/null && kill -0 "$grd_pid" 2>/dev/null; do
    sleep 1
done
' -- "$WIDTH" "$HEIGHT" "$TLS_CERT" "$TLS_KEY" "$IPC_SOCK" "$RDP_USER" "$@"
