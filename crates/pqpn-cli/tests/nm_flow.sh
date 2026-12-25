#!/bin/sh
# Verification script for NetworkManager plugin packaging, keyfile generation,
# argv[0] service dispatch, and D-Bus introspection (when a session bus exists).
set -eu
BIN=${BIN:-target/release/pqpn}
T=$(mktemp -d)
SVC=
trap '[ -n "$SVC" ] && kill $SVC 2>/dev/null; rm -rf "$T"' EXIT
export XDG_CONFIG_HOME="$T/cfg"
export HOME="$T/home"; mkdir -p "$HOME"

echo "== create server + client profiles"
$BIN init server --hostname vpn.example.test --listen 127.0.0.1:18445 --no-cert >/dev/null
SRV_ID=$($BIN peer-id --identity "$XDG_CONFIG_HOME/pqpn/identity.json")
$BIN init client --server vpn.example.test:18445 --server-peer-id "$SRV_ID" --name work --shards 4 >/dev/null

echo "== pqpn nm keyfile (config ref)"
$BIN nm keyfile work

echo "== pqpn nm keyfile (--inline --out)"
$BIN nm keyfile work --inline --out "$T/pqpn-work.nmconnection"
stat -c '%a %n' "$T/pqpn-work.nmconnection"
cat "$T/pqpn-work.nmconnection"

echo "== pqpn nm install --root"
$BIN nm install --root "$T/root" --program "$(realpath "$BIN")"
test -f "$T/root/usr/lib/NetworkManager/VPN/nm-pqpn-service.name"
test -f "$T/root/usr/share/dbus-1/system.d/nm-pqpn-service.conf"
test -L "$T/root/usr/libexec/nm-pqpn-service"
test -L "$T/root/usr/libexec/nm-pqpn-auth-dialog"

echo "== verify argv[0]=nm-pqpn-service dispatch"
"$T/root/usr/libexec/nm-pqpn-service" --bogus 2>&1 | grep -q "nm-pqpn-service: unknown argument" && echo "symlink dispatch OK"
{ printf 'DONE\n\n'; sleep 5; } | timeout 2 "$T/root/usr/libexec/nm-pqpn-auth-dialog" -u x -n work -s y --external-ui-mode -i \
    -t kuipa-passphrase -t x-vpn-message:Passphrase: | grep -x "\[kuipa-passphrase\]"

if [ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ] && command -v gdbus >/dev/null; then
    BUS="org.freedesktop.NetworkManager.pqpn.Test$$"
    echo "== live D-Bus session-bus introspection ($BUS)"
    "$T/root/usr/libexec/nm-pqpn-service" --session-bus --persist --bus-name "$BUS" >"$T/svc.log" 2>&1 &
    SVC=$!
    sleep 1
    gdbus introspect --session --dest "$BUS" --object-path /org/freedesktop/NetworkManager/VPN/Plugin |
        grep -E "interface org.freedesktop.NetworkManager.VPN.Plugin|Connect\(|NeedSecrets\(|Disconnect\(|StateChanged\(|Ip4Config\(|readonly u State"
    gdbus call --session --dest "$BUS" --object-path /org/freedesktop/NetworkManager/VPN/Plugin \
        --method org.freedesktop.NetworkManager.VPN.Plugin.NeedSecrets "{}"
    echo "== only the user of a connection learns what is shared"
    gdbus call --session --dest "$BUS" --object-path /org/freedesktop/NetworkManager/VPN/Plugin \
        --method org.pqpn.Client1.Shares 2>&1 | grep "another user"
    kill -TERM "$SVC"; wait "$SVC" || true; SVC=
fi

echo "== pqpn nm install --uninstall"
$BIN nm install --root "$T/root" --uninstall
test ! -e "$T/root/usr/lib/NetworkManager/VPN/nm-pqpn-service.name"
test ! -e "$T/root/usr/share/dbus-1/system.d/nm-pqpn-service.conf"
test ! -L "$T/root/usr/libexec/nm-pqpn-service"
test ! -L "$T/root/usr/libexec/nm-pqpn-auth-dialog"
echo "All NetworkManager checks passed."
