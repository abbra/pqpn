#!/bin/sh
# End-to-end check of the config-file based workflow (init, authorize, --check,
# profiles, flag overrides) in an isolated XDG_CONFIG_HOME. Run from repo root.
set -eu
BIN=${BIN:-target/release/pqpn}
T=$(mktemp -d)
GW=
trap '[ -n "$GW" ] && kill $GW 2>/dev/null; rm -rf "$T"' EXIT
export XDG_CONFIG_HOME="$T/cfg"
export HOME="$T/home"; mkdir -p "$HOME"

echo "== no config: friendly errors"
$BIN server 2>&1 | head -3 || true
$BIN connect 2>&1 | head -3 || true

echo "== init server"
$BIN init server --hostname localhost --listen 127.0.0.1:18444 --mtu 9000 | tail -9
SRV_ID=$($BIN peer-id --identity "$XDG_CONFIG_HOME/pqpn/identity.json")

echo "== init client (profile 'work')"
$BIN init client --server 127.0.0.1:18444 --sni localhost --server-peer-id "$SRV_ID" --name work --netns --shards 2 | tail -8
CLI_ID=$($BIN peer-id --identity "$XDG_CONFIG_HOME/pqpn/work/identity.json")

echo "== authorize + checks"
$BIN authorize "$CLI_ID" --name work-laptop
$BIN authorize "$CLI_ID" --name work-laptop
$BIN server --check
$BIN connect work --check
echo "-- flag overrides config:"
$BIN connect work --proxy --proxy-listen 127.0.0.1:2080 --check | grep -E "mode|proxy_listen"

echo "== typo in config is rejected"
printf 'lisen = "x"\n' >"$T/bad.toml"
$BIN server --config "$T/bad.toml" --check 2>&1 | head -4 || true

echo "== run gateway from config, connect with profile"
$BIN server -q >"$T/gw.log" 2>&1 &
GW=$!
sleep 1
$BIN connect work -- sh -c 'ip -4 -o addr show pqpn0; ip -4 route; cat /etc/resolv.conf' 2>&1 | grep -v -e INFO -e warning
echo "== completions"
$BIN completions bash | head -2
