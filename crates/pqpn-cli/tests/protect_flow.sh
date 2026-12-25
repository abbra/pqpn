#!/bin/sh
# `pqpn protect` against a real gateway, with a stand-in for the `kuipa` command:
# the plain key goes away only once the gateway accepted the sealed copy, and
# every failure before that leaves the profile and its key as they were.
set -eu
BIN=${BIN:-target/release/pqpn}
T=$(mktemp -d)
GW=
trap '[ -n "$GW" ] && kill $GW 2>/dev/null; rm -rf "$T"' EXIT
export XDG_CONFIG_HOME="$T/cfg" HOME="$T/home" KUIPA_USER_DIR="$T/kuipa"
C="$XDG_CONFIG_HOME/pqpn"
mkdir -p "$HOME" "$KUIPA_USER_DIR"

cat >"$T/mock-kuipa" <<'PY'
#!/usr/bin/env python3
"""Seals are lines of $KUIPA_USER_DIR/seals; $KUIPA_USER_DIR/fail names a step to fail."""
import json, os, pathlib, struct, sys
d = pathlib.Path(os.environ["KUIPA_USER_DIR"])
args = [a for a in sys.argv[1:] if a != "--json"]
with open(d / "log", "a") as f:
    print(*args, file=f)
seals, fail = d / "seals", d / "fail"
step = args[1]
if fail.exists() and fail.read_text().strip() == step:
    sys.exit(f"mock: {step} fails")
def pb(b): return struct.pack(">I", len(b)) + b
HEAD = (b"IPUF\x01" + pb(b"alice@CORP.EXAMPLE") + b"\x55" * 16 + b"\x01" + pb(b"ipa1.corp.example")
        + pb(b"binding") + pb(b"escrow") + b"\x22" * 32 + pb(b"wrapped") + b"\x00")
if step == "list":
    names = seals.read_text().split() if seals.exists() else []
    print(json.dumps({"seals": [{"name": n, "owner": "alice@CORP.EXAMPLE", "state": "enabled"} for n in names]}))
elif step == "create":
    open(seals, "a").write(args[-1] + "\n")
elif step == "device":
    pw = open(args[args.index("--passphrase-file") + 1]).read().strip()
    key = d / "device.key"
    if key.exists() and key.read_bytes()[6:] != pw.encode():
        sys.exit("wrong passphrase")
    key.write_bytes(b"IPDK\x01\x01" + pw.encode())
elif step == "file":
    out = args[args.index("--out") + 1]
    open(out, "wb").write(HEAD + pb(open(args[-1], "rb").read()))
elif step == "open":
    pw = open(args[args.index("--passphrase-file") + 1]).read().strip()
    if (d / "device.key").read_bytes()[6:] != pw.encode():
        sys.exit("wrong passphrase")
    sys.stdout.buffer.write(open(args[2], "rb").read()[len(HEAD) + 4:])
PY
chmod +x "$T/mock-kuipa"
mkdir "$T/bin"
printf '#!/bin/sh\necho "Default principal: alice@CORP.EXAMPLE"\n' >"$T/bin/klist"
chmod +x "$T/bin/klist"
PATH="$T/bin:$PATH"

$BIN init server --hostname localhost --listen 127.0.0.1:18447 >/dev/null
SRV_ID=$($BIN peer-id --identity "$C/identity.json")
$BIN init client --server 127.0.0.1:18447 --sni localhost --server-peer-id "$SRV_ID" --name work >/dev/null
ID=$($BIN peer-id --identity "$C/work/identity.json")
$BIN authorize "$ID" --name laptop >/dev/null
echo "kuipa_bin = \"$T/mock-kuipa\"" >>"$C/work.toml"
cp "$C/work.toml" "$T/before.toml"
cp "$C/work/identity.json" "$T/before.json"

start() { $BIN server -q >"$T/gw.log" 2>&1 & GW=$!; sleep 1; }
protect() { echo "${PW:-secret}" | $BIN protect work --with passphrase --secret-stdin >"$T/out" 2>&1; }
code() { $BIN protect work --check --json 2>/dev/null | python3 -c 'import json,sys; p=json.load(sys.stdin)["problem"]; print(p and p["code"])'; }
unchanged() {
    cmp "$C/work.toml" "$T/before.toml"
    cmp "$C/work/identity.json" "$T/before.json"
    [ "$(ls "$C/work")" = "$(printf 'identity.json\nkem.json')" ] || { ls "$C/work"; exit 1; }
}
refused() { # MESSAGE
    if protect; then echo "ERROR: protected although: $1"; exit 1; fi
    grep -q "$1" "$T/out" || { echo "ERROR: no \"$1\" in:"; cat "$T/out"; exit 1; }
    unchanged
    echo "refused: $1"
}

[ "$(code)" = gateway ]
refused "Connection refused"
start
[ "$(code)" = no-relay ]
refused "no kuipa servers"
kill $GW
printf '\n[kuipa]\nservers = { "ipa1.corp.example" = "http://127.0.0.1:1" }\n' >>"$C/server.toml"
start
[ "$(code)" = None ]
for step in list create device file open; do
    echo $step >"$KUIPA_USER_DIR/fail"
    refused "mock: $step fails"
done
rm "$KUIPA_USER_DIR/fail"
cp "$C/work.toml" "$C/other.toml"
refused "also used by: other"
rm "$C/other.toml"
PW=wrong refused "wrong passphrase"

protect || { cat "$T/out"; exit 1; }
cat "$T/out"
[ ! -e "$C/work/identity.json" ]
diff "$T/before.toml" "$C/work.toml" || true
grep -q '^identity = "work/identity.json.sealed"$' "$C/work.toml"
[ "$($BIN peer-id --identity "$C/work/identity.json.sealed")" = "$ID" ]
[ "$(grep -c '^seal create' "$KUIPA_USER_DIR/log")" = 2 ] # the failed one and one more
echo secret >"$T/pw"
echo "kuipa_passphrase_file = \"$T/pw\"" >>"$C/work.toml"
$BIN whoami --profile work
$BIN protect work | grep "already"
echo "protect test PASSED!"
