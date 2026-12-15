#!/bin/sh
# End-to-end test of kuipa seal integration:
#   1. Starts an internal mock `kuipad` HTTP/1.1 server (not contacted directly by client).
#   2. Configures `pqpn server` with `[kuipa]` relay + `require_fresh_unlock = true`
#      and authorizes the client bound to `principal=alice@CORP.EXAMPLE`.
#   3. Verifies a direct connect with plaintext identity.json is REJECTED (no fresh unlock).
#   4. Seals identity.json into an IPUF v1 `.sealed` file targeting `ipa1.corp.example`,
#      shreds the plaintext key, and connects via `pqpn connect --netns` using the
#      loopback `KUIPA_ENDPOINTS` shim -> HTTPS/2 relay -> mock `kuipad` -> RAM unlock ->
#      same-connection `/pqpn/v1/tunnel` handshake.
set -eu
BIN=${BIN:-target/release/pqpn}
T=$(mktemp -d)
GW=
KUIPAD=
trap '[ -n "$GW" ] && kill $GW 2>/dev/null; [ -n "$KUIPAD" ] && kill $KUIPAD 2>/dev/null; rm -rf "$T"' EXIT
export XDG_CONFIG_HOME="$T/cfg"
export HOME="$T/home"; mkdir -p "$HOME"

# 1. Start mock internal kuipad HTTP/1.1 server on ephemeral port.
cat >"$T/mock_kuipad.py" <<'PY'
import http.server, socketserver, sys
port_file, log_file = sys.argv[1], sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        open(log_file, "a").write(f"POST {self.path} len={len(body)} magic={body[:4]!r}\n")
        if self.path == "/ipa/ku/rec/kid42" and body[:4] == b"IPEQ":
            resp = b"IPVA-MOCK-SHARE"
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.ipa-ku.rec-rsp")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)
        else:
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
    def log_message(self, *args): pass
srv = socketserver.TCPServer(("127.0.0.1", 0), H)
open(port_file, "w").write(str(srv.server_address[1]))
srv.serve_forever()
PY
python3 "$T/mock_kuipad.py" "$T/kuipad.port" "$T/kuipad.log" &
KUIPAD=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$T/kuipad.port" ] && break; sleep 0.2; done
KPORT=$(cat "$T/kuipad.port")

# 2. Init gateway + client keys; configure [kuipa] relay + fresh-unlock binding.
$BIN init server --hostname localhost --listen 127.0.0.1:18446 --mtu 9000 >/dev/null
SRV_ID=$($BIN peer-id --identity "$XDG_CONFIG_HOME/pqpn/identity.json")
cat >>"$XDG_CONFIG_HOME/pqpn/server.toml" <<EOF

[kuipa]
servers = { "ipa1.corp.example" = "http://127.0.0.1:$KPORT" }
require_fresh_unlock = true
EOF

$BIN init client --server 127.0.0.1:18446 --sni localhost --server-peer-id "$SRV_ID" \
    --name work --netns >/dev/null
CLI_ID=$($BIN peer-id --identity "$XDG_CONFIG_HOME/pqpn/work/identity.json")
$BIN authorize "$CLI_ID" --name work-laptop --principal alice@CORP.EXAMPLE

$BIN server --check | grep kuipa_relay
$BIN server -q >"$T/gw.log" 2>&1 &
GW=$!
sleep 1

# 3. Negative check: plaintext identity without fresh kuipa unlock MUST be rejected!
echo "== verify plaintext connect without fresh kuipa unlock is rejected"
if $BIN connect work -- true >"$T/neg.log" 2>&1; then
    echo "ERROR: gateway accepted connection without fresh kuipa unlock!"
    exit 1
fi
echo "Direct un-unlocked connection rejected as expected."

# 4. Pack identity.json into a valid IPUF v1 `.sealed` file targeting `ipa1.corp.example`,
#    remove plaintext identity.json, and provide a mock `kuipa` CLI that talks to
#    KUIPA_ENDPOINTS using a real IPEQ v1 EscrowRequest.
python3 - "$XDG_CONFIG_HOME/pqpn/work/identity.json" "$XDG_CONFIG_HOME/pqpn/work/identity.json.sealed" <<'PY'
import struct, sys
src, dst = sys.argv[1], sys.argv[2]
plaintext = open(src, "rb").read()
def pb(b): return struct.pack(">I", len(b)) + b
out = bytearray(b"IPUF\x01")
out += pb(b"alice@CORP.EXAMPLE")
out += b"\x55" * 16            # seal_id
out += b"\x01"                 # 1 server slot
out += pb(b"ipa1.corp.example")
out += pb(b"binding")
out += pb(b"escrow-key")
out += b"\x22" * 32            # commitment
out += pb(b"wrapped")
out += b"\x00"                 # 0 device slots
out += pb(plaintext)           # mock ciphertext = raw json for test shim
open(dst, "wb").write(out)
PY
rm -f "$XDG_CONFIG_HOME/pqpn/work/identity.json"

cat >"$T/mock-kuipa" <<'PY'
#!/usr/bin/env python3
import os, struct, sys, urllib.request
# Expected: kuipa seal open <sealed> --out - [--passphrase-file FILE]
assert sys.argv[1:3] == ["seal", "open"], sys.argv
sealed_path = sys.argv[3]
assert "--out" in sys.argv and sys.argv[sys.argv.index("--out") + 1] == "-"
if "--passphrase-file" in sys.argv:
    pw = open(sys.argv[sys.argv.index("--passphrase-file") + 1]).read().strip()
    assert pw == "top-secret-pw", f"unexpected pw: {pw!r}"
ep_map = dict(item.split("=", 1) for item in os.environ["KUIPA_ENDPOINTS"].split(","))
base = ep_map["ipa1.corp.example"].rstrip("/")

def pb(b): return struct.pack(">I", len(b)) + b
ipeq = bytearray(b"IPEQ\x01")
ipeq += pb(b"alice@CORP.EXAMPLE")
ipeq += b"\x55" * 16 + b"\x11" * 32 + pb(b"kem-ct") + pb(b"") + pb(b"") + pb(b"")
req = urllib.request.Request(f"{base}/ipa/ku/rec/kid42", data=bytes(ipeq), method="POST")
with urllib.request.urlopen(req, timeout=10) as resp:
    assert resp.status == 200
    assert resp.read() == b"IPVA-MOCK-SHARE"

# Extract the mock payload from the end of the IPUF file and emit on stdout.
raw = open(sealed_path, "rb").read()
pos = 5
for _ in range(1):
    n = struct.unpack(">I", raw[pos:pos+4])[0]; pos += 4 + n
pos += 16
srv_n = raw[pos]; pos += 1
for _ in range(srv_n):
    for _ in range(3):
        n = struct.unpack(">I", raw[pos:pos+4])[0]; pos += 4 + n
    pos += 32
    n = struct.unpack(">I", raw[pos:pos+4])[0]; pos += 4 + n
dev_n = raw[pos]; pos += 1
assert dev_n == 0
ct_len = struct.unpack(">I", raw[pos:pos+4])[0]; pos += 4
sys.stdout.buffer.write(raw[pos:pos+ct_len])
PY
chmod +x "$T/mock-kuipa"
printf 'top-secret-pw\n' >"$T/pw.txt"
chmod 0600 "$T/pw.txt"

sed -i 's|identity = "work/identity.json"|identity = "work/identity.json.sealed"|' "$XDG_CONFIG_HOME/pqpn/work.toml"
cat >>"$XDG_CONFIG_HOME/pqpn/work.toml" <<EOF
kuipa_bin = "$T/mock-kuipa"
kuipa_passphrase_file = "$T/pw.txt"
EOF

echo "== connect with kuipa-sealed identity via gateway relay"
$BIN connect work --check | grep kuipa_seal
$BIN connect work -- sh -c 'ip -4 -o addr show pqpn0; ip -4 route' 2>&1 | grep -v -e INFO -e warning
echo "== mock kuipad received:"
cat "$T/kuipad.log"
grep -q "POST /ipa/ku/rec/kid42" "$T/kuipad.log"
echo "kuipa seal end-to-end test PASSED!"
