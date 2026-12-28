#!/usr/bin/env bash
# Live end-to-end test of `pqpn screenshare` using the real `pqpn` binary and
# the hardened rootless Podman Weston RDP container (`localhost/pqpn-sandbox-rdp:dev`).
#
# Verifies:
#   1. `pqpn server` with [screenshare] + [access.screenshare] + [access.allow]
#   2. `pqpn access check --screenshare` matches gateway policy (allowed + denied)
#   3. `pqpn screenshare host` registers over @pqpn-screenshare-host with fleet attestation
#   4. `pqpn screenshare connect --trust kuipa-seal --viewer none` completes
#      nested E2E pqpn/v1 handshake + fleet seal verification (zero TOFU prompt)
#   5. Live RDP X.224 PROTOCOL_SSL + OpenSSL TLS 1.3 handshake through the
#      nested E2E tunnel into the --read-only --network=none Podman Weston RDP
#      container matches the E2E-delivered rdp_tls_sha256 pin
#   6. `pqpn manage screenshare kick` immediately tears down the session and
#      removes the Podman container
#
# Usage:
#   contrib/screenshare/e2e-podman-test.sh [PQPN_BIN] [SANDBOX_IMAGE] [RECORD_VIDEO_OUT]
set -euo pipefail

PQPN="${1:-target/debug/pqpn}"
IMAGE="${2:-localhost/pqpn-sandbox-rdp:dev}"
RECORD_OUT="${3:-}"
RECORDER_IMAGE="${RECORDER_IMAGE:-localhost/pqpn-screenshare-recorder:dev}"
TMP="$(mktemp -d /tmp/pqpn-ss-e2e.XXXXXX)"
GW_PID=""
HOST_PID=""
VIEWER_PID=""

cleanup() {
    for p in "$VIEWER_PID" "$HOST_PID" "$GW_PID"; do
        [[ -n "$p" ]] && kill "$p" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT

export XDG_CONFIG_HOME="$TMP/xdg-config"
export XDG_RUNTIME_DIR="$TMP/xdg-runtime"
mkdir -p "$XDG_CONFIG_HOME/pqpn" "$XDG_RUNTIME_DIR" "$TMP/gw" "$TMP/host" "$TMP/viewer" "$TMP/admin" "$TMP/fleet"
chmod 0700 "$XDG_RUNTIME_DIR"

echo "==> 1. Generating post-quantum ML-DSA/ML-KEM identities and gateway TLS cert"
"$PQPN" keygen --dir "$TMP/gw" >/dev/null
"$PQPN" keygen --dir "$TMP/host" >/dev/null
"$PQPN" keygen --dir "$TMP/viewer" >/dev/null
"$PQPN" keygen --dir "$TMP/admin" >/dev/null
"$PQPN" keygen --dir "$TMP/fleet" >/dev/null

GW_PEER="$("$PQPN" peer-id --identity "$TMP/gw/identity.json")"
HOST_PEER="$("$PQPN" peer-id --identity "$TMP/host/identity.json")"
VIEWER_PEER="$("$PQPN" peer-id --identity "$TMP/viewer/identity.json")"
ADMIN_PEER="$("$PQPN" peer-id --identity "$TMP/admin/identity.json")"
FLEET_PEER="$("$PQPN" peer-id --identity "$TMP/fleet/identity.json")"
SEAL_ID="0123456789abcdef0123456789abcdef"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout "$TMP/gw/ca.key" -out "$TMP/gw/ca.crt" \
    -days 1 -nodes -subj "/CN=pqpn-test-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout "$TMP/gw/tls.key" -out "$TMP/gw/tls.csr" \
    -nodes -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in "$TMP/gw/tls.csr" \
    -CA "$TMP/gw/ca.crt" -CAkey "$TMP/gw/ca.key" -CAcreateserial \
    -out "$TMP/gw/tls.crt" -days 1 \
    -extfile <(printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n') 2>/dev/null

# Pick free loopback ports for gateway and viewer RDP bridge.
read -r GW_PORT VIEWER_PORT < <(python3 - <<'PY'
import socket
def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p
print(free_port(), free_port())
PY
)

cat > "$TMP/gw/authorized_peers" <<EOF
${HOST_PEER} # gw-sandbox
${ADMIN_PEER} # admin-box
EOF

# Generate an ML-DSA-65 test CA and sign an email-SAN client cert for alice@IPA.TEST
# so `[access.groups] staff = ["alice@IPA.TEST"]` is verified cryptographically
# without needing a live kuipad server in this local Podman smoke test.
openssl req -x509 -newkey ML-DSA-65 \
    -keyout "$TMP/gw/client-ca.key" -out "$TMP/gw/client-ca.crt" \
    -days 1 -nodes -subj "/CN=pqpn-client-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign" 2>/dev/null
openssl genpkey -algorithm ML-DSA-65 -out "$TMP/viewer/client.key" 2>/dev/null
openssl req -new -key "$TMP/viewer/client.key" -out "$TMP/viewer/client.csr" \
    -subj "/CN=alice" 2>/dev/null
openssl x509 -req -in "$TMP/viewer/client.csr" \
    -CA "$TMP/gw/client-ca.crt" -CAkey "$TMP/gw/client-ca.key" -CAcreateserial \
    -out "$TMP/viewer/client.crt" -days 1 \
    -extfile <(printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=email:alice@IPA.TEST\nextendedKeyUsage=clientAuth\n') 2>/dev/null
VIEWER_PEER="$("$PQPN" peer-id --identity "$TMP/viewer/client.key")"

cat > "$TMP/gw/server.toml" <<EOF
listen = "127.0.0.1:${GW_PORT}"
identity = "$TMP/gw/identity.json"
kem = "$TMP/gw/kem.json"
tls_cert = "$TMP/gw/tls.crt"
tls_key = "$TMP/gw/tls.key"
allow_peers_file = "$TMP/gw/authorized_peers"
client_ca = "$TMP/gw/client-ca.crt"
admin_peers = ["${ADMIN_PEER}"]

[screenshare]
enabled = true
host_peers = ["${HOST_PEER}"]

[access]
default = "deny"

[access.groups]
staff = ["alice@IPA.TEST"]
guests = ["bob@IPA.TEST"]

[access.screenshare]
sandbox = { hosts = ["gw-sandbox"], profiles = ["desktop"], clipboard = "disabled", audio = false, max_session_secs = 600 }

[access.allow]
staff = ["screenshare:sandbox"]
EOF

echo "==> 2. Verifying pqpn access check --screenshare (allowed + denied)"
allowed_out="$("$PQPN" access check --config "$TMP/gw/server.toml" --principal alice@IPA.TEST --screenshare gw-sandbox --profile desktop)"
echo "    $allowed_out"
[[ "$allowed_out" == ALLOWED:* ]] || { echo "expected ALLOWED" >&2; exit 1; }
denied_out="$("$PQPN" access check --config "$TMP/gw/server.toml" --principal bob@IPA.TEST --screenshare gw-sandbox --profile desktop)"
echo "    $denied_out"
[[ "$denied_out" == DENIED:* ]] || { echo "expected DENIED" >&2; exit 1; }

cat > "$TMP/host/client.toml" <<EOF
server = "127.0.0.1:${GW_PORT}"
sni = "localhost"
server_peer_id = "${GW_PEER}"
identity = "$TMP/host/identity.json"
ca_cert = "$TMP/gw/ca.crt"
EOF

cat > "$TMP/host/host.toml" <<EOF
max_sessions = 4
allow_peers = ["${VIEWER_PEER}"]
fleet_attest_key = "$TMP/fleet/identity.json"
fleet_seal_id = "${SEAL_ID}"

[profiles.desktop]
mode = "container"
backend = "rdp"
persistent = true
image = "${IMAGE}"
shell = "kiosk"
network = "none"
memory = "1g"
cpus = "2"
pids_limit = 256
EOF

cat > "$TMP/viewer/client.toml" <<EOF
server = "127.0.0.1:${GW_PORT}"
sni = "localhost"
server_peer_id = "${GW_PEER}"
identity = "$TMP/viewer/client.key"
client_cert = "$TMP/viewer/client.crt"
ca_cert = "$TMP/gw/ca.crt"
screenshare_host_trust = "kuipa-seal"
EOF

cat > "$TMP/admin/client.toml" <<EOF
server = "127.0.0.1:${GW_PORT}"
sni = "localhost"
server_peer_id = "${GW_PEER}"
identity = "$TMP/admin/identity.json"
ca_cert = "$TMP/gw/ca.crt"
EOF

echo "==> 3. Registering trusted shared kuipa fleet seal key on viewer"
"$PQPN" screenshare trust add-seal \
    --name corp-hosts \
    --seal-id "$SEAL_ID" \
    --pubkey "$FLEET_PEER"

echo "==> 4. Starting pqpn server and pqpn screenshare host"
"$PQPN" screenshare host --config "$TMP/host/client.toml" --host-config "$TMP/host/host.toml" --check
"$PQPN" server --config "$TMP/gw/server.toml" >"$TMP/gw.log" 2>&1 &
GW_PID=$!
for _ in $(seq 1 50); do
    if grep -q "PQPN gateway PeerId:" "$TMP/gw.log" 2>/dev/null; then
        break
    fi
    sleep 0.1
done

"$PQPN" screenshare host --config "$TMP/host/client.toml" --host-config "$TMP/host/host.toml" >"$TMP/host.log" 2>&1 &
HOST_PID=$!
for _ in $(seq 1 60); do
    if "$PQPN" screenshare list --config "$TMP/viewer/client.toml" --json 2>/dev/null | grep -q '"gw-sandbox"'; then
        break
    fi
    sleep 0.2
done
"$PQPN" screenshare list --config "$TMP/viewer/client.toml"

echo "==> 5. Connecting viewer (--trust kuipa-seal, --viewer none) and probing RDP over E2E tunnel"
"$PQPN" screenshare connect gw-sandbox \
    --config "$TMP/viewer/client.toml" \
    --session-profile desktop \
    --viewer none \
    --listen "127.0.0.1:${VIEWER_PORT}" \
    >"$TMP/viewer.log" 2>&1 &
VIEWER_PID=$!

for _ in $(seq 1 120); do
    if grep -q "RDP bridge listening at" "$TMP/viewer.log" 2>/dev/null; then
        break
    fi
    if ! kill -0 "$VIEWER_PID" 2>/dev/null; then
        echo "ERROR: viewer exited early:" >&2
        cat "$TMP/viewer.log" >&2
        cat "$TMP/host.log" >&2
        exit 1
    fi
    sleep 0.2
done
cat "$TMP/viewer.log"

want_rdp_sha="$(awk '/RDP TLS cert SHA-256:/ {print $5; exit}' "$TMP/viewer.log")"
session_id="$(awk '/E2E session / {print $3; exit}' "$TMP/viewer.log")"
[[ -n "$want_rdp_sha" && -n "$session_id" ]] || { echo "missing session_id or rdp sha" >&2; exit 1; }

if [[ -n "$RECORD_OUT" ]]; then
    echo "==> 5b. Recording live interactive RDP session over E2E tunnel to $RECORD_OUT"
    out_abs="$(realpath -m "$RECORD_OUT")"
    out_dir="$(dirname "$out_abs")"
    out_base="$(basename "$out_abs")"
    mkdir -p "$TMP/out" "$out_dir"
    podman run --rm \
        --network=host \
        -e RDP_HOST=127.0.0.1 \
        -e "RDP_PORT=${VIEWER_PORT}" \
        -e "RDP_CERT_SHA256=${want_rdp_sha}" \
        -e "RECORD_OUT=/out/${out_base}" \
        -e "RECORD_SECS=${RECORD_SECS:-14}" \
        -v "${TMP}/out:/out:Z" \
        "$RECORDER_IMAGE"
    mv -f "${TMP}/out/${out_base}" "$out_abs"
    echo "    Recorded demo video: $out_abs"
else
    python3 - "127.0.0.1" "$VIEWER_PORT" "$want_rdp_sha" <<'PY'
import hashlib, socket, ssl, struct, sys

host, port, want_sha = sys.argv[1], int(sys.argv[2]), sys.argv[3]
x224_cr = (
    b"\x03\x00\x00\x13"
    b"\x0e\xe0\x00\x00\x00\x00\x00"
    b"\x01\x00\x08\x00\x01\x00\x00\x00"
)
s = socket.create_connection((host, port), timeout=10.0)
s.sendall(x224_cr)
hdr = s.recv(4)
assert len(hdr) == 4 and hdr[:2] == b"\x03\x00", f"bad TPKT: {hdr!r}"
total = struct.unpack("!H", hdr[2:4])[0]
body = b""
while len(body) < total - 4:
    c = s.recv(total - 4 - len(body))
    assert c, "EOF in X.224 CC"
    body += c
assert body[1] == 0xD0, f"expected X.224 CC, got {body[1]:#x}"
proto = struct.unpack("<I", body[11:15])[0]
assert proto == 1, f"expected PROTOCOL_SSL (1), got {proto:#x}"

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
tls = ctx.wrap_socket(s, server_hostname="pqpn-sandbox")
der = tls.getpeercert(binary_form=True)
got_sha = hashlib.sha256(der).hexdigest()
assert got_sha == want_sha, f"RDP cert mismatch: got {got_sha}, want {want_sha}"
print(f"    LIVE E2E RDP OK: X.224 PROTOCOL_SSL + {tls.version()} {tls.cipher()[0]}, pinned cert matched!")
tls.close()
PY
fi

echo "==> 6. Admin kicking session $session_id via pqpn manage screenshare kick"
"$PQPN" manage --config "$TMP/admin/client.toml" screenshare sessions
"$PQPN" manage --config "$TMP/admin/client.toml" screenshare kick "$session_id"
sleep 1
if podman ps --filter "ancestor=${IMAGE}" -q | grep -q .; then
    echo "ERROR: sandbox container still running after admin kick!" >&2
    podman ps --filter "ancestor=${IMAGE}" >&2
    exit 1
fi
echo "==> PASS: live end-to-end pqpn screenshare + nested E2E + fleet seal + Podman Weston RDP verified!"
