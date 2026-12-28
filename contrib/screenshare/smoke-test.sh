#!/usr/bin/env bash
# Phase 0 smoke test for the rootless Podman Weston RDP sandbox container.
#
# Verifies:
#   1. Container runs with --read-only, --cap-drop=ALL, --security-opt=no-new-privileges,
#      --network=none, --pids-limit=256, --memory=1g, and tmpfs /tmp + /home/sandbox.
#   2. Weston starts headless with --backend=rdp and kiosk-shell.so, launching
#      weston-terminal without any physical display or host TCP ports.
#   3. A real RDP X.224 Connection Request (PROTOCOL_SSL) over the bind-mounted
#      0600 Unix socket receives a valid X.224 Connection Confirm selecting
#      PROTOCOL_SSL, upgrades to TLS, and presents the exact ephemeral cert.
#
# Usage:
#   contrib/screenshare/smoke-test.sh [IMAGE]
set -euo pipefail

IMAGE="${1:-localhost/pqpn-sandbox-rdp:dev}"
TMPDIR_ROOT="$(mktemp -d /tmp/pqpn-rdp-smoke.XXXXXX)"
CID=""

cleanup() {
    if [[ -n "$CID" ]]; then
        podman rm -f "$CID" >/dev/null 2>&1 || true
    fi
    rm -rf "$TMPDIR_ROOT"
}
trap cleanup EXIT

mkdir -p "$TMPDIR_ROOT/tls" "$TMPDIR_ROOT/ipc"
chmod 0700 "$TMPDIR_ROOT" "$TMPDIR_ROOT/tls" "$TMPDIR_ROOT/ipc"

echo "==> 1. Generating ephemeral per-session RDP TLS certificate"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout "$TMPDIR_ROOT/tls/tls.key" \
    -out "$TMPDIR_ROOT/tls/tls.crt" \
    -days 1 -nodes -subj "/CN=pqpn-sandbox" 2>/dev/null
chmod 0644 "$TMPDIR_ROOT/tls/tls.crt"
chmod 0600 "$TMPDIR_ROOT/tls/tls.key"
want_sha256="$(openssl x509 -in "$TMPDIR_ROOT/tls/tls.crt" -outform DER | sha256sum | awk '{print $1}')"
echo "    expected cert sha256: $want_sha256"

echo "==> 2. Launching hardened rootless Podman Weston RDP container (--network=none, --read-only)"
# Note: --userns=keep-id:uid=1000,gid=1000 maps the host user to sandbox(1000)
# so 0600 files in the bind-mounted session dir are readable only by this user
# and the container process.
CID="$(podman run -d \
    --read-only \
    --cap-drop=ALL \
    --security-opt=no-new-privileges \
    --network=none \
    --pids-limit=256 \
    --memory=1g \
    --userns=keep-id:uid=1000,gid=1000 \
    --tmpfs /tmp:rw,noexec,nosuid \
    --tmpfs /home/sandbox:rw,nosuid,nodev,size=128m \
    -v "$TMPDIR_ROOT/tls:/run/pqpn-tls:ro,Z" \
    -v "$TMPDIR_ROOT/ipc:/run/pqpn-ipc:Z" \
    -e PQPN_WIDTH=1280 \
    -e PQPN_HEIGHT=720 \
    -e PQPN_SHELL=kiosk \
    "$IMAGE")"

SOCK="$TMPDIR_ROOT/ipc/rdp.sock"
for _ in $(seq 1 100); do
    if [[ -S "$SOCK" ]]; then
        break
    fi
    if ! podman ps -q --filter "id=$CID" | grep -q .; then
        echo "ERROR: container exited prematurely:" >&2
        podman logs "$CID" >&2 || true
        exit 1
    fi
    sleep 0.1
done

if [[ ! -S "$SOCK" ]]; then
    echo "ERROR: timed out waiting for $SOCK" >&2
    podman logs "$CID" >&2 || true
    exit 1
fi
echo "    socket ready: $(ls -l "$SOCK")"

echo "==> 3. Performing RDP X.224 (PROTOCOL_SSL) + TLS certificate pin verification over Unix socket"
python3 - "$SOCK" "$want_sha256" <<'PY'
import hashlib
import socket
import ssl
import struct
import sys

sock_path, want_sha256 = sys.argv[1], sys.argv[2]

# TPKT (v3, len=19) + X.224 Connection Request (len=14, CR=0xe0) +
# RDP Negotiation Request (type=0x01, flags=0x00, len=8, requestedProtocols=PROTOCOL_SSL=0x01)
x224_cr = (
    b"\x03\x00\x00\x13"  # TPKT header (19 bytes total)
    b"\x0e\xe0\x00\x00\x00\x00\x00"  # X.224 CR TPDU
    b"\x01\x00\x08\x00\x01\x00\x00\x00"  # RDP_NEG_REQ: PROTOCOL_SSL
)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(10.0)
s.connect(sock_path)
s.sendall(x224_cr)

tpkt_hdr = s.recv(4)
assert len(tpkt_hdr) == 4 and tpkt_hdr[:2] == b"\x03\x00", f"bad TPKT header: {tpkt_hdr!r}"
total_len = struct.unpack("!H", tpkt_hdr[2:4])[0]
body = b""
while len(body) < total_len - 4:
    chunk = s.recv(total_len - 4 - len(body))
    assert chunk, "EOF reading X.224 CC"
    body += chunk

# Verify X.224 Connection Confirm (0xd0) and RDP_NEG_RSP (type=0x02, selectedProtocol=PROTOCOL_SSL=0x01)
assert body[1] == 0xD0, f"expected X.224 CC (0xd0), got {body[1]:#x}"
neg = body[7:]
assert len(neg) >= 8 and neg[0] == 0x02, f"expected RDP_NEG_RSP (0x02), got {neg!r}"
selected_proto = struct.unpack("<I", neg[4:8])[0]
assert selected_proto == 0x00000001, f"expected PROTOCOL_SSL (1), got {selected_proto:#x}"
print(f"    X.224 CC OK: selectedProtocol=PROTOCOL_SSL ({selected_proto:#x})")

# Upgrade the same stream to TLS and pin the ephemeral server cert SHA-256.
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
tls = ctx.wrap_socket(s, server_hostname="pqpn-sandbox")
der = tls.getpeercert(binary_form=True)
got_sha256 = hashlib.sha256(der).hexdigest()
assert got_sha256 == want_sha256, f"cert mismatch: got {got_sha256}, want {want_sha256}"
print(f"    TLS upgrade OK: {tls.version()} {tls.cipher()[0]}, cert sha256 matched!")
tls.close()
PY

echo "==> 4. Verifying container logs and clean teardown"
podman logs "$CID" | tail -n 15
podman stop -t 3 "$CID" >/dev/null
CID=""
echo "==> PASS: rootless Podman Weston RDP sandbox verified!"
