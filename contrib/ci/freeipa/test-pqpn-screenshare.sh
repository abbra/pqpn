#!/usr/bin/env bash
# End-to-end validation of `pqpn screenshare` on live `ci-freeipa` QEMU VMs
# (Fedora 45 / Rawhide, SELinux=Enforcing, FreeIPA + kuipad + vTPM 2.0).
#
# Supports both:
#   - 4-VM topology (`pqpn-screenshare.yaml`, workdir `~/tmp/pqpn-screenshare`):
#       master1 (FreeIPA + kuipad), client1 (gateway + sandbox host),
#       client2 (NATed peer host), client3 (isolated roaming viewer)
#   - 3-VM topology (`pqpn-gui.yaml`, workdir `~/tmp/pqpn-gui`):
#       master1 (FreeIPA + kuipad), client1 (gateway + sandbox host),
#       client2 (isolated roaming viewer)
#
# Usage:
#   contrib/ci/freeipa/test-pqpn-screenshare.sh WORKDIR [--record OUT.mp4|OUT.webm]
set -euo pipefail

workdir="${1:?usage: $0 WORKDIR [--record OUT.mp4|OUT.webm]}"
RECORD_VIDEO=""
if [[ "${2:-}" == "--record" ]]; then
    RECORD_VIDEO="${3:?--record requires an output video path}"
fi
SANDBOX_IMAGE="${SANDBOX_IMAGE:-localhost/pqpn-sandbox-rdp:dev}"
cfg="$workdir/inner/ssh_config"
[[ -r $cfg ]] || { echo "no $cfg: has freeipa-env up run?" >&2; exit 1; }

MASTER_HOST="${MASTER_HOST:-master1.ipa.test}"
GW_HOST="${GW_HOST:-client1.ipa.test}"
if awk '$1 == "Host" && $2 == "client3.ipa.test" { found=1 } END { exit !found }' "$cfg"; then
    PEER_HOST="${PEER_HOST:-client2.ipa.test}"
    VIEWER_HOST="${VIEWER_HOST:-client3.ipa.test}"
    HAS_FOURTH=1
else
    PEER_HOST=""
    VIEWER_HOST="${VIEWER_HOST:-client2.ipa.test}"
    HAS_FOURTH=0
fi

ssh_host() {
    local host="$1"; shift
    ssh -F "$cfg" -o BatchMode=yes "$host" "$@"
}

ALL_HOSTS=("$MASTER_HOST" "$GW_HOST" "$VIEWER_HOST")
[[ "$HAS_FOURTH" == "1" ]] && ALL_HOSTS+=("$PEER_HOST")

test_start="$(ssh_host "$GW_HOST" 'date +%H:%M:%S')"
tmp_work="$(mktemp -d "${TMPDIR:-/var/tmp}/pqpn-ci-ss.XXXXXX")"
trap 'rm -rf "$tmp_work"' EXIT

echo "==> 1. Verifying SELinux Enforcing mode and kuipad across all VMs"
for h in "${ALL_HOSTS[@]}"; do
    mode="$(ssh_host "$h" 'getenforce')"
    echo "    $h: SELinux=$mode"
    [[ "$mode" == "Enforcing" ]] || { echo "ERROR: $h is not in Enforcing mode" >&2; exit 1; }
done
ssh_host "$MASTER_HOST" 'systemctl is-active kuipad.socket kuipad.service >/dev/null || systemctl is-active kuipad.socket >/dev/null'

master_fqdn="$(ssh_host "$MASTER_HOST" 'hostname -f')"
gw_fqdn="$(ssh_host "$GW_HOST" 'hostname -f')"
gw_ip="$(ssh_host "$GW_HOST" "getent ahostsv4 \"$gw_fqdn\" | awk '{print \$1; exit}'")"
master_ip="$(ssh_host "$GW_HOST" "getent ahostsv4 \"$master_fqdn\" | awk '{print \$1; exit}'")"
peer_ip=""
if [[ "$HAS_FOURTH" == "1" ]]; then
    peer_fqdn="$(ssh_host "$PEER_HOST" 'hostname -f')"
    peer_ip="$(ssh_host "$PEER_HOST" "getent ahostsv4 \"$peer_fqdn\" | awk '{print \$1; exit}'")"
fi
echo "    master=$master_fqdn ($master_ip)  gateway=$gw_fqdn ($gw_ip)  peer=${PEER_HOST:-none} (${peer_ip:-n/a})  viewer=$VIEWER_HOST"

# Prepare rootless Podman Weston RDP image transfer if available on the host.
HAVE_SANDBOX_IMG=0
if command -v podman >/dev/null 2>&1 && podman image exists "$SANDBOX_IMAGE"; then
    echo "==> 1b. Exporting local Podman sandbox image ($SANDBOX_IMAGE) for VMs"
    podman save -o "$tmp_work/sandbox-rdp.tar" "$SANDBOX_IMAGE"
    HAVE_SANDBOX_IMG=1
fi

echo "==> 2. Creating shared kuipa fleet seal on $MASTER_HOST and enrolling host devices"
seal_info="$(ssh_host "$MASTER_HOST" bash -s <<'EOF'
set -euo pipefail
work=/root/pqpn-screenshare-fleet
rm -rf "$work"
mkdir -p "$work"
echo Secret123 | kinit admin >/dev/null
pqpn keygen --dir "$work" >/dev/null
fleet_peer="$(pqpn peer-id --identity "$work/identity.json")"
seal_name="pqpn-screenshare-hosts-$$"
printf 'pqpn-screenshare-ci-passphrase\n' > "$work/pass.txt"
chmod 0600 "$work/pass.txt"
kuipa seal create --require device "$seal_name" >/dev/null
seal_id="$(kuipa seal show "$seal_name" | awk '/[Ii][Dd]/ {for(i=1;i<=NF;i++) if ($i ~ /^[0-9a-fA-F-]{32,36}$/) {print $i; exit}}')"
echo "${fleet_peer} ${seal_id} ${seal_name}"
EOF
)"
FLEET_PEER="$(awk '{print $1}' <<<"$seal_info")"
SEAL_ID="$(awk '{print $2}' <<<"$seal_info" | tr -d '-')"
SEAL_NAME="$(awk '{print $3}' <<<"$seal_info")"
echo "    fleet_peer=$FLEET_PEER  seal_id=$SEAL_ID  seal_name=$SEAL_NAME"

scp -F "$cfg" "$MASTER_HOST:/root/pqpn-screenshare-fleet/pass.txt" "$tmp_work/pass.txt"

# Enroll each screenshare host's pqpn-sandbox device key BEFORE sealing the fleet attestation key.
HOST_VMS=("$GW_HOST")
[[ "$HAS_FOURTH" == "1" ]] && HOST_VMS+=("$PEER_HOST")
for h in "${HOST_VMS[@]}"; do
    ssh_host "$h" 'umask 077 && mkdir -p /etc/pqpn-screenshare'
    scp -F "$cfg" "$tmp_work/pass.txt" "$h:/etc/pqpn-screenshare/pass.txt"
    ssh_host "$h" bash -s "$SEAL_NAME" <<'EOF'
set -euo pipefail
seal_name="$1"
if ! id pqpn-sandbox >/dev/null 2>&1; then
    useradd -r -m -d /var/lib/pqpn-screenshare -s /sbin/nologin pqpn-sandbox
fi
mkdir -p /etc/pqpn-screenshare /var/lib/pqpn-screenshare /run/pqpn-screenshare
chown pqpn-sandbox:pqpn-sandbox /etc/pqpn-screenshare/pass.txt /var/lib/pqpn-screenshare /run/pqpn-screenshare
chmod 0600 /etc/pqpn-screenshare/pass.txt
chmod 0750 /var/lib/pqpn-screenshare
chmod 0700 /run/pqpn-screenshare
su -s /bin/bash pqpn-sandbox -c 'cd /var/lib/pqpn-screenshare && HOME=/var/lib/pqpn-screenshare KRB5CCNAME=FILE:/run/pqpn-screenshare/krb5cc bash -c "echo Secret123 | kinit admin >/dev/null && kuipa seal device add --passphrase-file /etc/pqpn-screenshare/pass.txt \"\$1\" >/dev/null && kdestroy" -- "$1"' -- "$seal_name"
EOF
done

# Now refresh the seal description and seal the fleet attestation key to ALL enrolled hosts.
ssh_host "$MASTER_HOST" bash -s "$SEAL_NAME" <<'EOF'
set -euo pipefail
work=/root/pqpn-screenshare-fleet
echo Secret123 | kinit admin >/dev/null
kuipa seal show "$1" >/dev/null
kuipa seal file --out "$work/fleet.json.sealed" "$1" "$work/identity.json" >/dev/null
rm -f "$work/identity.json"
EOF
scp -F "$cfg" "$MASTER_HOST:/root/pqpn-screenshare-fleet/fleet.json.sealed" "$tmp_work/fleet.json.sealed"

echo "==> 3. Bootstrapping pqpn-server (pqpn_t) with [screenshare] + [access.screenshare] on $GW_HOST"
ssh_host "$GW_HOST" 'rm -rf /root/pqpn-ss-host && mkdir -p /root/pqpn-ss-host && chmod 0700 /root/pqpn-ss-host'
scp -F "$cfg" "$tmp_work/fleet.json.sealed" "$tmp_work/pass.txt" "$GW_HOST:/root/pqpn-ss-host/"

# Generate viewer and optional peer host identities first so we can authorize them cleanly.
viewer_peer="$(ssh_host "$VIEWER_HOST" 'rm -rf /root/pqpn-ss-viewer && mkdir -p /root/pqpn-ss-viewer && pqpn keygen --dir /root/pqpn-ss-viewer >/dev/null && pqpn peer-id --identity /root/pqpn-ss-viewer/identity.json')"
peer_host_peer=""
if [[ "$HAS_FOURTH" == "1" ]]; then
    ssh_host "$PEER_HOST" 'rm -rf /root/pqpn-ss-peer && mkdir -p /root/pqpn-ss-peer && chmod 0700 /root/pqpn-ss-peer'
    scp -F "$cfg" "$tmp_work/fleet.json.sealed" "$tmp_work/pass.txt" "$PEER_HOST:/root/pqpn-ss-peer/"
    peer_host_peer="$(ssh_host "$PEER_HOST" 'pqpn keygen --dir /root/pqpn-ss-peer >/dev/null && pqpn peer-id --identity /root/pqpn-ss-peer/identity.json')"
fi

# Ensure viewer has an ML-DSA-65 client cert or static principal; we authorize via
# ML-DSA peer ID + principal with a gateway-issued client CA or kuipa-verified principal.
gw_peer_and_host="$(ssh_host "$GW_HOST" bash -s "$gw_fqdn" "$master_fqdn" "$SEAL_ID" "$viewer_peer" "$peer_host_peer" <<'EOF'
set -euo pipefail
gw_fqdn="$1"
master_fqdn="$2"
seal_id="$3"
viewer_peer="$4"
peer_host_peer="$5"

rm -rf /etc/pqpn/*
pqpn init server --dir /etc/pqpn --hostname "$gw_fqdn" --listen 0.0.0.0:8444 --force >/dev/null
pqpn keygen --dir /root/pqpn-ss-host >/dev/null
gw_peer="$(pqpn peer-id --identity /etc/pqpn/identity.json)"
host_peer="$(pqpn peer-id --identity /root/pqpn-ss-host/identity.json)"

host_peers_toml="\"${host_peer}\""
if [[ -n "$peer_host_peer" ]]; then
    host_peers_toml="${host_peers_toml}, \"${peer_host_peer}\""
fi

cat >> /etc/pqpn/server.toml <<TOML

admin_peers = ["${viewer_peer}"]

[kuipa]
ca_cert = "/etc/ipa/ca.crt"
require_fresh_unlock = false
rate_limit_per_min = 60
fresh_unlock_ttl_secs = 120

[kuipa.servers]
"${master_fqdn}" = "https://${master_fqdn}"

[screenshare]
enabled = true
host_seals = ["${seal_id}"]
host_peers = [${host_peers_toml}]

[access]
default = "allow"
TOML

pqpn authorize "$host_peer" --name gw-sandbox --config /etc/pqpn/server.toml >/dev/null
pqpn authorize "$viewer_peer" --name viewer --config /etc/pqpn/server.toml >/dev/null
if [[ -n "$peer_host_peer" ]]; then
    pqpn authorize "$peer_host_peer" --name peer-sandbox --config /etc/pqpn/server.toml >/dev/null
fi
chown pqpn:pqpn /etc/pqpn/identity.json /etc/pqpn/kem.json /etc/pqpn/key.pem
chmod 0600 /etc/pqpn/identity.json /etc/pqpn/kem.json /etc/pqpn/key.pem
chgrp pqpn /etc/pqpn /etc/pqpn/server.toml /etc/pqpn/cert.pem /etc/pqpn/authorized_peers
chmod 0750 /etc/pqpn
chmod 0640 /etc/pqpn/server.toml /etc/pqpn/authorized_peers
restorecon -Rv /etc/pqpn /var/lib/pqpn /run/pqpn /usr/libexec/pqpn-server >/dev/null
if systemctl is-active firewalld >/dev/null 2>&1; then
    firewall-cmd --add-port=8444/tcp >/dev/null
fi
systemctl restart pqpn-server.service
sleep 1
systemctl is-active pqpn-server.service >/dev/null
echo "${gw_peer} ${host_peer}"
EOF
)"
GW_PEER="$(awk '{print $1}' <<<"$gw_peer_and_host")"
GW_CTX="$(ssh_host "$GW_HOST" "ps -eZ | awk '/pqpn/ {print \$1}' | head -n1")"
echo "    pqpn-server SELinux context: $GW_CTX"
[[ "$GW_CTX" == *":pqpn_t:"* ]] || { echo "ERROR: pqpn-server not in pqpn_t ($GW_CTX)" >&2; exit 1; }

scp -F "$cfg" "$GW_HOST:/etc/pqpn/cert.pem" "$tmp_work/gw-ca.pem"

echo "==> 4. Loading sandbox image and starting screenshare host agent on $GW_HOST"
if [[ "$HAVE_SANDBOX_IMG" == "1" ]]; then
    scp -F "$cfg" "$tmp_work/sandbox-rdp.tar" "$GW_HOST:/var/tmp/sandbox-rdp.tar"
fi

# Start gateway-hosted screenshare host agent.
# Uses pqpn-screenshare.service (pqpn_screenshare_t) when pqpn-screenshare-host RPM is installed,
# with a real rootless Podman Weston RDP container when the image is available.
ssh_host "$GW_HOST" bash -s "$gw_ip" "$gw_fqdn" "$GW_PEER" "$SEAL_ID" "$SEAL_NAME" "$viewer_peer" "$HAVE_SANDBOX_IMG" "$SANDBOX_IMAGE" <<'EOF'
set -euo pipefail
gw_ip="$1"; gw_fqdn="$2"; gw_peer="$3"; seal_id="$4"; seal_name="$5"; viewer_peer="$6"
have_img="$7"; sandbox_img="$8"

if [[ "$have_img" == "1" ]]; then
    # Create an unprivileged local user (or pqpn-sandbox) with subuids for rootless Podman.
    if ! id pqpn-sandbox >/dev/null 2>&1; then
        useradd -r -m -d /var/lib/pqpn-screenshare -s /sbin/nologin pqpn-sandbox
    fi
    if ! grep -q '^pqpn-sandbox:' /etc/subuid 2>/dev/null; then
        usermod --add-subuids 200000-265535 --add-subgids 200000-265535 pqpn-sandbox
    fi
    chmod 0644 /var/tmp/sandbox-rdp.tar
    mkdir -p /var/lib/pqpn-screenshare /run/pqpn-screenshare
    chown pqpn-sandbox:pqpn-sandbox /var/lib/pqpn-screenshare /run/pqpn-screenshare
    chmod 0750 /var/lib/pqpn-screenshare
    chmod 0700 /run/pqpn-screenshare
    su -s /bin/bash pqpn-sandbox -c 'cd /var/lib/pqpn-screenshare && XDG_RUNTIME_DIR=/run/pqpn-screenshare HOME=/var/lib/pqpn-screenshare podman image exists "$1" || (cd /var/lib/pqpn-screenshare && XDG_RUNTIME_DIR=/run/pqpn-screenshare HOME=/var/lib/pqpn-screenshare podman load -i /var/tmp/sandbox-rdp.tar >/dev/null)' -- "$sandbox_img"
    rm -f /var/tmp/sandbox-rdp.tar
fi

mkdir -p /etc/pqpn-screenshare
cp /etc/pqpn/cert.pem /etc/pqpn-screenshare/ca.pem
cp /root/pqpn-ss-host/identity.json /etc/pqpn-screenshare/identity.json
cp /root/pqpn-ss-host/fleet.json.sealed /etc/pqpn-screenshare/fleet.json.sealed
cp /root/pqpn-ss-host/pass.txt /etc/pqpn-screenshare/pass.txt

cat > /etc/pqpn-screenshare/client.toml <<TOML
server = "${gw_ip}:8444"
sni = "${gw_fqdn}"
server_peer_id = "${gw_peer}"
identity = "/etc/pqpn-screenshare/identity.json"
ca_cert = "/etc/pqpn-screenshare/ca.pem"
kuipa_passphrase_file = "/etc/pqpn-screenshare/pass.txt"
TOML

if [[ "$have_img" == "1" ]]; then
    cat > /etc/pqpn-screenshare/host.toml <<TOML
max_sessions = 4
allow_peers = ["${viewer_peer}"]
fleet_attest_key = "/etc/pqpn-screenshare/fleet.json.sealed"
fleet_seal_id = "${seal_id}"
runtime_dir = "/run/pqpn-screenshare"

[profiles.desktop]
mode = "container"
backend = "rdp"
persistent = true
image = "${sandbox_img}"
shell = "kiosk"
command = ["weston-terminal"]
network = "none"
memory = "1g"
cpus = "2"
pids_limit = 256
TOML
else
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
        -keyout /etc/pqpn-screenshare/rdp.key -out /etc/pqpn-screenshare/rdp.crt \
        -days 1 -nodes -subj "/CN=gw-sandbox" 2>/dev/null
    rdp_sha="$(openssl x509 -in /etc/pqpn-screenshare/rdp.crt -outform DER | sha256sum | awk '{print $1}')"
    nohup python3 - /etc/pqpn-screenshare/rdp.crt /etc/pqpn-screenshare/rdp.key <<'PY' >/root/pqpn-ss-host/mock-rdp.log 2>&1 &
import socket, ssl, sys
cert, key = sys.argv[1], sys.argv[2]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 13389))
srv.listen(8)
while True:
    c, _ = srv.accept()
    try:
        cr = c.recv(64)
        if cr[:2] == b"\x03\x00":
            c.sendall(b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x00\x08\x00\x01\x00\x00\x00")
            tls = ctx.wrap_socket(c, server_side=True)
            tls.recv(16)
            tls.close()
    except Exception:
        pass
    finally:
        c.close()
PY
    cat > /etc/pqpn-screenshare/host.toml <<TOML
max_sessions = 4
allow_peers = ["${viewer_peer}"]
fleet_attest_key = "/etc/pqpn-screenshare/fleet.json.sealed"
fleet_seal_id = "${seal_id}"

[profiles.desktop]
mode = "local"
backend = "rdp"
persistent = true
local_target = "127.0.0.1:13389"
rdp_tls_sha256 = "${rdp_sha}"
TOML
fi

if rpm -q pqpn-screenshare-host >/dev/null 2>&1; then
    chown -R root:pqpn-sandbox /etc/pqpn-screenshare
    chmod 0750 /etc/pqpn-screenshare
    chmod 0640 /etc/pqpn-screenshare/*
    chown pqpn-sandbox:pqpn-sandbox /etc/pqpn-screenshare/identity.json /etc/pqpn-screenshare/pass.txt
    chmod 0600 /etc/pqpn-screenshare/identity.json /etc/pqpn-screenshare/pass.txt
    restorecon -Rv /etc/pqpn-screenshare /var/lib/pqpn-screenshare /run/pqpn-screenshare /usr/libexec/pqpn-screenshare-host >/dev/null
    systemctl restart pqpn-screenshare.service
    sleep 2
    systemctl is-active pqpn-screenshare.service >/dev/null
    ss_ctx="$(ps -eZ | awk '/pqpn_screenshare_t/ {print $1; exit}')"
    echo "    pqpn-screenshare.service SELinux context: ${ss_ctx}"
    [[ "$ss_ctx" == *":pqpn_screenshare_t:"* ]]
else
    pkill -f "pqpn screenshare host" 2>/dev/null || true
    if [[ "$have_img" == "1" ]]; then
        chown -R root:pqpn-sandbox /etc/pqpn-screenshare
        chmod 0750 /etc/pqpn-screenshare
        chmod 0640 /etc/pqpn-screenshare/*
        su -s /bin/bash pqpn-sandbox -c "cd /var/lib/pqpn-screenshare && XDG_RUNTIME_DIR=/run/pqpn-screenshare HOME=/var/lib/pqpn-screenshare nohup pqpn screenshare host --config /etc/pqpn-screenshare/client.toml --host-config /etc/pqpn-screenshare/host.toml >/var/lib/pqpn-screenshare/host.log 2>&1 &"
    else
        nohup pqpn screenshare host --config /etc/pqpn-screenshare/client.toml --host-config /etc/pqpn-screenshare/host.toml >/root/pqpn-ss-host/host.log 2>&1 &
    fi
    sleep 2
fi
EOF

if [[ "$HAS_FOURTH" == "1" ]]; then
    echo "==> 4b. Starting NATed peer screenshare host (peer-sandbox) on $PEER_HOST (inbound blocked)"
    scp -F "$cfg" "$tmp_work/gw-ca.pem" "$PEER_HOST:/root/pqpn-ss-peer/ca.pem"
    if [[ "$HAVE_SANDBOX_IMG" == "1" ]]; then
        scp -F "$cfg" "$tmp_work/sandbox-rdp.tar" "$PEER_HOST:/var/tmp/sandbox-rdp.tar"
    fi
    ssh_host "$PEER_HOST" bash -s "$gw_ip" "$gw_fqdn" "$GW_PEER" "$SEAL_ID" "$SEAL_NAME" "$viewer_peer" "$HAVE_SANDBOX_IMG" "$SANDBOX_IMAGE" <<'EOF'
set -euo pipefail
gw_ip="$1"; gw_fqdn="$2"; gw_peer="$3"; seal_id="$4"; seal_name="$5"; viewer_peer="$6"
have_img="$7"; sandbox_img="$8"

# Block all inbound TCP from peers (except SSH 22 and established) to prove outbound-only peer hosting.
nft delete table inet pqpn_peer_nat 2>/dev/null || true
nft add table inet pqpn_peer_nat
nft add chain inet pqpn_peer_nat input '{ type filter hook input priority 0; policy accept; }'
nft add rule inet pqpn_peer_nat input iif lo accept
nft add rule inet pqpn_peer_nat input ct state established,related accept
nft add rule inet pqpn_peer_nat input tcp dport 22 accept
nft add rule inet pqpn_peer_nat input tcp dport { 3389, 8444, 13389 } reject

if [[ "$have_img" == "1" ]]; then
    if ! id pqpn-sandbox >/dev/null 2>&1; then
        useradd -r -m -d /var/lib/pqpn-screenshare -s /sbin/nologin pqpn-sandbox
    fi
    if ! grep -q '^pqpn-sandbox:' /etc/subuid 2>/dev/null; then
        usermod --add-subuids 200000-265535 --add-subgids 200000-265535 pqpn-sandbox
    fi
    chmod 0644 /var/tmp/sandbox-rdp.tar
    mkdir -p /var/lib/pqpn-screenshare /run/pqpn-screenshare
    chown pqpn-sandbox:pqpn-sandbox /var/lib/pqpn-screenshare /run/pqpn-screenshare
    chmod 0750 /var/lib/pqpn-screenshare
    chmod 0700 /run/pqpn-screenshare
    su -s /bin/bash pqpn-sandbox -c 'cd /var/lib/pqpn-screenshare && XDG_RUNTIME_DIR=/run/pqpn-screenshare HOME=/var/lib/pqpn-screenshare podman image exists "$1" || (cd /var/lib/pqpn-screenshare && XDG_RUNTIME_DIR=/run/pqpn-screenshare HOME=/var/lib/pqpn-screenshare podman load -i /var/tmp/sandbox-rdp.tar >/dev/null)' -- "$sandbox_img"
    rm -f /var/tmp/sandbox-rdp.tar
fi

mkdir -p /etc/pqpn-screenshare
cp /root/pqpn-ss-peer/ca.pem /etc/pqpn-screenshare/ca.pem
cp /root/pqpn-ss-peer/identity.json /etc/pqpn-screenshare/identity.json
cp /root/pqpn-ss-peer/fleet.json.sealed /etc/pqpn-screenshare/fleet.json.sealed
cp /root/pqpn-ss-peer/pass.txt /etc/pqpn-screenshare/pass.txt

cat > /etc/pqpn-screenshare/client.toml <<TOML
server = "${gw_ip}:8444"
sni = "${gw_fqdn}"
server_peer_id = "${gw_peer}"
identity = "/etc/pqpn-screenshare/identity.json"
ca_cert = "/etc/pqpn-screenshare/ca.pem"
kuipa_passphrase_file = "/etc/pqpn-screenshare/pass.txt"
TOML

if [[ "$have_img" == "1" ]]; then
    cat > /etc/pqpn-screenshare/host.toml <<TOML
max_sessions = 4
allow_peers = ["${viewer_peer}"]
fleet_attest_key = "/etc/pqpn-screenshare/fleet.json.sealed"
fleet_seal_id = "${seal_id}"
runtime_dir = "/run/pqpn-screenshare"

[profiles.desktop]
mode = "container"
backend = "rdp"
persistent = true
image = "${sandbox_img}"
shell = "kiosk"
command = ["weston-terminal"]
network = "none"
memory = "1g"
cpus = "2"
pids_limit = 256
TOML
else
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
        -keyout /etc/pqpn-screenshare/rdp.key -out /etc/pqpn-screenshare/rdp.crt \
        -days 1 -nodes -subj "/CN=peer-sandbox" 2>/dev/null
    rdp_sha="$(openssl x509 -in /etc/pqpn-screenshare/rdp.crt -outform DER | sha256sum | awk '{print $1}')"
    nohup python3 - /etc/pqpn-screenshare/rdp.crt /etc/pqpn-screenshare/rdp.key <<'PY' >/root/pqpn-ss-peer/mock-rdp.log 2>&1 &
import socket, ssl, sys
cert, key = sys.argv[1], sys.argv[2]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 13389))
srv.listen(8)
while True:
    c, _ = srv.accept()
    try:
        cr = c.recv(64)
        if cr[:2] == b"\x03\x00":
            c.sendall(b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x00\x08\x00\x01\x00\x00\x00")
            tls = ctx.wrap_socket(c, server_side=True)
            tls.recv(16)
            tls.close()
    except Exception:
        pass
    finally:
        c.close()
PY
    cat > /etc/pqpn-screenshare/host.toml <<TOML
max_sessions = 4
allow_peers = ["${viewer_peer}"]
fleet_attest_key = "/etc/pqpn-screenshare/fleet.json.sealed"
fleet_seal_id = "${seal_id}"

[profiles.desktop]
mode = "local"
backend = "rdp"
persistent = true
local_target = "127.0.0.1:13389"
rdp_tls_sha256 = "${rdp_sha}"
TOML
fi

if rpm -q pqpn-screenshare-host >/dev/null 2>&1; then
    chown -R root:pqpn-sandbox /etc/pqpn-screenshare
    chmod 0750 /etc/pqpn-screenshare
    chmod 0640 /etc/pqpn-screenshare/*
    chown pqpn-sandbox:pqpn-sandbox /etc/pqpn-screenshare/identity.json /etc/pqpn-screenshare/pass.txt
    chmod 0600 /etc/pqpn-screenshare/identity.json /etc/pqpn-screenshare/pass.txt
    restorecon -Rv /etc/pqpn-screenshare /var/lib/pqpn-screenshare /run/pqpn-screenshare /usr/libexec/pqpn-screenshare-host >/dev/null
    systemctl restart pqpn-screenshare.service
    sleep 2
    systemctl is-active pqpn-screenshare.service >/dev/null
else
    pkill -f "pqpn screenshare host" 2>/dev/null || true
    chown -R root:pqpn-sandbox /etc/pqpn-screenshare 2>/dev/null || true
    chmod 0750 /etc/pqpn-screenshare 2>/dev/null || true
    chmod 0640 /etc/pqpn-screenshare/* 2>/dev/null || true
    su -s /bin/bash pqpn-sandbox -c "cd /var/lib/pqpn-screenshare && XDG_RUNTIME_DIR=/run/pqpn-screenshare HOME=/var/lib/pqpn-screenshare nohup pqpn screenshare host --config /etc/pqpn-screenshare/client.toml --host-config /etc/pqpn-screenshare/host.toml >/var/lib/pqpn-screenshare/host.log 2>&1 &"
    sleep 2
fi
EOF
fi

echo "==> 5. Running isolated viewer validation on $VIEWER_HOST (kuipa fleet seal + E2E RDP + recording + kick)"
scp -F "$cfg" "$tmp_work/gw-ca.pem" "$VIEWER_HOST:/root/pqpn-ss-viewer/ca.pem"
scp -F "$cfg" "$(dirname "$0")/../../screenshare/record-rdp.sh" "$VIEWER_HOST:/root/pqpn-ss-viewer/record-rdp.sh"

WANT_RECORD=0
[[ -n "$RECORD_VIDEO" && "$HAVE_SANDBOX_IMG" == "1" ]] && WANT_RECORD=1
REC_EXT="${RECORD_VIDEO##*.}"
[[ "$REC_EXT" == "webm" || "$REC_EXT" == "mp4" ]] || REC_EXT="mp4"

ssh_host "$VIEWER_HOST" bash -s "$master_ip" "$gw_ip" "$gw_fqdn" "$GW_PEER" "$SEAL_ID" "$FLEET_PEER" "$peer_ip" "$WANT_RECORD" "$REC_EXT" <<'EOF'
set -euo pipefail
master_ip="$1"; gw_ip="$2"; gw_fqdn="$3"; gw_peer="$4"; seal_id="$5"; fleet_peer="$6"
peer_ip="$7"; want_record="$8"; rec_ext="$9"
work=/root/pqpn-ss-viewer
chmod +x "$work/record-rdp.sh"

# Isolate viewer: block direct traffic to master1:443, gateway:13389, and all traffic to peer host.
nft delete table inet pqpn_ss_iso 2>/dev/null || true
nft add table inet pqpn_ss_iso
nft add chain inet pqpn_ss_iso output '{ type filter hook output priority 0; policy accept; }'
nft add rule inet pqpn_ss_iso output ip daddr "$master_ip" tcp dport 443 reject
nft add rule inet pqpn_ss_iso output ip daddr "$gw_ip" tcp dport 13389 reject
if [[ -n "$peer_ip" ]]; then
    nft add rule inet pqpn_ss_iso output ip daddr "$peer_ip" reject
fi
trap 'nft delete table inet pqpn_ss_iso 2>/dev/null || true' EXIT

cat > "$work/client.toml" <<TOML
server = "${gw_ip}:8444"
sni = "${gw_fqdn}"
server_peer_id = "${gw_peer}"
identity = "${work}/identity.json"
ca_cert = "${work}/ca.pem"
screenshare_host_trust = "kuipa-seal"
TOML

pqpn screenshare trust add-seal --name corp-hosts --seal-id "$seal_id" --pubkey "$fleet_peer"

# Wait up to 15s for host(s) to finish registering
for _ in $(seq 1 30); do
    out="$(pqpn screenshare list --config "$work/client.toml")"
    if grep -q "gw-sandbox" <<<"$out" && [[ -z "$peer_ip" || "$out" == *"peer-sandbox"* ]]; then
        break
    fi
    sleep 0.5
done
pqpn screenshare list --config "$work/client.toml"
pqpn screenshare list --config "$work/client.toml" | grep -q "gw-sandbox"
if [[ -n "$peer_ip" ]]; then
    pqpn screenshare list --config "$work/client.toml" | grep -q "peer-sandbox"
fi

verify_and_record() {
    local target_host="$1"
    local listen_port="$2"
    local rec_file="$3"
    local demo_banner="$4"
    local log="$work/viewer-${target_host}.log"
    rm -f "$log"

    pqpn screenshare connect "$target_host" \
        --config "$work/client.toml" \
        --session-profile desktop \
        --viewer none \
        --listen "127.0.0.1:${listen_port}" >"$log" 2>&1 &
    local vpid=$!

    for _ in $(seq 1 100); do
        grep -q "RDP bridge listening at" "$log" 2>/dev/null && break
        kill -0 "$vpid" 2>/dev/null || break
        sleep 0.2
    done
    cat "$log"
    local want_sha sid
    want_sha="$(awk '/RDP TLS cert SHA-256:/ {print $5; exit}' "$log")"
    sid="$(awk '/E2E session / {print $3; exit}' "$log")"
    [[ -n "$want_sha" && -n "$sid" ]] || { echo "ERROR: failed to start session on $target_host" >&2; kill "$vpid" 2>/dev/null || true; return 1; }

    # Test single-viewer lock while the first viewer holds the active splice
    # (must fail cleanly without --takeover).
    if timeout 15 pqpn screenshare attach "$sid" --config "$work/client.toml" --viewer none --listen 127.0.0.1:23399 >/dev/null 2>&1; then
        echo "ERROR: expected second viewer without --takeover to be rejected" >&2
        kill "$vpid" 2>/dev/null || true
        return 1
    fi
    echo "    Single-viewer lock verified on $target_host (second viewer rejected)"

    if [[ "$want_record" == "1" && -n "$rec_file" ]]; then
        echo "    Recording graphical RDP session on $target_host -> $rec_file"
        RDP_HOST=127.0.0.1 \
        RDP_PORT="$listen_port" \
        RDP_CERT_SHA256="$want_sha" \
        RECORD_OUT="$rec_file" \
        RECORD_SECS=14 \
        DEMO_BANNER="$demo_banner" \
            "$work/record-rdp.sh"
    else
        python3 - "$listen_port" "$want_sha" "$target_host" <<'PY'
import hashlib, socket, ssl, struct, sys

def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError("EOF while reading X.224 response")
        buf.extend(chunk)
    return bytes(buf)

port, want_sha, host = int(sys.argv[1]), sys.argv[2], sys.argv[3]
s = socket.create_connection(("127.0.0.1", port), timeout=10.0)
s.sendall(b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x01\x00\x00\x00")
hdr = recv_exact(s, 4)
total = struct.unpack("!H", hdr[2:4])[0]
body = recv_exact(s, total - 4)
assert body[1] == 0xD0
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
tls = ctx.wrap_socket(s, server_hostname=host)
got_sha = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
assert got_sha == want_sha, f"mismatch {got_sha} != {want_sha}"
print(f"    VM E2E RDP + shared kuipa fleet seal verified ({host}):", tls.version(), tls.cipher()[0])
tls.close()
PY
    fi

    # Admin kick tears down session and removes container immediately
    pqpn manage --config "$work/client.toml" screenshare kick "$sid"
    kill "$vpid" 2>/dev/null || true
    wait "$vpid" 2>/dev/null || true
}

verify_and_record gw-sandbox 23389 "$work/gw-demo.${rec_ext}" "gateway-hosted sandbox on client1"
if [[ -n "$peer_ip" ]]; then
    verify_and_record peer-sandbox 23390 "$work/peer-demo.${rec_ext}" "NATed peer sandbox on client2 via client1 splice"
fi
EOF

if [[ "$WANT_RECORD" == "1" ]]; then
    mkdir -p "$(dirname "$RECORD_VIDEO")"
    scp -F "$cfg" "$VIEWER_HOST:/root/pqpn-ss-viewer/gw-demo.${REC_EXT}" "$RECORD_VIDEO"
    echo "    Saved gateway-hosted multi-VM video: $RECORD_VIDEO ($(stat -c%s "$RECORD_VIDEO") bytes)"
    if [[ "$HAS_FOURTH" == "1" ]]; then
        peer_video="${RECORD_VIDEO%.*}-peer.${REC_EXT}"
        scp -F "$cfg" "$VIEWER_HOST:/root/pqpn-ss-viewer/peer-demo.${REC_EXT}" "$peer_video"
        echo "    Saved peer-hosted multi-VM video:    $peer_video ($(stat -c%s "$peer_video") bytes)"
    fi
fi

echo "==> 6. Checking for SELinux AVC denials across all VMs"
avc_fail=0
for h in "${ALL_HOSTS[@]}"; do
    avcs="$(ssh_host "$h" "ausearch -m avc,user_avc -ts $test_start </dev/null 2>/dev/null | grep -E 'pqpn_t|pqpn_nm_t|pqpn_exec_t|pqpn_nm_exec_t|pqpn_screenshare' || true")"
    if [[ -n "$avcs" ]]; then
        echo "ERROR: SELinux AVC denials on $h:" >&2
        echo "$avcs" >&2
        avc_fail=1
    else
        echo "    $h: 0 pqpn AVC denials"
    fi
done
[[ "$avc_fail" -eq 0 ]] || exit 1
echo "==> PASS: pqpn screenshare end-to-end validated on ci-freeipa QEMU VMs under SELinux Enforcing!"
