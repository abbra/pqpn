#!/usr/bin/env bash
# End-to-end verification of pqpn-server + kuipa seal relay + SELinux enforcing
# against a live ci-freeipa environment provisioned from pqpn-ipa.yaml.
#
# Topology expected (from pqpn-ipa.yaml):
#   master1 — FreeIPA master with kuipad active (https://master1.ipa.test)
#   client1 — IPA-enrolled host acting as the pqpn-server VPN gateway
#   client2 — Roaming client whose pqpn identity.json is sealed with kuipa
#
# Usage:
#   contrib/ci/freeipa/test-pqpn-kuipa.sh WORKDIR
set -euo pipefail

workdir="${1:?usage: $0 WORKDIR}"
cfg="$workdir/inner/ssh_config"
[[ -r $cfg ]] || { echo "no $cfg: has freeipa-env up run?" >&2; exit 1; }

MASTER_HOST="${MASTER_HOST:-master1.ipa.test}"
GW_HOST="${GW_HOST:-client1.ipa.test}"
CLIENT_HOST="${CLIENT_HOST:-client2.ipa.test}"

ssh_host() {
    local host="$1"; shift
    ssh -F "$cfg" -o BatchMode=yes "$host" "$@"
}

# Record the VM wall-clock start time so ausearch only inspects this run.
test_start="$(ssh_host "$GW_HOST" 'date +%H:%M:%S')"

echo "==> 1. Verifying SELinux enforcing mode and kuipad on $MASTER_HOST"
for h in "$MASTER_HOST" "$GW_HOST" "$CLIENT_HOST"; do
    mode="$(ssh_host "$h" 'getenforce')"
    echo "    $h: SELinux=$mode"
    [[ "$mode" == "Enforcing" ]] || { echo "ERROR: $h is not in Enforcing mode" >&2; exit 1; }
done
ssh_host "$MASTER_HOST" 'systemctl is-active kuipad.socket kuipad.service >/dev/null || systemctl is-active kuipad.socket >/dev/null'
master_fqdn="$(ssh_host "$MASTER_HOST" 'hostname -f')"
gw_fqdn="$(ssh_host "$GW_HOST" 'hostname -f')"
gw_ip="$(ssh_host "$GW_HOST" "getent ahostsv4 \"$gw_fqdn\" | awk '{print \$1; exit}'")"
master_ip="$(ssh_host "$MASTER_HOST" "getent ahostsv4 \"$master_fqdn\" | awk '{print \$1; exit}'")"
echo "    master=$master_fqdn ($master_ip)  gateway=$gw_fqdn ($gw_ip)"

echo "==> 2. Bootstrapping pqpn-server on $GW_HOST with [kuipa] relay -> https://$master_fqdn"
ssh_host "$GW_HOST" bash -s "$gw_fqdn" "$master_fqdn" <<'EOF'
set -euo pipefail
gw_fqdn="$1"
master_fqdn="$2"

rm -rf /etc/pqpn/*
pqpn init server --dir /etc/pqpn --hostname "$gw_fqdn" --listen 0.0.0.0:8444 --force

cat >> /etc/pqpn/server.toml <<TOML

[kuipa]
ca_cert = "/etc/ipa/ca.crt"
require_fresh_unlock = true
rate_limit_per_min = 60
fresh_unlock_ttl_secs = 120

[kuipa.servers]
"${master_fqdn}" = "https://${master_fqdn}"
TOML

chown pqpn:pqpn /etc/pqpn/identity.json /etc/pqpn/kem.json /etc/pqpn/key.pem
chmod 0600 /etc/pqpn/identity.json /etc/pqpn/kem.json /etc/pqpn/key.pem
chgrp pqpn /etc/pqpn /etc/pqpn/server.toml /etc/pqpn/cert.pem /etc/pqpn/authorized_peers
chmod 0750 /etc/pqpn
restorecon -Rv /etc/pqpn /var/lib/pqpn /run/pqpn /usr/libexec/pqpn-server

# Open firewall port if firewalld is active
if systemctl is-active firewalld >/dev/null 2>&1; then
    firewall-cmd --add-port=8444/tcp >/dev/null
fi

systemctl restart pqpn-server.service
sleep 1
systemctl is-active pqpn-server.service
EOF

gw_ctx="$(ssh_host "$GW_HOST" "ps -eZ | awk '/pqpn/ {print \$1}' | head -n1")"
echo "    pqpn-server SELinux context: $gw_ctx"
[[ "$gw_ctx" == *":pqpn_t:"* ]] || { echo "ERROR: pqpn-server not running in pqpn_t ($gw_ctx)" >&2; exit 1; }

gw_peer_id="$(ssh_host "$GW_HOST" 'pqpn peer-id --identity /etc/pqpn/identity.json')"
echo "    gateway peer_id=$gw_peer_id"

echo "==> 3. Creating client identity on $CLIENT_HOST and sealing it with kuipa against $master_fqdn"
client_peer_id="$(ssh_host "$CLIENT_HOST" bash -s "$master_fqdn" <<'EOF'
set -euo pipefail
master_fqdn="$1"
work=/root/pqpn-kuipa-test
rm -rf "$work"
mkdir -p "$work"
pqpn keygen --dir "$work" >/dev/null
peer_id="$(pqpn peer-id --identity "$work/identity.json")"

# Create a passphrase-protected kuipa seal bound to the FreeIPA realm.
echo Secret123 | kinit admin >/dev/null
printf 'pqpn-ci-test-passphrase\n' > "$work/pass.txt"
chmod 0600 "$work/pass.txt"
seal_name="pqpn-vpn-$$"
kuipa seal create --require device "$seal_name" >/dev/null
kuipa seal device add --passphrase-file "$work/pass.txt" "$seal_name" >/dev/null
kuipa seal file --out "$work/identity.json.sealed" "$seal_name" "$work/identity.json" >/dev/null
rm -f "$work/identity.json"
echo "$peer_id"
EOF
)"
echo "    client2 peer_id=$client_peer_id"

echo "==> 4. Authorizing $CLIENT_HOST on $GW_HOST and restarting pqpn-server"
ssh_host "$GW_HOST" bash -s "$client_peer_id" <<'EOF'
set -euo pipefail
pqpn authorize "$1" --name client2 --principal admin@IPA.TEST --config /etc/pqpn/server.toml
chgrp pqpn /etc/pqpn/authorized_peers
chmod 0640 /etc/pqpn/authorized_peers
restorecon -v /etc/pqpn/authorized_peers >/dev/null
systemctl restart pqpn-server.service
EOF

echo "==> 5. Blocking direct $CLIENT_HOST -> $MASTER_HOST:443 and connecting via pqpn gateway relay"
ssh_host "$CLIENT_HOST" bash -s "$master_ip" "$gw_ip" "$gw_fqdn" "$gw_peer_id" <<'EOF'
set -euo pipefail
master_ip="$1"
gw_ip="$2"
gw_fqdn="$3"
gw_peer_id="$4"
work=/root/pqpn-kuipa-test

# Simulate roaming client with no direct path to FreeIPA/kuipad:
nft add table inet pqpn_roam_test
nft add chain inet pqpn_roam_test output '{ type filter hook output priority 0; policy accept; }'
nft add rule inet pqpn_roam_test output ip daddr "$master_ip" tcp dport 443 reject
trap 'nft delete table inet pqpn_roam_test 2>/dev/null || true' EXIT

# Prove direct kuipa unlock fails while roaming:
if kuipa seal open --out /dev/null --passphrase-file "$work/pass.txt" "$work/identity.json.sealed" >/dev/null 2>&1; then
    echo "ERROR: direct kuipa seal open unexpectedly succeeded while master1:443 was blocked" >&2
    exit 1
fi

# Now unlock through client1's pre-auth relay and verify L3 tunnel inside --netns!
pqpn connect \
    --server "${gw_ip}:8444" \
    --sni "$gw_fqdn" \
    --server-peer-id "$gw_peer_id" \
    --identity "$work/identity.json.sealed" \
    --kuipa-passphrase-file "$work/pass.txt" \
    --netns -- sh -c 'ip -4 addr show pqpn0 && ip -4 route show'
EOF

echo "==> 6. Checking for SELinux AVC denials across all VMs"
avc_fail=0
for h in "$MASTER_HOST" "$GW_HOST" "$CLIENT_HOST"; do
    avcs="$(ssh_host "$h" "ausearch -m avc,user_avc -ts $test_start </dev/null 2>/dev/null | grep -E 'pqpn_t|pqpn_nm_t|pqpn_exec_t|pqpn_nm_exec_t' || true")"
    if [[ -n "$avcs" ]]; then
        echo "ERROR: SELinux AVC denials on $h:" >&2
        echo "$avcs" >&2
        avc_fail=1
    else
        echo "    $h: 0 pqpn AVC denials"
    fi
done

[[ "$avc_fail" -eq 0 ]] || exit 1
echo "==> PASS: pqpn + kuipa seal relay verified under SELinux enforcing!"
