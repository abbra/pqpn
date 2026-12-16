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

ssh_host() {
    local host="$1"; shift
    ssh -F "$cfg" -o BatchMode=yes "$host" "$@"
}

echo "==> 1. Verifying SELinux enforcing mode and kuipad on master1"
for h in master1 client1 client2; do
    mode="$(ssh_host "$h" 'getenforce')"
    echo "    $h: SELinux=$mode"
    [[ "$mode" == "Enforcing" ]] || { echo "ERROR: $h is not in Enforcing mode" >&2; exit 1; }
done
ssh_host master1 'systemctl is-active kuipad.socket kuipad.service >/dev/null || systemctl is-active kuipad.socket >/dev/null'
master_fqdn="$(ssh_host master1 'hostname -f')"
gw_fqdn="$(ssh_host client1 'hostname -f')"
gw_ip="$(ssh_host client1 "hostname -I | awk '{print \$1}'")"
master_ip="$(ssh_host master1 "hostname -I | awk '{print \$1}'")"
echo "    master=$master_fqdn ($master_ip)  gateway=$gw_fqdn ($gw_ip)"

echo "==> 2. Bootstrapping pqpn-server on client1 with [kuipa] relay -> https://$master_fqdn"
ssh_host client1 bash -s "$gw_fqdn" "$master_fqdn" <<'EOF'
set -euo pipefail
gw_fqdn="$1"
master_fqdn="$2"

rm -rf /etc/pqpn/*
pqpn init server --dir /etc/pqpn --hostname "$gw_fqdn" --listen 0.0.0.0:8443 --force

cat >> /etc/pqpn/server.toml <<TOML

[kuipa]
ca_cert = "/etc/ipa/ca.crt"
require_fresh_unlock = true
rate_limit_per_min = 60
fresh_unlock_ttl_secs = 120

[kuipa.servers]
"${master_fqdn}" = "https://${master_fqdn}"
TOML

chgrp -R pqpn /etc/pqpn
chmod 0750 /etc/pqpn
chmod 0640 /etc/pqpn/server.toml /etc/pqpn/identity.json /etc/pqpn/kem.json /etc/pqpn/tls.key
restorecon -Rv /etc/pqpn /var/lib/pqpn /run/pqpn /usr/libexec/pqpn-server

# Open firewall port if firewalld is active
if systemctl is-active firewalld >/dev/null 2>&1; then
    firewall-cmd --add-port=8443/tcp >/dev/null
fi

systemctl restart pqpn-server.service
sleep 1
systemctl is-active pqpn-server.service
EOF

gw_ctx="$(ssh_host client1 "ps -eZ | awk '/pqpn/ {print \$1}' | head -n1")"
echo "    pqpn-server SELinux context: $gw_ctx"
[[ "$gw_ctx" == *":pqpn_t:"* ]] || { echo "ERROR: pqpn-server not running in pqpn_t ($gw_ctx)" >&2; exit 1; }

gw_peer_id="$(ssh_host client1 'pqpn peer-id --identity /etc/pqpn/identity.json')"
echo "    gateway peer_id=$gw_peer_id"

echo "==> 3. Creating client identity on client2 and sealing it with kuipa against $master_fqdn"
client_peer_id="$(ssh_host client2 bash -s "$master_fqdn" <<'EOF'
set -euo pipefail
master_fqdn="$1"
work=/root/pqpn-kuipa-test
rm -rf "$work"
mkdir -p "$work"
pqpn keygen --dir "$work" >/dev/null
peer_id="$(pqpn peer-id --identity "$work/identity.json")"

# Create a passphrase-protected kuipa seal bound to the FreeIPA realm.
printf 'pqpn-ci-test-passphrase\n' > "$work/pass.txt"
chmod 0600 "$work/pass.txt"
kuipa seal file \
    --server "https://${master_fqdn}" \
    --ca-cert /etc/ipa/ca.crt \
    --passphrase-file "$work/pass.txt" \
    "$work/identity.json" \
    "$work/identity.json.sealed" >/dev/null
rm -f "$work/identity.json"
echo "$peer_id"
EOF
)"
echo "    client2 peer_id=$client_peer_id"

echo "==> 4. Authorizing client2 on client1 and restarting pqpn-server"
ssh_host client1 bash -s "$client_peer_id" <<'EOF'
set -euo pipefail
pqpn authorize "$1" --name client2 --config /etc/pqpn/server.toml
chgrp pqpn /etc/pqpn/authorized_peers
chmod 0640 /etc/pqpn/authorized_peers
restorecon -v /etc/pqpn/authorized_peers >/dev/null
systemctl restart pqpn-server.service
EOF

echo "==> 5. Blocking direct client2 -> master1:443 and connecting via pqpn gateway relay"
ssh_host client2 bash -s "$master_ip" "$gw_ip" "$gw_fqdn" "$gw_peer_id" <<'EOF'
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
if kuipa seal open --passphrase-file "$work/pass.txt" "$work/identity.json.sealed" >/dev/null 2>&1; then
    echo "ERROR: direct kuipa seal open unexpectedly succeeded while master1:443 was blocked" >&2
    exit 1
fi

# Now unlock through client1's pre-auth relay and verify L3 tunnel inside --netns!
pqpn connect \
    --server "${gw_ip}:8443" \
    --sni "$gw_fqdn" \
    --server-peer-id "$gw_peer_id" \
    --identity "$work/identity.json.sealed" \
    --kuipa-passphrase-file "$work/pass.txt" \
    --netns -- sh -c 'ip -4 addr show pqpn0 && ip -4 route show'
EOF

echo "==> 6. Checking for SELinux AVC denials across all VMs"
avc_fail=0
for h in master1 client1 client2; do
    avcs="$(ssh_host "$h" 'ausearch -m avc,user_avc -ts recent 2>/dev/null | grep -E "pqpn_t|pqpn_nm_t|pqpn_exec_t|pqpn_nm_exec_t" || true')"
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
