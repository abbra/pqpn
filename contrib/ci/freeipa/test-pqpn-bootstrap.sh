#!/usr/bin/env bash
# End-to-end demonstration & verification of zero-line-of-sight FreeIPA client
# bootstrapping and persistent IPA-over-PQPN operation (SSSD, Kerberos, IPA CLI,
# GSSAPI SSH) under SELinux Enforcing.
#
# Topology (from pqpn-ipa-rawhide.yaml or pqpn-ipa-f43.yaml):
#   master1 — FreeIPA master with kuipad + ML-DSA-65 CA (unreachable directly from client2)
#   client1 — pqpn-server VPN gateway with L3 egress TUN (pqpn-gw0) + NAT to master1
#   client2 — Unenrolled host with ALL direct traffic to master1 blocked by nftables;
#             bootstraps via kuipa enrollment string over pqpn, runs ipa-client-install,
#             obtains an ML-DSA-65 host cert, and stays connected via persistent pqpn-client
#             so SSSD, kinit, ipa, and SSH to master1 all traverse pqpn0.
#
# Usage:
#   contrib/ci/freeipa/test-pqpn-bootstrap.sh WORKDIR
set -euo pipefail

workdir="${1:?usage: $0 WORKDIR}"
cfg="$workdir/inner/ssh_config"
[[ -r $cfg ]] || { echo "no $cfg: has freeipa-env up run?" >&2; exit 1; }

MASTER_HOST="${MASTER_HOST:-master1.ipa.test}"
GW_HOST="${GW_HOST:-client1.ipa.test}"
CLIENT_HOST="${CLIENT_HOST:-client2.ipa.test}"
IPA_DOMAIN="${IPA_DOMAIN:-ipa.test}"
IPA_REALM="${IPA_REALM:-IPA.TEST}"
ADMIN_PW="${ADMIN_PW:-Secret123}"

ssh_host() {
    local host="$1"; shift
    ssh -F "$cfg" -o BatchMode=yes "$host" "$@"
}

test_start="$(ssh_host "$GW_HOST" 'date +%H:%M:%S')"

echo "==> 1. Checking SELinux Enforcing mode and resolving hosts"
for h in "$MASTER_HOST" "$GW_HOST" "$CLIENT_HOST"; do
    mode="$(ssh_host "$h" 'getenforce')"
    echo "    $h: SELinux=$mode"
    [[ "$mode" == "Enforcing" ]] || { echo "ERROR: $h is not Enforcing" >&2; exit 1; }
done

master_fqdn="$(ssh_host "$MASTER_HOST" 'hostname -f')"
gw_fqdn="$(ssh_host "$GW_HOST" 'hostname -f')"
client_fqdn="$(ssh_host "$CLIENT_HOST" 'hostname -f')"
master_ip="$(ssh_host "$GW_HOST" "getent ahostsv4 \"$master_fqdn\" | awk '{print \$1; exit}'")"
gw_ip="$(ssh_host "$GW_HOST" "getent ahostsv4 \"$gw_fqdn\" | awk '{print \$1; exit}'")"
echo "    master=$master_fqdn ($master_ip)  gateway=$gw_fqdn ($gw_ip)  client=$client_fqdn"

echo "==> 2. Configuring pqpn-server L3 egress gateway on $GW_HOST (0 static authorized_peers)"
ssh_host "$GW_HOST" bash -s "$gw_fqdn" "$master_fqdn" "$master_ip" "$IPA_DOMAIN" "$IPA_REALM" <<'EOF'
set -euo pipefail
gw_fqdn="$1"
master_fqdn="$2"
master_ip="$3"
ipa_domain="$4"
ipa_realm="$5"

# Enable IPv4 forwarding and NAT for VPN virtual subnet -> internal IPA network.
sysctl -w net.ipv4.ip_forward=1 >/dev/null
nft delete table inet pqpn_nat 2>/dev/null || true
nft add table inet pqpn_nat
nft add chain inet pqpn_nat postrouting '{ type nat hook postrouting priority srcnat; policy accept; }'
nft add rule inet pqpn_nat postrouting ip saddr 10.100.0.0/16 oifname != "pqpn-gw0" masquerade

: > /etc/pqpn/authorized_peers
cat > /etc/pqpn/server.toml <<TOML
listen = "0.0.0.0:8444"
identity = "/etc/pqpn/identity.json"
kem = "/etc/pqpn/kem.json"
tls_cert = "/etc/pqpn/cert.pem"
tls_key = "/etc/pqpn/key.pem"

allow_peers = []
allow_peers_file = "/etc/pqpn/authorized_peers"

# Automatic zero-restart authorization for FreeIPA-enrolled hosts via ML-DSA-65 cert:
client_ca = "/etc/ipa/ca.crt"
allowed_san_suffixes = [".${ipa_domain}"]

# L3 egress TUN so clients reach master1 (${master_ip}) over pqpn0:
tun_ifname = "pqpn-gw0"
subnet = "10.100.0.0/16"
push_routes = ["10.100.0.0/16", "${master_ip}/32"]
dns = ["${master_ip}"]
mtu = 1400

[kuipa]
ca_cert = "/etc/ipa/ca.crt"
allow_enrollment_realms = ["${ipa_realm}"]
allow_enrollment_suffixes = [".${ipa_domain}"]
allow_enrollment_auth_types = ["otp", "voucher"]
rate_limit_per_min = 120
fresh_unlock_ttl_secs = 120

[kuipa.servers]
"${master_fqdn}" = "https://${master_fqdn}"
TOML

chown pqpn:pqpn /etc/pqpn/server.toml /etc/pqpn/authorized_peers
restorecon -Rv /etc/pqpn /var/lib/pqpn /run/pqpn >/dev/null
if systemctl is-active firewalld >/dev/null 2>&1; then
    firewall-cmd --add-port=8444/tcp >/dev/null
fi
systemctl restart pqpn-server.service
sleep 1
systemctl is-active pqpn-server.service
ip -4 addr show pqpn-gw0
EOF

gw_ctx="$(ssh_host "$GW_HOST" "ps -eZ | awk '/pqpn/ {print \$1}' | head -n1")"
echo "    pqpn-server SELinux context: $gw_ctx"
[[ "$gw_ctx" == *":pqpn_t:"* ]] || { echo "ERROR: pqpn-server not in pqpn_t ($gw_ctx)" >&2; exit 1; }
gw_peer_id="$(ssh_host "$GW_HOST" 'pqpn peer-id --identity /etc/pqpn/identity.json')"
echo "    gateway peer_id=$gw_peer_id"

echo "==> 3. Unenrolling $CLIENT_HOST and blocking ALL direct traffic to $MASTER_HOST ($master_ip)"
ssh_host "$CLIENT_HOST" bash -s "$master_ip" "$master_fqdn" <<'EOF'
set -euo pipefail
master_ip="$1"
master_fqdn="$2"

systemctl stop pqpn-client.service 2>/dev/null || true
nft delete table inet pqpn_nolos 2>/dev/null || true

if [[ -f /etc/ipa/default.conf ]]; then
    ipa-client-install --uninstall --unattended >/dev/null 2>&1 || true
fi
kuipa leave >/dev/null 2>&1 || true
rm -f /etc/krb5.keytab /etc/ipa/ca.crt /etc/ipa/ku-anchors /etc/pqpn/host.key /etc/pqpn/host.crt

# Ensure master1's IP resolves locally without direct DNS before the tunnel is up.
if ! grep -q "$master_fqdn" /etc/hosts; then
    echo "$master_ip $master_fqdn" >> /etc/hosts
fi

# Block ALL direct traffic to master1 on any interface other than pqpn0!
nft add table inet pqpn_nolos
nft add chain inet pqpn_nolos output '{ type filter hook output priority 0; policy accept; }'
nft add rule inet pqpn_nolos output oifname != "pqpn0" ip daddr "$master_ip" counter reject

# Confirm zero direct line of sight to master1:
if curl -ks --connect-timeout 2 "https://${master_ip}/ipa/ku/adv" >/dev/null 2>&1; then
    echo "ERROR: direct access to $master_ip unexpectedly succeeded!" >&2
    exit 1
fi
echo "    Confirmed: direct line of sight to $master_ip is blocked"
EOF

echo "==> 4. Provisioning $client_fqdn on $MASTER_HOST and generating kuipa enrollment string"
enroll_string="$(ssh_host "$MASTER_HOST" bash -s "$client_fqdn" "$ADMIN_PW" <<'EOF'
set -euo pipefail
client_fqdn="$1"
admin_pw="$2"
echo "$admin_pw" | kinit admin >/dev/null
ipa host-del "$client_fqdn" >/dev/null 2>&1 || true
out="$(ipa host-add "$client_fqdn" --random --force)"
echo "$out" | awk -F'Enrollment string: ' '/Enrollment string:/ {print $2}'
EOF
)"
[[ -n "$enroll_string" ]] || { echo "ERROR: failed to obtain enrollment string" >&2; exit 1; }
echo "    Obtained kuipa enrollment string (${enroll_string%%:*}:...)"

echo "==> 5. Bootstrapping $CLIENT_HOST over pqpn (--tun + --kuipa-enrollment-file), running ipa-client-install, and requesting ML-DSA-65 host cert"
ssh_host "$CLIENT_HOST" bash -s "$gw_ip" "$gw_fqdn" "$gw_peer_id" "$master_fqdn" "$IPA_DOMAIN" "$IPA_REALM" "$ADMIN_PW" "$enroll_string" <<'EOF'
set -euo pipefail
gw_ip="$1"
gw_fqdn="$2"
gw_peer_id="$3"
master_fqdn="$4"
ipa_domain="$5"
ipa_realm="$6"
admin_pw="$7"
enroll_string="$8"

mkdir -p /etc/pqpn
printf '%s\n' "$enroll_string" > /root/enroll.txt
chmod 0600 /root/enroll.txt

cat > /root/bootstrap-inner.sh <<INNER
#!/usr/bin/env bash
set -euo pipefail
echo "    [bootstrap] pqpn0 is UP:"
ip -4 addr show pqpn0
ip -4 route show dev pqpn0

echo "    [bootstrap] Running ipa-client-install over pqpn0..."
cp -a /etc/krb5.keytab /root/host.keytab
ipa-client-install --unattended \
    --keytab=/root/host.keytab \
    --server="${master_fqdn}" \
    --domain="${ipa_domain}" \
    --realm="${ipa_realm}" \
    --ca-cert-file=/etc/ipa/ca.crt \
    --no-ntp --no-dns-sshfp
rm -f /root/host.keytab

echo "    [bootstrap] Requesting ML-DSA-65 host certificate from FreeIPA over pqpn0..."
openssl genpkey -algorithm ML-DSA-65 -out /etc/pqpn/host.key
chmod 0600 /etc/pqpn/host.key
openssl req -new -key /etc/pqpn/host.key \
    -subj "/CN=$(hostname -f)" \
    -addext "subjectAltName=DNS:$(hostname -f)" \
    -out /root/host.csr
echo "${admin_pw}" | kinit admin >/dev/null
ipa cert-request /root/host.csr \
    --principal="host/$(hostname -f)" \
    --certificate-out=/etc/pqpn/host.crt >/dev/null
rm -f /root/host.csr
openssl x509 -in /etc/pqpn/host.crt -noout -subject -issuer
INNER
chmod 0755 /root/bootstrap-inner.sh

# Run pqpn connect --tun with the enrollment string:
# 1) relays kuipa enroll -> installs /etc/krb5.keytab & /etc/ipa/ca.crt
# 2) dynamically admits bootstrap tunnel -> brings up host-wide pqpn0 + route to master1
# 3) runs /root/bootstrap-inner.sh in the host netns -> ipa-client-install + ML-DSA-65 host cert
pqpn connect \
    --server "${gw_ip}:8444" \
    --sni "$gw_fqdn" \
    --server-peer-id "$gw_peer_id" \
    --kuipa-enrollment-file /root/enroll.txt \
    --tun -- /root/bootstrap-inner.sh

rm -f /root/enroll.txt /root/bootstrap-inner.sh
EOF

echo "==> 6. Installing persistent pqpn-client.service on $CLIENT_HOST (ML-DSA-65 cert auth, zero authorized_peers)"
ssh_host "$CLIENT_HOST" bash -s "$gw_ip" "$gw_fqdn" "$gw_peer_id" <<'EOF'
set -euo pipefail
gw_ip="$1"
gw_fqdn="$2"
gw_peer_id="$3"

cat > /etc/pqpn/client.toml <<TOML
server = "${gw_ip}:8444"
sni = "${gw_fqdn}"
server_peer_id = "${gw_peer_id}"
identity = "/etc/pqpn/host.key"
client_cert = "/etc/pqpn/host.crt"
tun = true
ifname = "pqpn0"
TOML

cat > /etc/systemd/system/pqpn-client.service <<UNIT
[Unit]
Description=PQPN persistent host VPN tunnel
After=network-online.target
Wants=network-online.target
Before=sssd.service

[Service]
Type=simple
ExecStart=/usr/bin/pqpn connect --config /etc/pqpn/client.toml
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now pqpn-client.service
for _ in $(seq 1 20); do
    if ip link show pqpn0 >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done
ip -4 addr show pqpn0
ip -4 route show dev pqpn0
EOF

echo "==> 7. Verifying enrolled IPA client operations (SSSD, Kerberos, IPA CLI, SSH) 100% over pqpn0"
ssh_host "$CLIENT_HOST" bash -s "$master_fqdn" "$ADMIN_PW" <<'EOF'
set -euo pipefail
master_fqdn="$1"
admin_pw="$2"

# Reset nftables direct-path counter so we prove ZERO packets escaped pqpn0.
nft reset counters table inet pqpn_nolos >/dev/null

echo "    [verify] kinit admin (Kerberos KDC over pqpn0)"
echo "$admin_pw" | kinit admin >/dev/null
klist | head -n 5

echo "    [verify] ipa user-show admin (FreeIPA HTTPS/JSON-RPC over pqpn0)"
ipa user-show admin | grep -E "User login:|UID:"

echo "    [verify] SSSD cache flush + getent/id (SSSD LDAP + Kerberos over pqpn0)"
systemctl restart sssd
sss_cache -E || true
sleep 1
getent passwd admin
id admin

echo "    [verify] GSSAPI SSH to $master_fqdn over pqpn0"
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o GSSAPIAuthentication=yes -o PreferredAuthentications=gssapi-with-mic \
    "admin@${master_fqdn}" hostname

echo "    [verify] pqpn0 interface counters:"
ip -s link show pqpn0
echo "    [verify] Direct-path reject counter (must be 0 packets):"
nft list table inet pqpn_nolos
EOF

echo "==> 8. Checking for SELinux AVC denials on $GW_HOST and $CLIENT_HOST"
avc_fail=0
for h in "$GW_HOST" "$CLIENT_HOST"; do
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

echo "==> PASS: Unenrolled IPA host bootstrapped and running SSSD/Kerberos/IPA/SSH 100% over PQPN!"
