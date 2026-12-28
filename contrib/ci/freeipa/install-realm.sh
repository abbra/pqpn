#!/usr/bin/env bash
# Deploy a FreeIPA realm with ML-DSA-65 CA + kuipad on master1 and enroll
# client1 (pqpn gateway) and client2 (roaming client) on a ci-freeipa VM set.
#
#   contrib/ci/freeipa/install-realm.sh WORKDIR
set -euo pipefail

workdir="${1:?usage: $0 WORKDIR}"
cfg="$workdir/inner/ssh_config"
[[ -r $cfg ]] || { echo "no $cfg: has freeipa-env up run?" >&2; exit 1; }

MASTER_HOST="${MASTER_HOST:-master1.ipa.test}"
GW_HOST="${GW_HOST:-client1.ipa.test}"
CLIENT_HOST="${CLIENT_HOST:-client2.ipa.test}"
IPA_PASSWORD="${IPA_PASSWORD:-Secret123}"

ssh_host() {
    local host="$1"; shift
    ssh -F "$cfg" -o BatchMode=yes "$host" "$@"
}

echo "==> Installing FreeIPA server (ML-DSA-65 CA + kuipad) on $MASTER_HOST"
ssh_host "$MASTER_HOST" bash -s "$IPA_PASSWORD" <<'EOF'
set -euo pipefail
pw="$1"
if [ -f /etc/ipa/default.conf ]; then
    echo "    FreeIPA server already installed"
else
    ipa-server-install --unattended \
        --realm=IPA.TEST \
        --domain=ipa.test \
        --ds-password="$pw" \
        --admin-password="$pw" \
        --setup-dns \
        --no-forwarders \
        --auto-reverse \
        --no-ntp \
        --ca-key-type=mldsa:65 \
        --ca-signing-algorithm=ML-DSA-65 \
        --key-type-size=mldsa:65
fi
systemctl is-active kuipad.socket kuipad.service >/dev/null || systemctl is-active kuipad.socket >/dev/null
echo "    master1 ready (kuipad active)"
EOF

CLIENT_HOSTS=("$GW_HOST" "$CLIENT_HOST")
if awk '$1 == "Host" && $2 == "client3.ipa.test" { found=1 } END { exit !found }' "$cfg"; then
    CLIENT_HOSTS+=("client3.ipa.test")
fi

for host in "${CLIENT_HOSTS[@]}"; do
    echo "==> Enrolling $host into IPA.TEST"
    ssh_host "$host" bash -s "$MASTER_HOST" "$IPA_PASSWORD" <<'EOF'
set -euo pipefail
master="$1"
pw="$2"
if [ -f /etc/ipa/default.conf ]; then
    echo "    already enrolled"
else
    ipa-client-install --unattended \
        --domain=ipa.test \
        --realm=IPA.TEST \
        --server="$master" \
        --principal=admin \
        --password="$pw" \
        --no-ntp \
        --force-join
fi
EOF
done

echo "==> FreeIPA + kuipad realm installed on $MASTER_HOST, $GW_HOST, $CLIENT_HOST"
