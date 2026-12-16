#!/usr/bin/env bash
# Upgrade pqpn packages on every VM of a running ci-freeipa environment to the
# RPMs in RPMDIR, and verify each VM ends up on the newly built release.
#
#   contrib/ci/freeipa/upgrade-pqpn.sh WORKDIR RPMDIR
set -euo pipefail

workdir="${1:?usage: $0 WORKDIR RPMDIR}"
rpms="$(realpath "${2:?usage: $0 WORKDIR RPMDIR}")"
cfg="$workdir/inner/ssh_config"
[[ -r $cfg ]] || { echo "no $cfg: has freeipa-env up run?" >&2; exit 1; }

want_rel="$(rpm -qp --qf '%{VERSION}-%{RELEASE}\n' "$rpms"/pqpn-0*.rpm | head -n1)"
upgraded=0

for host in $(awk '$1 == "Host" { print $2 }' "$cfg"); do
    if ! ssh -F "$cfg" "$host" 'rpm -q pqpn >/dev/null 2>&1'; then
        echo "== $host: skipping (no pqpn installed)"
        continue
    fi
    echo "== $host: before"
    ssh -F "$cfg" "$host" 'rpm -qa "pqpn*" "NetworkManager-pqpn*" | sort'
    ssh -F "$cfg" "$host" 'rm -rf /root/pqpn-rpms && mkdir /root/pqpn-rpms'
    scp -F "$cfg" "$rpms"/*.rpm "$host:/root/pqpn-rpms/"
    ssh -F "$cfg" "$host" 'dnf -y upgrade /root/pqpn-rpms/*.rpm || dnf -y install /root/pqpn-rpms/*.rpm'
    ssh -F "$cfg" "$host" 'systemctl daemon-reload'
    have_rel="$(ssh -F "$cfg" "$host" "rpm -q --qf '%{VERSION}-%{RELEASE}\n' pqpn")"
    echo "== $host: after ($have_rel)"
    [[ "$have_rel" == "$want_rel" ]] || {
        echo "$host: expected pqpn $want_rel, got $have_rel" >&2
        exit 1
    }
    upgraded=$((upgraded + 1))
done

(( upgraded > 0 )) || { echo "no hosts with pqpn found in $cfg" >&2; exit 1; }
