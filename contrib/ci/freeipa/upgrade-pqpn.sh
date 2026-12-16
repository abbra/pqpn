#!/usr/bin/env bash
# Upgrade pqpn, pqpn-server, and NetworkManager-pqpn on every VM of a running
# ci-freeipa nested environment to the RPMs in RPMDIR, and fail unless each VM
# ends up at those exact builds.
#
#   contrib/ci/freeipa/upgrade-pqpn.sh WORKDIR RPMDIR
set -euo pipefail

workdir="${1:?usage: $0 WORKDIR RPMDIR}"
rpms="$(realpath "${2:?usage: $0 RPMDIR}")"
cfg="$workdir/inner/ssh_config"
[[ -r $cfg ]] || { echo "no $cfg: has freeipa-env up run?" >&2; exit 1; }

want="$(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' "$rpms"/*.rpm | sort)"
pkgs_names="$(rpm -qp --qf '%{NAME}\n' "$rpms"/*.rpm | sort -u | tr '\n' ' ')"
upgraded=0

for host in $(awk '$1 == "Host" { print $2 }' "$cfg"); do
    if ! ssh -F "$cfg" "$host" 'rpm -q pqpn >/dev/null 2>&1'; then
        echo "== $host: skipping (no pqpn installed)"
        continue
    fi
    echo "== $host: before"
    ssh -F "$cfg" "$host" "rpm -q $pkgs_names || true"
    ssh -F "$cfg" "$host" 'rm -rf /root/pqpn-rpms && mkdir /root/pqpn-rpms'
    scp -F "$cfg" "$rpms"/*.rpm "$host:/root/pqpn-rpms/"
    ssh -F "$cfg" "$host" 'dnf -y install /root/pqpn-rpms/*.rpm'
    have="$(ssh -F "$cfg" "$host" "rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' $pkgs_names" | sort)"
    echo "== $host: after"
    echo "$have"
    [[ $have == "$want" ]] || { echo "$host: not at the built pqpn" >&2; exit 1; }
    upgraded=$((upgraded + 1))
done

(( upgraded > 0 )) || { echo "no hosts with pqpn found in $cfg" >&2; exit 1; }
