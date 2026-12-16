#!/usr/bin/env bash
# Build the pqpn RPMs of this checkout for FreeIPA integration testing.
# Runs as root in a Fedora container (or host) with COPR abbra/rust-deps
# enabled so native-ossl* and rustls-native-ossl resolve.
#
#   contrib/ci/freeipa/build-rpms.sh OUTDIR
set -euo pipefail

out="$(realpath -m "${1:?usage: $0 OUTDIR}")"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
pkgs="$root/contrib/packages"
top="$(mktemp -d)"
git config --global --add safe.directory "$root"
trap 'rm -rf "$top"' EXIT

dnf install -y rpm-build rpmdevtools dnf-plugins-core git-core make python3 \
    cargo cargo-rpm-macros cargo-vendor-filterer

# Use build UTC timestamp in Release so the resulting RPMs cleanly upgrade
# whatever snapshot abbra/pqpn installed in the VMs.
snapdate="$(date -u +%Y%m%d%H%M)"
make -C "$pkgs" sources srpm SNAPDATE="$snapdate"
srpm="$(ls -t "$pkgs"/pqpn-*.src.rpm | head -n1)"

rb=(rpmbuild --rebuild --without check --without editor
    --define "_topdir $top" "$srpm")
dnf builddep -y "$srpm"
rc=0; "${rb[@]}" || rc=$?
if [[ $rc -eq 11 ]]; then
    dnf builddep -y "$top"/SRPMS/*.buildreqs.nosrc.rpm
    "${rb[@]}"
elif [[ $rc -ne 0 ]]; then
    exit "$rc"
fi

mkdir -p "$out"
cp "$top"/RPMS/*/pqpn-*.rpm "$top"/RPMS/*/NetworkManager-pqpn-*.rpm "$out"/
ls -l "$out"
