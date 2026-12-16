#!/usr/bin/env bash
# Build the pqpn RPMs of this checkout for the FreeIPA integration job
# (.github/workflows/freeipa.yml). Runs as root in a Fedora container with
# COPR abbra/rust-deps (and abbra/pqc) enabled.
#
#   contrib/ci/freeipa/build-rpms.sh OUTDIR
set -euo pipefail

out="$(realpath -m "${1:?usage: $0 OUTDIR}")"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
pkgs="$root/contrib/packages"
top="$(mktemp -d)"
# The checkout belongs to another user in a GitHub container job: git archive
# refuses it otherwise.
git config --global --add safe.directory "$root"
trap 'rm -rf "$top"' EXIT

dnf install -y rpm-build rpmdevtools dnf-plugins-core git-core make python3 \
    cargo cargo-rpm-macros cargo-vendor-filterer

# Use the current UTC build timestamp as SNAPDATE so the built RPMs always
# upgrade whatever COPR build was installed during VM provisioning.
snapdate="$(date -u +%Y%m%d%H%M)"
make -C "$pkgs" sources srpm SNAPDATE="$snapdate"
srpm="$(ls -t "$pkgs"/pqpn-*.src.rpm | head -n1)"

# --without check: unit tests already run in ci.yml.
rb=(rpmbuild --rebuild --without check --define "_topdir $top" "$srpm")
dnf builddep -y "$srpm"
rc=0; "${rb[@]}" || rc=$?
if [[ $rc -eq 11 ]]; then
    dnf builddep -y "$top"/SRPMS/*.buildreqs.nosrc.rpm
    "${rb[@]}"
elif [[ $rc -ne 0 ]]; then
    exit "$rc"
fi

mkdir -p "$out"
cp "$top"/RPMS/*/pqpn-*.rpm "$top"/RPMS/*/NetworkManager-pqpn-*.rpm "$out"/ 2>/dev/null || \
    cp "$top"/RPMS/*/*.rpm "$out"/
# Exclude debuginfo/debugsource from VM install set.
rm -f "$out"/*-debuginfo-*.rpm "$out"/*-debugsource-*.rpm
ls -l "$out"
