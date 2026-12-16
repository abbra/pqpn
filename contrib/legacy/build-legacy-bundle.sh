#!/usr/bin/env bash
# Build a self-contained, relocatable /opt/pqpn bundle for legacy Linux hosts
# (RHEL 7 / OpenSSL 1.0.2, RHEL 8 / OpenSSL 1.1.1) that lack native PQC support.
#
# The bundle ships a private OpenSSL 3.5+/4.0 shared library under /opt/pqpn/lib
# and sets RPATH='$ORIGIN/../lib' on /opt/pqpn/bin/pqpn so it never collides
# with or modifies the legacy host's system OpenSSL.
#
# For maximum glibc compatibility (RHEL 7 = glibc 2.17, RHEL 8 = glibc 2.28),
# run this script inside a container/chroot matching the oldest target glibc
# with OpenSSL 3.5+/4.0 built into OPENSSL_DIR (default: auto-detected from ldd).
#
# Usage:
#   contrib/legacy/build-legacy-bundle.sh [OUTPUT_TAR_GZ]
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
arch="$(uname -m)"
out_tar="${1:-$repo_root/pqpn-legacy-${arch}.tar.gz}"

echo "==> Building release pqpn binary with RPATH=\$ORIGIN/../lib"
RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-Wl,-rpath,\$ORIGIN/../lib" \
    cargo build --manifest-path "$repo_root/Cargo.toml" --release --bin pqpn

bin="$repo_root/target/release/pqpn"
stage="$(mktemp -d "${TMPDIR:-$HOME/tmp}/pqpn-legacy-stage.XXXXXX")"
trap 'rm -rf "$stage"' EXIT

mkdir -p "$stage/pqpn/bin" "$stage/pqpn/lib/ossl-modules" "$stage/pqpn/share"
install -m 0755 "$bin" "$stage/pqpn/bin/pqpn"
install -m 0644 "$repo_root/contrib/legacy/pqpn-client.service" "$stage/pqpn/share/pqpn-client.service"

if command -v patchelf >/dev/null 2>&1; then
    patchelf --set-rpath '$ORIGIN/../lib' "$stage/pqpn/bin/pqpn"
fi

echo "==> Bundling private OpenSSL 3.5+/4.0 runtime libraries"
copy_lib() {
    local soname="$1"
    local path
    path="$(ldd "$bin" | awk -v s="$soname" '$1 ~ s {print $3; exit}')"
    if [[ -z "$path" || ! -r "$path" ]]; then
        echo "ERROR: could not locate $soname via ldd $bin" >&2
        exit 1
    fi
    local base
    base="$(basename "$path")"
    cp -L "$path" "$stage/pqpn/lib/$base"
    chmod 0755 "$stage/pqpn/lib/$base"
    # Preserve the SONAME symlink expected by the dynamic linker.
    local needed
    needed="$(ldd "$bin" | awk -v s="$soname" '$1 ~ s {print $1; exit}')"
    if [[ "$needed" != "$base" ]]; then
        ln -sf "$base" "$stage/pqpn/lib/$needed"
    fi
    echo "    bundled $needed -> $base"
}

copy_lib 'libcrypto\.so'
copy_lib 'libssl\.so'

# Copy OpenSSL provider modules if present (e.g. legacy.so / fips.so).
for moddir in "${OPENSSL_MODULES:-}" /usr/lib64/ossl-modules /usr/lib/x86_64-linux-gnu/ossl-modules; do
    if [[ -n "$moddir" && -d "$moddir" ]]; then
        cp -a "$moddir"/. "$stage/pqpn/lib/ossl-modules/" 2>/dev/null || true
        break
    fi
done

cat > "$stage/pqpn/install.sh" <<'INSTALL'
#!/usr/bin/env bash
set -euo pipefail
src="$(cd "$(dirname "$0")" && pwd)"
install -d -m 0755 /opt/pqpn/bin /opt/pqpn/lib/ossl-modules /opt/pqpn/share /etc/pqpn
cp -a "$src/bin/pqpn" /opt/pqpn/bin/pqpn
cp -a "$src/lib/." /opt/pqpn/lib/
cp -a "$src/share/pqpn-client.service" /opt/pqpn/share/pqpn-client.service
install -m 0644 /opt/pqpn/share/pqpn-client.service /etc/systemd/system/pqpn-client.service
systemctl daemon-reload
echo "Installed /opt/pqpn/bin/pqpn (private OpenSSL in /opt/pqpn/lib)."
echo "Next: create /etc/pqpn/client.toml (with tun = true) and run:"
echo "  systemctl enable --now pqpn-client.service"
INSTALL
chmod 0755 "$stage/pqpn/install.sh"

tar -C "$stage" -czf "$out_tar" pqpn
echo "==> Wrote legacy bundle: $out_tar"
