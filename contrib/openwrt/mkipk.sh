#!/usr/bin/env bash
# mkipk.sh — package the static aarch64 pqpn binary and luci-app-pqpn into
# OpenWrt .ipk (opkg) archives for OpenWrt 21.02–24.10 and GL.iNet 4.x routers
# (e.g. GL.iNet GL-AX1800 Flint).

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

PQPN_BIN="${PQPN_BIN:-target/openwrt/aarch64/pqpn}"
OUT_DIR="${OUT_DIR:-target/openwrt/packages}"
IPK_ARCH="${IPK_ARCH:-aarch64_cortex-a53}"
PKG_VERSION="${PKG_VERSION:-0.1.0}"
PKG_RELEASE="${PKG_RELEASE:-1}"

[ -x "$PQPN_BIN" ] || {
    echo "error: executable PQPN_BIN not found at $PQPN_BIN (run ./contrib/ci/openwrt-build.sh binary first)" >&2
    exit 1
}

mkdir -p "$OUT_DIR"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

pack_ipk() {
    local name="$1"
    local stage="$2"
    local out_file="$3"

    printf '2.0\n' > "$stage/debian-binary"
    (cd "$stage/control" && tar --numeric-owner --owner=0 --group=0 -czf "$stage/control.tar.gz" .)
    (cd "$stage/data" && tar --numeric-owner --owner=0 --group=0 -czf "$stage/data.tar.gz" .)
    (cd "$stage" && tar --numeric-owner --owner=0 --group=0 -czf "$out_file" ./debian-binary ./control.tar.gz ./data.tar.gz)
    echo "Created $out_file"
}

# ── 1. pqpn_<ver>-<rel>_<arch>.ipk ──────────────────────────────────────────
s1="$WORK/pqpn"
mkdir -p "$s1/control" "$s1/data/usr/bin" "$s1/data/etc/config" "$s1/data/etc/init.d" \
         "$s1/data/usr/libexec" "$s1/data/etc/uci-defaults"

install -m 0755 "$PQPN_BIN" "$s1/data/usr/bin/pqpn"
install -m 0600 contrib/openwrt/feed/pqpn/files/pqpn.config "$s1/data/etc/config/pqpn"
install -m 0755 contrib/openwrt/feed/pqpn/files/pqpn.init "$s1/data/etc/init.d/pqpn"
install -m 0755 contrib/openwrt/feed/pqpn/files/pqpn-render "$s1/data/usr/libexec/pqpn-render"
install -m 0755 contrib/openwrt/feed/pqpn/files/99-pqpn-firewall "$s1/data/etc/uci-defaults/99-pqpn-firewall"

size1="$(du -sk "$s1/data" | awk '{print $1}')"
cat > "$s1/control/control" <<EOF
Package: pqpn
Version: ${PKG_VERSION}-${PKG_RELEASE}
Depends: kmod-tun, ca-bundle
License: GPL-3.0-or-later
Section: net
Architecture: ${IPK_ARCH}
Installed-Size: ${size1}
Description: Post-Quantum Private Network over HTTPS (gateway and client)
EOF

cat > "$s1/control/conffiles" <<'EOF'
/etc/config/pqpn
EOF

cat > "$s1/control/postinst" <<'EOF'
#!/bin/sh
if [ -z "${IPKG_INSTROOT:-}" ] && [ -x /etc/uci-defaults/99-pqpn-firewall ]; then
	/etc/uci-defaults/99-pqpn-firewall && rm -f /etc/uci-defaults/99-pqpn-firewall
fi
exit 0
EOF
chmod 0755 "$s1/control/postinst"

pack_ipk pqpn "$s1" "$PWD/$OUT_DIR/pqpn_${PKG_VERSION}-${PKG_RELEASE}_${IPK_ARCH}.ipk"

# ── 2. luci-app-pqpn_<ver>-<rel>_all.ipk ────────────────────────────────────
s2="$WORK/luci-app-pqpn"
mkdir -p "$s2/control" "$s2/data/usr/share/luci/menu.d" "$s2/data/usr/share/rpcd/acl.d" \
         "$s2/data/usr/libexec/rpcd" "$s2/data/www/luci-static/resources/pqpn" \
         "$s2/data/www/luci-static/resources/view/pqpn"

install -m 0644 contrib/openwrt/feed/luci-app-pqpn/root/usr/share/luci/menu.d/luci-app-pqpn.json \
    "$s2/data/usr/share/luci/menu.d/luci-app-pqpn.json"
install -m 0644 contrib/openwrt/feed/luci-app-pqpn/root/usr/share/rpcd/acl.d/luci-app-pqpn.json \
    "$s2/data/usr/share/rpcd/acl.d/luci-app-pqpn.json"
install -m 0755 contrib/openwrt/feed/luci-app-pqpn/root/usr/libexec/rpcd/luci.pqpn \
    "$s2/data/usr/libexec/rpcd/luci.pqpn"
install -m 0644 contrib/openwrt/feed/luci-app-pqpn/htdocs/luci-static/resources/pqpn/qrcode.js \
    "$s2/data/www/luci-static/resources/pqpn/qrcode.js"
for v in status.js gateway.js peers.js client.js logs.js; do
    install -m 0644 "contrib/openwrt/feed/luci-app-pqpn/htdocs/luci-static/resources/view/pqpn/$v" \
        "$s2/data/www/luci-static/resources/view/pqpn/$v"
done

size2="$(du -sk "$s2/data" | awk '{print $1}')"
cat > "$s2/control/control" <<EOF
Package: luci-app-pqpn
Version: ${PKG_VERSION}-${PKG_RELEASE}
Depends: pqpn, luci-base, rpcd, rpcd-mod-file
License: GPL-3.0-or-later
Section: luci
Architecture: all
Installed-Size: ${size2}
Description: LuCI web management interface for PQPN post-quantum VPN
EOF

cat > "$s2/control/postinst" <<'EOF'
#!/bin/sh
if [ -z "${IPKG_INSTROOT:-}" ]; then
	/etc/init.d/rpcd restart >/dev/null 2>&1 || true
	/etc/init.d/uhttpd restart >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 0755 "$s2/control/postinst"

pack_ipk luci-app-pqpn "$s2" "$PWD/$OUT_DIR/luci-app-pqpn_${PKG_VERSION}-${PKG_RELEASE}_all.ipk"
