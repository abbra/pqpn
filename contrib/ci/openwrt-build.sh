#!/usr/bin/env bash
# openwrt-build.sh — build static aarch64 pqpn binary and OpenWrt .apk packages
# in a podman container (OpenWrt 25.12+ mediatek/filogic SDK).
#
# Usage:
#   ./contrib/ci/openwrt-build.sh [check|binary|packages|ipk|shell]
#     check     cargo check for aarch64-unknown-linux-musl
#     binary    size-optimised static pqpn binary -> target/openwrt/aarch64/pqpn
#     packages  binary + OpenWrt .apk & .ipk packages -> target/openwrt/packages/ (default)
#     ipk       binary + OpenWrt .ipk (opkg) packages -> target/openwrt/packages/
#     shell     interactive shell in the build container
#
# Environment:
#   PODMAN   container engine command (default: podman)
#   IMAGE    image tag (default: pqpn-openwrt-build)

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
PODMAN="${PODMAN:-podman}"
IMAGE="${IMAGE:-pqpn-openwrt-build}"

mode="${1:-packages}"

"$PODMAN" build -q -t "$IMAGE" -f contrib/openwrt/Containerfile contrib/openwrt >/dev/null

run=("$PODMAN" run --rm --security-opt label=disable
     -v "$PWD:/src"
     -v pqpn-openwrt-cargo:/usr/local/cargo/registry
     -v pqpn-openwrt-target:/target
     -e CARGO_TARGET_DIR=/target
     -w /src)

if [[ "$mode" == shell ]]; then
    exec "${run[@]}" -it "$IMAGE" bash
fi

inner='set -euo pipefail
mode=$1
. /opt/openwrt-sdk/.toolchain-env

export NATIVE_OSSL_OPENSSL_SOURCES=/opt/openssl/aarch64-musl
export CC_aarch64_unknown_linux_musl=aarch64-openwrt-linux-musl-gcc
export AR_aarch64_unknown_linux_musl=aarch64-openwrt-linux-musl-ar
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-openwrt-linux-musl-gcc
export BINDGEN_EXTRA_CLANG_ARGS="--target=aarch64-unknown-linux-musl --sysroot=${TOOLCHAIN_SYSROOT}"
export RUSTFLAGS="-C target-feature=+crt-static -L /opt/openssl/aarch64-musl -l static=ssl -l static=crypto"

case "$mode" in
    check)
        cargo check --target aarch64-unknown-linux-musl --bin pqpn --locked
        ;;
    binary|packages|ipk)
        cargo build --target aarch64-unknown-linux-musl --bin pqpn --profile android --locked
        mkdir -p /src/target/openwrt/aarch64
        cp /target/aarch64-unknown-linux-musl/android/pqpn /src/target/openwrt/aarch64/pqpn
        file /src/target/openwrt/aarch64/pqpn
        if aarch64-openwrt-linux-musl-readelf -d /src/target/openwrt/aarch64/pqpn | grep -q "(NEEDED)"; then
            echo "error: pqpn binary has unexpected dynamic library dependencies:" >&2
            aarch64-openwrt-linux-musl-readelf -d /src/target/openwrt/aarch64/pqpn | grep "(NEEDED)" >&2
            exit 1
        fi
        ;;
    *)
        echo "unknown mode: $mode" >&2
        exit 2
        ;;
esac

if [[ "$mode" == packages ]]; then
    unset STAGING_DIR
    cd /opt/openwrt-sdk
    rm -rf package/pqpn package/luci-app-pqpn
    cp -a /src/contrib/openwrt/feed/pqpn package/pqpn
    cp -a /src/contrib/openwrt/feed/luci-app-pqpn package/luci-app-pqpn

    # Ensure non-interactive default config has both packages enabled as modules.
    make defconfig >/dev/null
    grep -q "CONFIG_PACKAGE_pqpn=" .config || echo "CONFIG_PACKAGE_pqpn=m" >> .config
    grep -q "CONFIG_PACKAGE_luci-app-pqpn=" .config || echo "CONFIG_PACKAGE_luci-app-pqpn=m" >> .config

    make -j"$(nproc)" package/pqpn/compile PQPN_BIN=/src/target/openwrt/aarch64/pqpn V=s
    make -j"$(nproc)" package/luci-app-pqpn/compile V=s

    mkdir -p /src/target/openwrt/packages
    rm -f /src/target/openwrt/packages/*.apk /src/target/openwrt/packages/*.ipk
    find bin/ -type f \( -name "pqpn*.apk" -o -name "luci-app-pqpn*.apk" -o -name "pqpn*.ipk" -o -name "luci-app-pqpn*.ipk" \) \
        -exec cp -v {} /src/target/openwrt/packages/ \;
fi'

case "$mode" in
    check|binary|packages|ipk)
        "${run[@]}" "$IMAGE" bash -c "$inner" _ "$mode"
        if [[ "$mode" == packages || "$mode" == ipk ]]; then
            ./contrib/openwrt/mkipk.sh
        fi
        ;;
    *)
        echo "usage: $0 [check|binary|packages|ipk|shell]" >&2
        exit 2
        ;;
esac
