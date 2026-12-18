#!/usr/bin/env bash
# Runs inside the pqpn-android-build container: cross-compile a static
# x86_64 Android iperf3 into $OUT (default /src/target/android-iperf3/iperf3).
# iperf3 3.17.1's Android pthread shim does not compile with the NDK's clang,
# hence the two small source patches.
set -euo pipefail

VERSION=3.17.1
OUT=${OUT:-/src/target/android-iperf3/iperf3}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl -fsSL "https://github.com/esnet/iperf/archive/refs/tags/$VERSION.tar.gz" | tar xz -C "$work"
cd "$work/iperf-$VERSION"

sed -i 's/PTHREAD_CANCEL_ENABLE NULL/PTHREAD_CANCEL_ENABLE 0/' src/iperf_pthread.h
sed -i '1i #include <stdio.h>\n#include <string.h>\nint iperf_set_thread_exit_handler(void);' src/iperf_pthread.c

bin=$(echo "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin)
export CC="$bin/x86_64-linux-android24-clang" AR="$bin/llvm-ar" RANLIB="$bin/llvm-ranlib"
./configure --host=x86_64-linux-android --disable-shared --enable-static-bin \
    --without-openssl --without-sctp >/dev/null
make -j"$(nproc)" >/dev/null

mkdir -p "$(dirname "$OUT")"
cp src/iperf3 "$OUT"
