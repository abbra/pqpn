#!/usr/bin/env bash
# android-build.sh — build the Android native library in a podman container.
#
# The host needs only podman. The image (contrib/android/Containerfile) holds
# the NDK, the Rust Android targets, cargo-ndk and per-ABI static OpenSSL.
#
# Usage:
#   ./contrib/ci/android-build.sh [check|build|bindings|apk|release|bundle|shell] [ABI ...]
#     check  cargo check for every ABI (default; fast)
#     build  size-optimised (profile.android) libpqpn_android.so per ABI into target/android/<abi>/
#     bindings  Kotlin sources for the UniFFI API into target/android-bindings/
#               (built once, for x86_64; ABI arguments are ignored)
#     apk    build + bindings, then the debug APK: android/app/build/outputs/apk/debug/
#     release  as apk, but the R8-minified release APK: android/app/build/outputs/apk/release/.
#              Signed when PQPN_KEYSTORE is set (else app-release-unsigned.apk).
#     bundle  as release, but the Play Store bundle: android/app/build/outputs/bundle/release/app-release.aab
#     shell  interactive shell in the build container
#   ABIs: arm64-v8a x86_64 (default: both; 32-bit ABIs are unsupported
#   because native-ossl 0.4 assumes 64-bit C types)
#
# Environment:
#   PODMAN   container engine command (default: podman)
#   IMAGE    image tag (default: pqpn-android-build)
#   PQPN_KEYSTORE            release: host path of the signing keystore
#   PQPN_KEYSTORE_PASSWORD   its password; PQPN_KEY_ALIAS (default pqpn),
#   PQPN_KEY_PASSWORD (default: the keystore password)

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
PODMAN="${PODMAN:-podman}"
IMAGE="${IMAGE:-pqpn-android-build}"

mode="${1:-check}"
shift || true
abis=("${@:-arm64-v8a x86_64}")
# shellcheck disable=SC2206
abis=(${abis[*]})

"$PODMAN" build -q -t "$IMAGE" -f contrib/android/Containerfile contrib/android >/dev/null

# Named volumes keep the cargo registry and the Android target dir between
# runs without touching the host's own target/.
run=("$PODMAN" run --rm --security-opt label=disable
     -v "$PWD:/src" -v pqpn-android-cargo:/usr/local/cargo/registry
     -v pqpn-android-target:/target
     -v pqpn-android-gradle:/root/.gradle -v pqpn-android-dotandroid:/root/.android -e CARGO_TARGET_DIR=/target -w /src)

if [[ "$mode" == shell ]]; then
    exec "${run[@]}" -it "$IMAGE" bash
fi

if [[ "$mode" == apk || "$mode" == release || "$mode" == bundle ]]; then
    "$0" build "${abis[@]}"
    "$0" bindings
    task=:app:assembleDebug
    if [[ "$mode" != apk ]]; then
        task=:app:assembleRelease
        [[ "$mode" == bundle ]] && task=:app:bundleRelease
        if [[ -n "${PQPN_KEYSTORE:-}" ]]; then
            run+=(-v "$(realpath "$PQPN_KEYSTORE"):/keystore.jks:ro" -e PQPN_KEYSTORE=/keystore.jks
                  -e PQPN_KEYSTORE_PASSWORD -e PQPN_KEY_ALIAS -e PQPN_KEY_PASSWORD)
        fi
    fi
    exec "${run[@]}" "$IMAGE" gradle --no-daemon --console=plain -p android "$task"
fi

[[ "$mode" == bindings ]] && abis=(x86_64)

# Inside the container: per ABI, point native-ossl-sys at that ABI's OpenSSL.
inner='set -euo pipefail
mode=$1; shift
for abi in "$@"; do
    export NATIVE_OSSL_OPENSSL_SOURCES=/opt/openssl/$abi
    case $mode in
        check) cargo ndk -t "$abi" check -p pqpn-android --lib --locked ;;
        bindings) triple=x86_64-linux-android
            cargo ndk -t "$abi" build -p pqpn-android --locked
            uniffi-bindgen generate --language kotlin --no-format \
                --library /target/${triple}/debug/libpqpn_android.so \
                --out-dir /src/target/android-bindings ;;
        build) cargo ndk -t "$abi" -o /src/target/android build -p pqpn-android --profile android --locked
            # A cdylib links with unresolved symbols; Android would only
            # notice at dlopen. OpenSSL is static, so none may remain.
            missing=$("$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-nm -D --undefined-only \
                "/src/target/android/$abi/libpqpn_android.so" | grep -E " (SSL|TLS|OPENSSL|OSSL|EVP|CRYPTO|ERR|X509)_" || true)
            [[ -z "$missing" ]] || { echo "unresolved OpenSSL symbols in $abi:" >&2; echo "$missing" >&2; exit 1; } ;;
    esac
done'

case "$mode" in
    check | build | bindings) exec "${run[@]}" "$IMAGE" bash -c "$inner" _ "$mode" "${abis[@]}" ;;
    *) echo "usage: $0 [check|build|bindings|apk|release|bundle|shell] [ABI ...]" >&2; exit 2 ;;
esac
