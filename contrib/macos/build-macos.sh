#!/usr/bin/env bash
# Build `pqpn` and the companion `pqpn-macos-input` CoreGraphics helper on macOS
# against Homebrew OpenSSL 3.5+ (`openssl@3`).
#
# Prerequisites on macOS:
#   brew install openssl@3 pkg-config gstreamer
#   # Optional for PyQt6 integrated viewer:
#   brew install pyqt@6
#   # Optional for containerized Linux sandboxes:
#   brew install podman && podman machine init && podman machine start
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
OUT_DIR="${1:-$TARGET_DIR/release}"

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: build-macos.sh must be run on macOS (Darwin)" >&2
    exit 1
fi

if [[ -z "${OPENSSL_DIR:-}" ]]; then
    if command -v brew >/dev/null 2>&1; then
        OPENSSL_DIR="$(brew --prefix openssl@3 2>/dev/null || true)"
        export OPENSSL_DIR
    fi
fi

if [[ -z "${OPENSSL_DIR:-}" || ! -d "$OPENSSL_DIR" ]]; then
    echo "error: OpenSSL 3.5+ not found; install with 'brew install openssl@3' or set OPENSSL_DIR" >&2
    exit 1
fi

export PKG_CONFIG_PATH="${OPENSSL_DIR}/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
echo "==> Building pqpn (release) with OPENSSL_DIR=$OPENSSL_DIR"
(cd "$REPO_ROOT" && cargo build --release -p pqpn-cli)

mkdir -p "$OUT_DIR"
if ! [[ "$OUT_DIR/pqpn" -ef "$TARGET_DIR/release/pqpn" ]]; then
    cp -f "$TARGET_DIR/release/pqpn" "$OUT_DIR/pqpn"
fi

echo "==> Compiling CoreGraphics input helper (pqpn-macos-input)"
swiftc -O "$SCRIPT_DIR/pqpn-macos-input.swift" -o "$OUT_DIR/pqpn-macos-input"
chmod 0755 "$OUT_DIR/pqpn-macos-input"

cat <<EOF

Built macOS binaries in: $OUT_DIR
  - $OUT_DIR/pqpn
  - $OUT_DIR/pqpn-macos-input

Next steps:
  1. Viewer: run '$OUT_DIR/pqpn screenshare connect <host>' (or load browser/ extension).
  2. Console host (mode = "console", backend = "ironrdp"):
       Grant Screen Recording and Accessibility permissions to your terminal / pqpn-macos-input
       under System Settings -> Privacy & Security.
  3. Podman VM sandbox host (mode = "container"):
       podman machine init && podman machine start
       $OUT_DIR/pqpn screenshare host --check
EOF
