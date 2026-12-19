#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${PQPN_FIREFOX_DIR:-/tmp/pqpn-browser-firefox}"
SEED_PROFILE="${PQPN_SEED_PROFILE:-}"
APPS="${PQPN_BROWSER_APPS:-all}"

BUILD_ONLY=false
WEB_EXT_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --build-only)
      BUILD_ONLY=true
      shift
      ;;
    --seed-profile)
      if [[ $# -lt 2 ]]; then
        echo "Missing path for --seed-profile" >&2
        exit 1
      fi
      SEED_PROFILE="$2"
      shift 2
      ;;
    --seed-profile=*)
      SEED_PROFILE="${1#*=}"
      shift
      ;;
    --apps)
      if [[ $# -lt 2 ]]; then
        echo "Missing value for --apps" >&2
        exit 1
      fi
      APPS="$2"
      shift 2
      ;;
    --apps=*)
      APPS="${1#*=}"
      shift
      ;;
    *)
      WEB_EXT_ARGS+=("$1")
      shift
      ;;
  esac
done

BUILD_ARGS=(--target firefox --out-dir "$OUT_DIR" --apps "$APPS")
if [[ -n "$SEED_PROFILE" ]]; then
  BUILD_ARGS+=(--seed-profile "$SEED_PROFILE")
fi
"$SCRIPT_DIR/build.sh" "${BUILD_ARGS[@]}"

if $BUILD_ONLY; then
  exit 0
fi

exec npx --yes web-ext run --source-dir "$OUT_DIR" "${WEB_EXT_ARGS[@]}"
