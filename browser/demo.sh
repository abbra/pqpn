#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
DEMO_DIR="${PQPN_DEMO_DIR:-/tmp/pqpn-browser-demo}"
PORT="${PQPN_DEMO_PORT:-8444}"

RESET=false
LAUNCH_FIREFOX=false
LAUNCH_DESKTOP=false
DESKTOP_ARGS=()
ALLOW_LOOPBACK=false
SETUP_ONLY=false
ALLOW_ANY_ADMIN=false
ALLOW_ANY_OBSERVER=false
APPS="${PQPN_BROWSER_APPS:-all}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --reset) RESET=true; shift ;;
    --firefox) LAUNCH_FIREFOX=true; shift ;;
    --desktop|--editor) LAUNCH_DESKTOP=true; shift ;;
    --gtk) LAUNCH_DESKTOP=true; DESKTOP_ARGS=(--gtk); shift ;;
    --qt) LAUNCH_DESKTOP=true; DESKTOP_ARGS=(--qt); shift ;;
    --allow-loopback) ALLOW_LOOPBACK=true; shift ;;
    --admin) ALLOW_ANY_ADMIN=true; shift ;;
    --observer) ALLOW_ANY_OBSERVER=true; shift ;;
    --setup-only) SETUP_ONLY=true; shift ;;
    --apps)
      [[ $# -ge 2 ]] || { echo "Missing value for --apps" >&2; exit 1; }
      APPS="$2"
      shift 2
      ;;
    --apps=*)
      APPS="${1#*=}"
      shift
      ;;
    -h|--help)
      cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Start a local PQPN Gateway for interactive browser-extension and desktop-editor demos.

Options:
  --firefox                    Also launch Firefox with the extension via run-firefox.sh
  --desktop, --editor          Also launch desktop pqpn-editor with pre-configured demo profiles
  --gtk                        Launch pqpn-editor with --gtk (implies --desktop)
  --qt                         Launch pqpn-editor with --qt (implies --desktop)
  --allow-loopback             Allow gateway egress to 127.0.0.0/8 (for local SSH/LDAP demos)
  --admin                      Enable --allow-any-admin on the demo gateway (for Gateway Management app)
  --observer                   Enable --allow-any-observer on the demo gateway (read-only Gateway Management)
  --apps <all|none|ipa,ldap,ssh,mgmt> Native apps to include when launching Firefox (default: all)
  --reset                      Wipe $DEMO_DIR and regenerate keys, cert, and token
  --setup-only                 Generate demo state and print connection details, then exit

Environment:
  PQPN_DEMO_DIR        State directory (default: /tmp/pqpn-browser-demo)
  PQPN_DEMO_PORT       Gateway listen port (default: 8444)
  PQPN_DEMO_IPA_SERVER Optional FreeIPA URL to pre-fill in the demo profile
  PQPN_BROWSER_APPS    Default --apps value when launching Firefox (default: all)
  PQPN_BIN             Path to pqpn binary (default: auto-detect or cargo build)
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

find_pqpn() {
  if [[ -n "${PQPN_BIN:-}" && -x "$PQPN_BIN" ]]; then
    echo "$PQPN_BIN"
    return
  fi
  if command -v cargo >/dev/null 2>&1; then
    echo "==> Building pqpn CLI..." >&2
    (cd "$REPO_ROOT" && cargo build -p pqpn-cli >&2)
    echo "$REPO_ROOT/target/debug/pqpn"
    return
  fi
  if [[ -x "$REPO_ROOT/target/debug/pqpn" ]]; then
    echo "$REPO_ROOT/target/debug/pqpn"
    return
  fi
  if [[ -x "$REPO_ROOT/target/release/pqpn" ]]; then
    echo "$REPO_ROOT/target/release/pqpn"
    return
  fi
  echo "Error: pqpn binary not found and cargo is unavailable" >&2
  exit 1
}

PQPN="$(find_pqpn)"
PQPN_DIR="$(cd -- "$(dirname -- "$PQPN")" && pwd)"
export PATH="$PQPN_DIR:$PATH"

if $RESET; then
  rm -rf "$DEMO_DIR"
fi
mkdir -p "$DEMO_DIR/keys" "$DEMO_DIR/admin-keys" "$DEMO_DIR/observer-keys" "$DEMO_DIR/xdg-config/pqpn" "$DEMO_DIR/join"

if [[ ! -f "$DEMO_DIR/keys/identity.json" || ! -f "$DEMO_DIR/keys/kem.json" ]]; then
  "$PQPN" keygen --dir "$DEMO_DIR/keys" >/dev/null
fi

if [[ ! -f "$DEMO_DIR/admin-keys/identity.json" ]]; then
  "$PQPN" keygen --dir "$DEMO_DIR/admin-keys" >/dev/null
  chmod 600 "$DEMO_DIR/admin-keys/identity.json"
fi

if [[ ! -f "$DEMO_DIR/observer-keys/identity.json" ]]; then
  "$PQPN" keygen --dir "$DEMO_DIR/observer-keys" >/dev/null
  chmod 600 "$DEMO_DIR/observer-keys/identity.json"
fi

if [[ ! -f "$DEMO_DIR/ca.crt" || ! -f "$DEMO_DIR/tls.crt" || ! -f "$DEMO_DIR/tls.key" ]]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout "$DEMO_DIR/ca.key" -out "$DEMO_DIR/ca.crt" \
    -days 30 -nodes -subj "/CN=PQPN Demo Root CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout "$DEMO_DIR/tls.key" -out "$DEMO_DIR/tls.csr" \
    -nodes -subj "/CN=localhost" 2>/dev/null
  cat > "$DEMO_DIR/tls.ext" <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EXT
  openssl x509 -req -in "$DEMO_DIR/tls.csr" \
    -CA "$DEMO_DIR/ca.crt" -CAkey "$DEMO_DIR/ca.key" -CAcreateserial \
    -out "$DEMO_DIR/tls.crt" -days 30 -extfile "$DEMO_DIR/tls.ext" 2>/dev/null
  rm -f "$DEMO_DIR/tls.csr" "$DEMO_DIR/tls.ext"
fi

FF_PROFILE_ARGS=()
FF_TRUST_NOTE=""
if command -v certutil >/dev/null 2>&1; then
  mkdir -p "$DEMO_DIR/firefox-profile"
  if [[ ! -f "$DEMO_DIR/firefox-profile/cert9.db" ]]; then
    certutil -N --empty-password -d "sql:$DEMO_DIR/firefox-profile" >/dev/null
  fi
  certutil -D -n "PQPN Demo Root CA" -d "sql:$DEMO_DIR/firefox-profile" 2>/dev/null || true
  certutil -A -n "PQPN Demo Root CA" -t "C,," -i "$DEMO_DIR/ca.crt" -d "sql:$DEMO_DIR/firefox-profile"
  FF_PROFILE_ARGS=(--firefox-profile "$DEMO_DIR/firefox-profile")
  FF_TRUST_NOTE="  Demo Root CA pre-trusted in: $DEMO_DIR/firefox-profile"
else
  FF_PROFILE_ARGS=(--start-url "https://127.0.0.1:$PORT/pqpn/v1/proxy/status")
  FF_TRUST_NOTE="  certutil not found; trust $DEMO_DIR/ca.crt or accept the cert at https://127.0.0.1:$PORT/pqpn/v1/proxy/status"
fi

if [[ ! -f "$DEMO_DIR/token.txt" || ! -f "$DEMO_DIR/browser-tokens.txt" ]]; then
  TOKEN_OUT="$("$PQPN" browser-token)"
  RAW_TOKEN="$(printf '%s\n' "$TOKEN_OUT" | sed -n 's/^Token (extension):[[:space:]]*//p')"
  DIGEST="$(printf '%s\n' "$TOKEN_OUT" | sed -n 's/^Digest (server):[[:space:]]*//p')"
  printf '%s\n' "$RAW_TOKEN" > "$DEMO_DIR/token.txt"
  printf '%s\n' "$DIGEST" > "$DEMO_DIR/browser-tokens.txt"
else
  RAW_TOKEN="$(cat "$DEMO_DIR/token.txt")"
fi

GW_PEER_ID="$("$PQPN" peer-id --identity "$DEMO_DIR/keys/identity.json")"
ADMIN_PEER_ID="$("$PQPN" peer-id --identity "$DEMO_DIR/admin-keys/identity.json")"
OBSERVER_PEER_ID="$("$PQPN" peer-id --identity "$DEMO_DIR/observer-keys/identity.json")"
CERT_SHA256="$(openssl x509 -in "$DEMO_DIR/tls.crt" -outform DER | sha256sum | awk '{print $1}')"

cat > "$DEMO_DIR/server.toml" <<EOF
join_dir = "$DEMO_DIR/join"
EOF
chmod 600 "$DEMO_DIR/server.toml"

cat > "$DEMO_DIR/admin.toml" <<EOF
server = "127.0.0.1:$PORT"
sni = "localhost"
server_peer_id = "$GW_PEER_ID"
identity = "$DEMO_DIR/admin-keys/identity.json"
ca_cert = "$DEMO_DIR/ca.crt"
EOF
chmod 600 "$DEMO_DIR/admin.toml"

cat > "$DEMO_DIR/xdg-config/pqpn/demo-admin.toml" <<EOF
server = "127.0.0.1:$PORT"
sni = "localhost"
server_peer_id = "$GW_PEER_ID"
identity = "$DEMO_DIR/admin-keys/identity.json"
ca_cert = "$DEMO_DIR/ca.crt"
suite = "768"
EOF
chmod 600 "$DEMO_DIR/xdg-config/pqpn/demo-admin.toml"

cat > "$DEMO_DIR/xdg-config/pqpn/demo-observer.toml" <<EOF
server = "127.0.0.1:$PORT"
sni = "localhost"
server_peer_id = "$GW_PEER_ID"
identity = "$DEMO_DIR/observer-keys/identity.json"
ca_cert = "$DEMO_DIR/ca.crt"
suite = "768"
EOF
chmod 600 "$DEMO_DIR/xdg-config/pqpn/demo-observer.toml"

PROFILE_JSON_NOTE="$DEMO_DIR/profile.json (Local Demo Gateway + Local Demo Gateway (Admin))"
MLDSA_MOD="$SCRIPT_DIR/node_modules/@webpqc/mldsa/esm/mod.js"
if command -v node >/dev/null 2>&1 && [[ -f "$MLDSA_MOD" ]]; then
  node --input-type=module -e '
import fs from "node:fs";
import { pathToFileURL } from "node:url";

const [outPath, port, token, certSha256, serverPeerId, ipaServer, adminKeyPath, adminPeerId, observerKeyPath, observerPeerId, mldsaModPath] =
  process.argv.slice(1);
const { deriveMlDsa65KeyPair } = await import(pathToFileURL(mldsaModPath).href);
const deriveIdentity = async (keyPath, peerId) => {
  const key = JSON.parse(fs.readFileSync(keyPath, "utf8"));
  const [pk, sk] = await deriveMlDsa65KeyPair(Buffer.from(key.seed_hex, "hex"));
  return {
    suite: 1,
    sigAlgId: 1,
    pkHex: Buffer.from(pk).toString("hex"),
    skHex: Buffer.from(sk).toString("hex"),
    peerId,
  };
};

const base = {
  host: "127.0.0.1",
  port: Number(port),
  token,
  tlsCertSha256: certSha256,
  httpsOnly: true,
  ipaServer,
  serverPeerId,
};
const profiles = [
  {
    id: "local-demo",
    name: "Local Demo Gateway",
    ...base,
    clientIdentity: await deriveIdentity(observerKeyPath, observerPeerId),
    active: true,
  },
  {
    id: "local-demo-admin",
    name: "Local Demo Gateway (Admin)",
    ...base,
    clientIdentity: await deriveIdentity(adminKeyPath, adminPeerId),
    active: false,
  },
];
fs.writeFileSync(outPath, JSON.stringify(profiles, null, 2) + "\n", { mode: 0o600 });
' "$DEMO_DIR/profile.json" "$PORT" "$RAW_TOKEN" "$CERT_SHA256" "$GW_PEER_ID" "${PQPN_DEMO_IPA_SERVER:-}" "$DEMO_DIR/admin-keys/identity.json" "$ADMIN_PEER_ID" "$DEMO_DIR/observer-keys/identity.json" "$OBSERVER_PEER_ID" "$MLDSA_MOD"
  chmod 600 "$DEMO_DIR/profile.json"
elif $LAUNCH_FIREFOX; then
  echo "Error: Firefox demo requires Node.js and browser/node_modules (run: cd browser && npm install)" >&2
  exit 1
else
  PROFILE_JSON_NOTE="(skipped: run 'cd browser && npm install' for Firefox profile.json)"
fi

cat <<EOF

====================================================================
PQPN Interactive Demo Gateway (Browser & Desktop)
====================================================================
  Gateway host:     127.0.0.1
  Gateway port:     $PORT
  Access token:     $RAW_TOKEN
  Gateway PeerId:   $GW_PEER_ID
  Admin PeerId:     $ADMIN_PEER_ID
  Observer PeerId:  $OBSERVER_PEER_ID
  Admin profile:    $DEMO_DIR/admin.toml
  Desktop profiles: $DEMO_DIR/xdg-config/pqpn/{demo-admin,demo-observer}.toml
  TLS cert SHA256:  $CERT_SHA256
  Demo Root CA:     $DEMO_DIR/ca.crt
  Profile JSON:     $PROFILE_JSON_NOTE
  State dir:        $DEMO_DIR
$FF_TRUST_NOTE

Manage the running demo gateway via CLI:
  $PQPN manage -c "$DEMO_DIR/admin.toml" info
  $PQPN manage -c "$DEMO_DIR/admin.toml" stats

In another terminal, launch the desktop editor + Gateway Admin pane:
  PATH="$PQPN_DIR:\$PATH" PQPN_BIN="$PQPN" XDG_CONFIG_HOME="$DEMO_DIR/xdg-config" ./desktop/pqpn-editor

In another terminal, launch Firefox with the pre-configured profile:
  ./browser/run-firefox.sh --seed-profile "$DEMO_DIR/profile.json" ${FF_PROFILE_ARGS[*]}
====================================================================

EOF

if $SETUP_ONLY; then
  exit 0
fi

SERVER_ARGS=(
  server
  --config "$DEMO_DIR/server.toml"
  --listen "127.0.0.1:$PORT"
  --identity "$DEMO_DIR/keys/identity.json"
  --kem "$DEMO_DIR/keys/kem.json"
  --tls-cert "$DEMO_DIR/tls.crt"
  --tls-key "$DEMO_DIR/tls.key"
  --allow-peer "$ADMIN_PEER_ID"
  --allow-peer "$OBSERVER_PEER_ID"
  --admin-peer "$ADMIN_PEER_ID"
  --observer-peer "$OBSERVER_PEER_ID"
  --browser-proxy-tokens-file "$DEMO_DIR/browser-tokens.txt"
)
if $ALLOW_LOOPBACK; then
  SERVER_ARGS+=(--allow-cidr "127.0.0.0/8")
fi
if $ALLOW_ANY_ADMIN; then
  SERVER_ARGS+=(--allow-any-admin)
fi
if $ALLOW_ANY_OBSERVER; then
  SERVER_ARGS+=(--allow-any-observer)
fi

if $LAUNCH_FIREFOX || $LAUNCH_DESKTOP; then
  "$PQPN" "${SERVER_ARGS[@]}" &
  GW_PID=$!
  EDITOR_PID=""
  cleanup() {
    [[ -n "$EDITOR_PID" ]] && kill "$EDITOR_PID" 2>/dev/null || true
    kill "$GW_PID" 2>/dev/null || true
  }
  trap cleanup EXIT INT TERM
  sleep 1
  if $LAUNCH_FIREFOX && $LAUNCH_DESKTOP; then
    PQPN_BIN="$PQPN" XDG_CONFIG_HOME="$DEMO_DIR/xdg-config" \
      "$REPO_ROOT/desktop/pqpn-editor" "${DESKTOP_ARGS[@]}" &
    EDITOR_PID=$!
    "$SCRIPT_DIR/run-firefox.sh" --apps "$APPS" --seed-profile "$DEMO_DIR/profile.json" "${FF_PROFILE_ARGS[@]}"
  elif $LAUNCH_DESKTOP; then
    PQPN_BIN="$PQPN" XDG_CONFIG_HOME="$DEMO_DIR/xdg-config" \
      "$REPO_ROOT/desktop/pqpn-editor" "${DESKTOP_ARGS[@]}"
  else
    "$SCRIPT_DIR/run-firefox.sh" --apps "$APPS" --seed-profile "$DEMO_DIR/profile.json" "${FF_PROFILE_ARGS[@]}"
  fi
else
  exec "$PQPN" "${SERVER_ARGS[@]}"
fi
