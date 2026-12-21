#!/bin/sh
# End-to-end test of the fronting-proxy examples in contrib/examples/fronting-proxy/.
#
# For each proxy (default: all) the example config is rendered with local ports
# and paths, started in a rootless podman container on the host network, and a
# real `pqpn server` is put behind it. Then:
#   * `pqpn connect --netns` must complete the handshake (pqpn0 gets an address);
#   * 20 MiB are downloaded and 20 MiB uploaded through the tunnel (proxy mode)
#     and compared by SHA-256, which fails if the proxy buffers or stalls the
#     full-duplex HTTP/2 stream;
#   * L7 only: a non-/pqpn/v1/ path is answered 404, and the outer TLS
#     negotiates X25519MLKEM768;
#   * L4 only: a source outside proxy_protocol_from gets no PROXY header read,
#     so a proxied connection from it must fail (no address spoofing);
#   * with IDLE_SECS=N, the tunnel idles N seconds and must still carry data
#     (catches proxy idle timeouts; default 0 skips it).
#
# CLIENT_CA=1 admits by ML-DSA client certificate instead of the allowlist.
# Usage: fronting_proxy_e2e.sh [nginx-l4 nginx-l7 nginx-l7-unix haproxy-l4 haproxy-l7 envoy-l4 envoy caddy]
# Needs podman, openssl, curl, python3 and network access to pull images.
set -eu
BIN=${BIN:-target/release/pqpn}
case $BIN in /*) ;; *) BIN=$PWD/$BIN ;; esac
EX=$(cd "$(dirname "$0")/../../../contrib/examples/fronting-proxy" && pwd)
NGINX_IMAGE=${NGINX_IMAGE:-docker.io/library/nginx:1.31}
HAPROXY_IMAGE=${HAPROXY_IMAGE:-docker.io/library/haproxy:3.5}
ENVOY_IMAGE=${ENVOY_IMAGE:-docker.io/envoyproxy/envoy:v1.34-latest}
CADDY_IMAGE=${CADDY_IMAGE:-docker.io/library/caddy:2.11}
GWPORT=18444 PPORT=18443 SOCKS=11080 WEB=18080
NAME=vpn.example.com

# podman keeps its storage under $HOME; the test points HOME at a scratch dir.
RH=$HOME RX=${XDG_CONFIG_HOME-}
pm() (
    HOME=$RH
    if [ -n "$RX" ]; then XDG_CONFIG_HOME=$RX; else unset XDG_CONFIG_HOME; fi
    export HOME
    exec podman "$@"
)

T=$(mktemp -d)
PIDS=
CTR=
cleanup() {
    [ -n "$CTR" ] && pm rm -f "$CTR" >/dev/null 2>&1
    [ -n "$PIDS" ] && kill $PIDS 2>/dev/null
    rm -rf "$T"
}
trap cleanup EXIT
export XDG_CONFIG_HOME="$T/cfg" HOME="$T/home"
mkdir -p "$HOME" "$T/px"

# Outer (proxy) certificate, and the combined PEM HAProxy wants.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
    -subj "/CN=$NAME" -addext "subjectAltName=DNS:$NAME" -addext "basicConstraints=critical,CA:FALSE" \
    -keyout "$T/px/outer.key" -out "$T/px/outer.pem" 2>/dev/null
cat "$T/px/outer.pem" "$T/px/outer.key" >"$T/px/outer-combined.pem"
chmod 644 "$T/px/"*   # the container user is not the file owner

# Gateway keys, one client, and a loopback-only destination for the data test.
$BIN init server --hostname "$NAME" --listen "127.0.0.1:$GWPORT" --mtu 1400 >/dev/null
SRV_ID=$($BIN peer-id --identity "$XDG_CONFIG_HOME/pqpn/identity.json")
$BIN init client --server "127.0.0.1:$PPORT" --sni "$NAME" --server-peer-id "$SRV_ID" \
    --name work --netns >/dev/null
if [ "${CLIENT_CA:-0}" = 1 ]; then
    # Admit by ML-DSA client certificate (client_ca) instead of the allowlist.
    # The chain travels inside the tunnel, so it must work behind L7 proxies.
    (cd "$T" && openssl genpkey -algorithm ML-DSA-65 -out ca.key \
        && openssl req -x509 -new -key ca.key -subj /CN=CA -days 2 -out ca.pem \
            -addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign \
        && openssl genpkey -algorithm ML-DSA-65 -out client.key \
        && openssl req -new -key client.key -subj /CN=work.ipa.test -out client.csr \
        && openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -set_serial 1 -days 2 -out client.pem) 2>/dev/null \
        || { echo "openssl without ML-DSA certificate support" >&2; exit 1; }
    cp "$T/client.key" "$XDG_CONFIG_HOME/pqpn/work/identity.json"
    printf 'client_cert = "%s"\n' "$T/client.pem" >>"$XDG_CONFIG_HOME/pqpn/work.toml"
    CA_TOML=$(printf 'client_ca = "%s"\nallowed_san_suffixes = [".ipa.test"]\n' "$T/ca.pem")
else
    $BIN authorize "$($BIN peer-id --identity "$XDG_CONFIG_HOME/pqpn/work/identity.json")" --name work >/dev/null
fi
cp "$XDG_CONFIG_HOME/pqpn/cert.pem" "$T/px/gw-cert.pem"
chmod 644 "$T/px/gw-cert.pem"
cp "$XDG_CONFIG_HOME/pqpn/server.toml" "$T/server.toml.base"
printf 'allow_cidrs = ["127.0.0.1/32"]\n' >>"$T/server.toml.base"
[ -n "${CA_TOML-}" ] && printf '%s\n' "$CA_TOML" >>"$T/server.toml.base"

# Local web service reached through the tunnel: GET /data.bin, POST -> sha256.
head -c 20971520 /dev/urandom >"$T/data.bin"
cat >"$T/web.py" <<'PY'
import hashlib, http.server, sys
root = sys.argv[1]
class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k): super().__init__(*a, directory=root, **k)
    def do_POST(self):
        h, left = hashlib.sha256(), int(self.headers["Content-Length"])
        while left:
            b = self.rfile.read(min(65536, left)); h.update(b); left -= len(b)
        out = h.hexdigest().encode()
        self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers()
        self.wfile.write(out)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
PY
python3 "$T/web.py" "$T" "$WEB" &
PIDS="$!"
SUM=$(sha256sum "$T/data.bin" | cut -d' ' -f1)

# Substitutions shared by every render: certificate paths, upstream address.
common_sed() {
    printf '%s\n' \
        "s#/etc/pki/tls/certs/vpn.example.com.pem#/px/outer.pem#g" \
        "s#/etc/pki/tls/private/vpn.example.com.key#/px/outer.key#g" \
        "s#/etc/haproxy/vpn.example.com.pem#/px/outer-combined.pem#g" \
        "s#/etc/pqpn/cert.pem#/px/gw-cert.pem#g" \
        "s#10\\.20\\.1\\.1[12]:8444#127.0.0.1:$GWPORT#g" \
        "s#address: 10\\.20\\.1\\.1[12], port_value: 8444#address: 127.0.0.1, port_value: $GWPORT#g" \
        "s#127\\.0\\.0\\.1:8444#127.0.0.1:$GWPORT#g" \
        "s#vpn\\.example\\.com:8444#vpn.example.com:$GWPORT#g" \
        's#\$remote_addr;#203.0.113.7;#' \
        's#%\[src\]#203.0.113.7#' \
        's#%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%#203.0.113.7#' \
        's#{remote_host}#203.0.113.7#'
}

# prepare <proxy>: write $T/px/conf; set MODE (l4|l7), IMAGE, RUN (container argv).
prepare() {
    case $1 in
    nginx-l4)
        MODE=l4 IMAGE=$NGINX_IMAGE RUN="nginx -c /px/conf -g 'daemon off;'"
        { echo 'events {}'; sed -e "s/listen 443;/listen $PPORT;/" "$EX/proxy/nginx-l4.conf" | sed -f "$T/common.sed"; } >"$T/px/conf" ;;
    nginx-l7)
        MODE=l7 IMAGE=$NGINX_IMAGE RUN="nginx -c /px/conf -g 'daemon off;'"
        { echo 'events {} http {'; sed -e "s/listen 443 ssl;/listen $PPORT ssl;/" "$EX/proxy/nginx-l7.conf" | sed -f "$T/common.sed"; echo '}'; } >"$T/px/conf" ;;
    nginx-l7-unix)
        MODE=l7 IMAGE=$NGINX_IMAGE RUN="nginx -c /px/conf -g 'daemon off;'"
        { echo 'events {} http {'; sed -e "s/listen 443 ssl;/listen $PPORT ssl;/" -e "s#/run/pqpn/gateway.sock#/px/gw.sock#" "$EX/proxy/nginx-l7-unix.conf" | sed -f "$T/common.sed"; echo '}'; } >"$T/px/conf" ;;
    haproxy-l4)
        MODE=l4 IMAGE=$HAPROXY_IMAGE RUN="haproxy -f /px/conf"
        sed -e "s/bind :443/bind :$PPORT/" "$EX/proxy/haproxy-l4.cfg" | sed -f "$T/common.sed" >"$T/px/conf" ;;
    haproxy-l7)
        MODE=l7 IMAGE=$HAPROXY_IMAGE RUN="haproxy -f /px/conf"
        sed -e "s/bind :443/bind :$PPORT/" "$EX/proxy/haproxy-l7.cfg" | sed -f "$T/common.sed" >"$T/px/conf" ;;
    envoy)
        MODE=l7 IMAGE=$ENVOY_IMAGE RUN="envoy -c /px/conf.yaml --log-level warn"
        sed -e "s/port_value: 443 /port_value: $PPORT /" "$EX/proxy/envoy.yaml" | sed -f "$T/common.sed" >"$T/px/conf.yaml" ;;
    envoy-l4)
        MODE=l4 IMAGE=$ENVOY_IMAGE RUN="envoy -c /px/conf.yaml --log-level warn"
        sed -e "s/port_value: 443 /port_value: $PPORT /" "$EX/proxy/envoy-l4.yaml" | sed -f "$T/common.sed" >"$T/px/conf.yaml" ;;
    caddy)
        MODE=l7 IMAGE=$CADDY_IMAGE RUN="caddy run --config /px/conf --adapter caddyfile"
        {
            printf '{\n\tauto_https disable_redirects\n}\n'
            sed -e "s/^$NAME {/$NAME:$PPORT {\n\ttls \/px\/outer.pem \/px\/outer.key/" "$EX/proxy/Caddyfile" | sed -f "$T/common.sed"
        } >"$T/px/conf" ;;
    *) echo "unknown proxy $1" >&2; exit 2 ;;
    esac
}

fail() { echo "FAIL [$P]: $*" >&2; [ -n "$CTR" ] && pm logs "$CTR" 2>&1 | tail -15 >&2; tail -5 "$T/gw.log" "$T/client.log" 2>/dev/null >&2; exit 1; }

run_one() {
    P=$1
    prepare "$P"
    # Gateway for this mode: L4 needs the PROXY header option, L7 must not have it.
    cp "$T/server.toml.base" "$XDG_CONFIG_HOME/pqpn/server.toml"
    case $P in *-unix) sed -i "s#^listen = .*#listen = \"unix:$T/px/gw.sock\"#" "$XDG_CONFIG_HOME/pqpn/server.toml" ;; esac
    [ "$MODE" = l4 ] && printf 'proxy_protocol_from = ["127.0.0.1/32"]\n' >>"$XDG_CONFIG_HOME/pqpn/server.toml"
    [ "$MODE" = l7 ] && [ "$P" != nginx-l7-unix ] && printf 'forwarded_from = ["127.0.0.1/32"]\n' >>"$XDG_CONFIG_HOME/pqpn/server.toml"
    RUST_LOG=info $BIN server -q >"$T/gw.log" 2>&1 &
    GW=$!
    case $P in *-unix)
        for _ in $(seq 1 50); do [ -S "$T/px/gw.sock" ] && break; sleep 0.2; done
        # Production gives the proxy's group access; the container's nginx user is neither owner nor group here.
        chmod 666 "$T/px/gw.sock" ;;
    esac
    # The L7 client verifies the proxy's certificate; L4 sees the gateway's own.
    cp "$XDG_CONFIG_HOME/pqpn/work.toml" "$T/work.toml.orig"
    if [ "$MODE" = l7 ]; then echo "ca_cert = \"$T/px/outer.pem\"" >>"$XDG_CONFIG_HOME/pqpn/work.toml"; fi

    CTR=pqpn-fp-$P
    # shellcheck disable=SC2086
    pm run -d --rm --name "$CTR" --network host --add-host "$NAME:127.0.0.1" \
        -v "$T/px:/px:ro,z" "$IMAGE" sh -c "exec $RUN" >/dev/null
    for _ in $(seq 1 50); do (echo >"/dev/tcp/127.0.0.1/$PPORT") 2>/dev/null && break; sleep 0.2; done
    (echo >"/dev/tcp/127.0.0.1/$PPORT") 2>/dev/null || fail "proxy did not listen on $PPORT"

    echo "== $P: L3 handshake (--netns)"
    $BIN connect work -q -- sh -c 'ip -4 -o addr show pqpn0' >"$T/ns.log" 2>&1 || fail "netns connect: $(cat "$T/ns.log")"
    grep -q 'inet 10\.100\.' "$T/ns.log" || fail "pqpn0 not addressed: $(cat "$T/ns.log")"

    echo "== $P: 20 MiB down + 20 MiB up through the tunnel"
    $BIN connect work --proxy --proxy-listen "127.0.0.1:$SOCKS" -q >"$T/client.log" 2>&1 &
    CP=$!
    for _ in $(seq 1 50); do (echo >"/dev/tcp/127.0.0.1/$SOCKS") 2>/dev/null && break; sleep 0.2; done
    GOT=$(curl -sS --max-time 60 --socks5-hostname "127.0.0.1:$SOCKS" "http://127.0.0.1:$WEB/data.bin" | sha256sum | cut -d' ' -f1)
    [ "$GOT" = "$SUM" ] || fail "download corrupted or stalled"
    GOT=$(curl -sS --max-time 60 --socks5-hostname "127.0.0.1:$SOCKS" --data-binary "@$T/data.bin" "http://127.0.0.1:$WEB/up")
    [ "$GOT" = "$SUM" ] || fail "upload corrupted or stalled"
    if [ "${IDLE_SECS:-0}" -gt 0 ]; then
        echo "== $P: tunnel idle for ${IDLE_SECS}s, then reused"
        sleep "$IDLE_SECS"
        GOT=$(curl -sS --max-time 60 --socks5-hostname "127.0.0.1:$SOCKS" "http://127.0.0.1:$WEB/data.bin" | sha256sum | cut -d' ' -f1)
        [ "$GOT" = "$SUM" ] || fail "tunnel did not survive ${IDLE_SECS}s idle"
    fi
    kill $CP 2>/dev/null; wait $CP 2>/dev/null || true

    if [ "$MODE" = l7 ]; then
        echo "== $P: only /pqpn/v1/ is proxied; outer TLS is post-quantum"
        CODE=$(curl -sS --http2 --cacert "$T/px/outer.pem" --resolve "$NAME:$PPORT:127.0.0.1" \
            -o /dev/null -w '%{http_code}' "https://$NAME:$PPORT/other") || fail "curl /other"
        [ "$CODE" = 404 ] || fail "/other returned $CODE, want 404"
        echo | openssl s_client -connect "127.0.0.1:$PPORT" -servername "$NAME" -alpn h2 \
            -groups X25519MLKEM768 2>/dev/null | grep -q 'Negotiated TLS1.3 group: X25519MLKEM768' \
            || fail "outer TLS did not negotiate X25519MLKEM768"
    fi

    if [ "${CLIENT_CA:-0}" = 1 ]; then
        echo "== $P: client_ca admits the certificate holder and refuses the same key without it"
        grep -v '^client_cert' "$XDG_CONFIG_HOME/pqpn/work.toml" >"$XDG_CONFIG_HOME/pqpn/nocert.toml"
        if timeout 20 $BIN connect nocert -q -- true >"$T/neg.log" 2>&1; then fail "connected without a client certificate"; fi
        rm "$XDG_CONFIG_HOME/pqpn/nocert.toml"
    fi

    if [ "$MODE" = l7 ]; then
        echo "== $P: gateway logs the client address from X-Forwarded-For"
        grep "client authenticated" "$T/gw.log" | grep -q "client_ip=203.0.113.7" || fail "client_ip not taken from X-Forwarded-For"
    fi

    if [ "$MODE" = l4 ]; then
        echo "== $P: source outside proxy_protocol_from is not trusted"
        kill $GW 2>/dev/null; wait $GW 2>/dev/null || true
        sed -i 's#^proxy_protocol_from = .*#proxy_protocol_from = ["10.9.9.9/32"]#' "$XDG_CONFIG_HOME/pqpn/server.toml"
        $BIN server -q >"$T/gw.log" 2>&1 &
        GW=$!
        sleep 1
        if timeout 20 $BIN connect work -q -- true >"$T/neg.log" 2>&1; then fail "connect succeeded though the proxy is not trusted"; fi
    fi

    pm rm -f "$CTR" >/dev/null 2>&1; CTR=
    kill $GW 2>/dev/null; wait $GW 2>/dev/null || true
    cp "$T/work.toml.orig" "$XDG_CONFIG_HOME/pqpn/work.toml"
    echo "ok   $P"
}

common_sed >"$T/common.sed"
[ $# -gt 0 ] || set -- nginx-l4 nginx-l7 nginx-l7-unix haproxy-l4 haproxy-l7 envoy-l4 envoy caddy
for p in "$@"; do run_one "$p"; done
