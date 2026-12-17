#!/bin/sh
# First-boot / imaging step, run as root ON THE DEVICE, so the private key is
# born there and never travels. Idempotent: a second run keeps the existing key.
#
#   GATEWAY_PEER_ID=<64 hex> provision.sh [NAME]
#
# stdout is exactly one line, "<peer-id> <name>": collect these from all devices
# and feed them to gateway/authorized-peers.sh add. NAME defaults to the hostname.
set -eu

DIR=${PQPN_DIR:-/etc/pqpn}
USER_NAME=${PQPN_USER:-pqpn-edge}
GATEWAY_PEER_ID=${GATEWAY_PEER_ID:?set GATEWAY_PEER_ID}
NAME=${1:-$(hostname)}
here=$(dirname "$0")

case $GATEWAY_PEER_ID in
*[!0-9a-f]* | "") echo "GATEWAY_PEER_ID must be lowercase hex" >&2; exit 1 ;;
esac
[ ${#GATEWAY_PEER_ID} -eq 64 ] || { echo "GATEWAY_PEER_ID must be 64 hex digits" >&2; exit 1; }

umask 077
id "$USER_NAME" >/dev/null 2>&1 ||
    useradd --system --user-group --no-create-home --home-dir / --shell /usr/sbin/nologin "$USER_NAME"

mkdir -p "$DIR"
if [ ! -e "$DIR/identity.json" ]; then
    pqpn keygen --dir "$DIR" >&2
fi
rm -f "$DIR/kem.json"   # only gateways need an ML-KEM key; a client never uses it

sed "s/<GATEWAY_PEER_ID>/$GATEWAY_PEER_ID/" "$here/client.toml" >"$DIR/client.toml"
chmod 0644 "$DIR/client.toml"
chown "$USER_NAME" "$DIR/identity.json"
chmod 0600 "$DIR/identity.json"

echo "$(pqpn peer-id --identity "$DIR/identity.json") $NAME"
