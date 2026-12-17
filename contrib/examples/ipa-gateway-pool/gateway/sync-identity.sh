#!/bin/sh
# Copy the pool identity from the first gateway to another node. Run on gw1 as
# root; the file is a secret, so use a channel you trust (or seal them with
# `kuipa protect` and distribute the blobs).
set -eu
node=${1:?usage: $0 gateway-host}
scp -p /etc/pqpn/identity.json "root@$node:/etc/pqpn/"
ssh "root@$node" 'chown pqpn:pqpn /etc/pqpn/identity.json &&
    chmod 0600 /etc/pqpn/identity.json &&
    systemctl restart pqpn-server.service'
