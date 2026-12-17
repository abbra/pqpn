#!/bin/sh
# usage: onboard.sh <name> [days]      (on an IPA host, after `kinit admin`)
# Creates the contractor's IPA account, expiring in <days> (default 30), then
# prints what the contractor and the gateway admin do next.
set -eu
name=${1:?usage: onboard.sh <name> [days]}
days=${2:-30}
realm=IPA.TEST
case $name in *[!a-z0-9_-]* | '') echo "bad name: $name" >&2; exit 2 ;; esac
expiry=$(date -u -d "+$days days" +%Y%m%d%H%M%SZ)

ipa group-show contractors >/dev/null 2>&1 ||
    ipa group-add contractors --desc "External contractors (PQPN contractor gateway)"

# --random prints a one-time password; the account must change it at first login.
ipa user-add "$name" --first "$name" --last Contractor \
    --principal-expiration="$expiry" --random
ipa group-add-member contractors --users "$name"

cat <<MSG

== 1. Give $name the random password above (out of band) and this client.toml,
      to be saved as ~/.config/pqpn/project.toml:

MSG
cat "$(dirname "$0")/../clients/client.toml"
cat <<MSG

== 2. $name runs the one-time laptop setup from the docs page (kinit, keygen,
      kuipa seal, ... ) with seal lifetime --expires $days, then sends back the
      printed peer-id.

== 3. On the contractor gateway, as root:

   pqpn authorize <PEER_ID> --name $name --principal $name@$realm \\
       --config /etc/pqpn/server.toml
   echo "/usr/local/sbin/offboard.sh $name --now" | at "$(date -d "+$days days" '+%H:%M %Y-%m-%d')"
MSG
