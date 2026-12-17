#!/bin/sh
# One-time FreeIPA setup for CI runner admission. Run on an IPA server as admin.
# A second trust level (PR runners) repeats the group and DNS-free parts with
# ci-runners-pr and the .pr.ci.ipa.test suffix.
set -eu

kinit admin

# Runners are hosts in this group. The voucher names it (see issue-voucher.sh).
ipa hostgroup-add ci-runners --desc "Release CI runners (ephemeral)"
ipa automember-add ci-runners --type=hostgroup
ipa automember-add-condition ci-runners --type=hostgroup \
    --key=fqdn --inclusive-regex='^runner-.*\.rel\.ci\.ipa\.test$'

# Names the jobs use; the gateway pushes IPA DNS to the runners.
ipa dnsrecord-add ipa.test artifacts --a-rec 10.20.5.10
ipa dnsrecord-add ipa.test git --a-rec 10.20.5.11

# Voucher issuer key. Keep voucher.jwk and voucher.quota on the controller
# only (see controller/issue-voucher.sh); voucher.pub goes to every IPA server.
kuipa-voucher keygen --key voucher.jwk > voucher.pub
# The quota counts every voucher ever signed, not the live ones: raise it with
# the same command as runners are created.
kuipa-voucher quota --quota voucher.quota --limit 100000
# On every IPA server, as root:
#   kuipad add-voucher-key --file voucher.pub
