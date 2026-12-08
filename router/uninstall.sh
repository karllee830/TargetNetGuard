#!/bin/sh
# Remove the router guard and all of its firewall rules. This lifts the
# protection.
set -eu

uci -q delete firewall.target_net_guard || true
uci commit firewall

for tool in iptables ip6tables; do
    for chain in FORWARD OUTPUT; do
        "$tool" -w 5 -S "$chain" | grep -- '--comment target-net-guard ' | while read -r rule; do
            # shellcheck disable=SC2046 # the rule spec must be split into words
            "$tool" -w 5 -D $(echo "$rule" | sed 's/^-A //')
        done
    done
done

rm -f /data/target-net-guard.sh /data/target-net-guard.networks /data/target-net-guard-uninstall.sh
echo 'Router guard removed.'
