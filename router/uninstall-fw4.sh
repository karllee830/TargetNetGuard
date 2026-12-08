#!/bin/sh
# Remove the fw4 (nftables) router guard, any dnsmasq domain blocks, and
# reload fw4. This lifts the protection.
set -eu

if [ -x /etc/target-net-guard/dnsmasq-guard.sh ]; then
    /etc/target-net-guard/dnsmasq-guard.sh --remove || true
fi

rm -f /etc/nftables.d/90-target-net-guard.nft
fw4 reload
rm -rf /etc/target-net-guard
echo 'Router guard removed.'
