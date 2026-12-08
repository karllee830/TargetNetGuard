#!/bin/sh
# Remove the fw4 (nftables) router guard and reload fw4. This lifts the
# protection.
set -eu

rm -f /etc/nftables.d/90-target-net-guard.nft
fw4 reload
rm -rf /etc/target-net-guard
echo 'Router guard removed.'
