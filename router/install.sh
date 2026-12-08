#!/bin/sh
# Install or update the router guard. Run on the router (OpenWrt with
# ShellCrash) from a directory holding this script, target-net-guard.sh and
# the networks file:
#
#   sh install.sh NETWORKS_FILE
#
# Registers the guard as a firewall include so it is reapplied on every
# firewall start or reload. Does not stop or restart Clash.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
if [ $# -ne 1 ] || [ ! -f "$1" ]; then
    echo "Usage: sh $0 NETWORKS_FILE" >&2
    exit 2
fi

sh -n "$here/target-net-guard.sh"
# Reject a bad networks file before replacing the installed one.
echo 'Networks as iptables will apply them:'
NETWORKS_FILE=$1 sh "$here/target-net-guard.sh" --check
cp "$1" /data/target-net-guard.networks.new
mv /data/target-net-guard.networks.new /data/target-net-guard.networks
cp "$here/target-net-guard.sh" /data/target-net-guard.sh.new
chmod 755 /data/target-net-guard.sh.new
mv /data/target-net-guard.sh.new /data/target-net-guard.sh
cp "$here/uninstall.sh" /data/target-net-guard-uninstall.sh
chmod 755 /data/target-net-guard-uninstall.sh

/data/target-net-guard.sh

uci set firewall.target_net_guard=include
uci set firewall.target_net_guard.type='script'
uci set firewall.target_net_guard.path='/data/target-net-guard.sh'
uci set firewall.target_net_guard.family='any'
uci set firewall.target_net_guard.reload='1'
uci set firewall.target_net_guard.enabled='1'
uci commit firewall

echo 'Installed. Current rules:'
iptables -S | grep -- '--comment target-net-guard' || true
ip6tables -S | grep -- '--comment target-net-guard' || true
