#!/bin/sh
# Install or update the router guard on OpenWrt with ShellCrash.
# Supports both fw4 (nftables, OpenWrt 22.03+) and fw3 (iptables, older
# OpenWrt); auto-detects the active firewall unless --fw4 or --fw3 is given:
#
#   sh install.sh [--fw4|--fw3] NETWORKS_FILE
#
# Does not stop or restart Clash.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
mode=''
case ${1:-} in
    --fw4) mode=fw4; shift ;;
    --fw3) mode=fw3; shift ;;
esac

if [ $# -ne 1 ] || [ ! -f "$1" ]; then
    echo "Usage: sh $0 [--fw4|--fw3] NETWORKS_FILE" >&2
    exit 2
fi
networks_file=$1

if [ -z "$mode" ]; then
    if command -v fw4 >/dev/null 2>&1 \
        && command -v nft >/dev/null 2>&1 \
        && [ -d /etc/nftables.d ] \
        && grep -q 'fw4' /etc/init.d/firewall 2>/dev/null; then
        mode=fw4
    else
        mode=fw3
    fi
fi

if [ "$mode" = fw4 ]; then
    sh -n "$here/target-net-guard-fw4.sh"
    sh -n "$here/uninstall-fw4.sh"
    echo 'Validating networks with nft (fw4 mode):'
    NETWORKS_FILE=$networks_file sh "$here/target-net-guard-fw4.sh" --check >/dev/null

    mkdir -p /etc/target-net-guard
    cp "$networks_file" /etc/target-net-guard/networks.new
    mv /etc/target-net-guard/networks.new /etc/target-net-guard/networks
    cp "$here/target-net-guard-fw4.sh" /etc/target-net-guard/apply.sh.new
    chmod 755 /etc/target-net-guard/apply.sh.new
    mv /etc/target-net-guard/apply.sh.new /etc/target-net-guard/apply.sh
    cp "$here/uninstall-fw4.sh" /etc/target-net-guard/uninstall.sh.new
    chmod 755 /etc/target-net-guard/uninstall.sh.new
    mv /etc/target-net-guard/uninstall.sh.new /etc/target-net-guard/uninstall.sh

    /etc/target-net-guard/apply.sh

    echo 'Installed (fw4/nftables). Current rules:'
    nft list set inet fw4 target_net_guard_v4 2>/dev/null || true
    nft list set inet fw4 target_net_guard_v6 2>/dev/null || true
    nft list chain inet fw4 target_net_guard_forward 2>/dev/null || true
    nft list chain inet fw4 target_net_guard_output 2>/dev/null || true
else
    sh -n "$here/target-net-guard.sh"
    sh -n "$here/uninstall.sh"
    # Reject a bad networks file before replacing the installed one.
    echo 'Networks as iptables will apply them (fw3 mode):'
    NETWORKS_FILE=$networks_file sh "$here/target-net-guard.sh" --check

    cp "$networks_file" /data/target-net-guard.networks.new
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

    echo 'Installed (fw3/iptables). Current rules:'
    iptables -S | grep -- '--comment target-net-guard' || true
    ip6tables -S | grep -- '--comment target-net-guard' || true
fi
