#!/bin/sh
# Generate /etc/nftables.d/90-target-net-guard.nft for OpenWrt fw4 (nftables)
# to reject direct egress to the protected networks from LAN clients (forward)
# and the router itself / Clash DIRECT outbound (output).
#
# - TPROXY intercepts LAN TCP/UDP in prerouting (mangle) and delivers it to
#   the local listener (input), so proxied traffic never enters forward.
# - Clash-to-proxy traffic targets the proxy server IP, not these CIDRs.
# - Allows `lo` (local TPROXY rerouting) and `$TUN_IFACE` (TUN / Mix mode).
# - Runs at priority -5, ahead of fw4's flow_offloading (priority 0).
#
#   target-net-guard-fw4.sh           generate, validate, and reload fw4
#   target-net-guard-fw4.sh --check   validate the networks file with nft -c
#                                     and print the generated ruleset snippet
set -eu

NETWORKS_FILE=${NETWORKS_FILE:-/etc/target-net-guard/networks}
TUN_IFACE=${TUN_IFACE:-utun}
OUT=${NFT_OUT:-/etc/nftables.d/90-target-net-guard.nft}
TAG=target-net-guard
TMP="/tmp/${TAG}-fw4.$$.nft"
STAGE="${OUT}.new.$$"
BAK="/tmp/${TAG}-fw4.bak.$$"

cleanup() {
    rm -f "$TMP" "$STAGE" "$BAK"
}
trap cleanup EXIT

networks=$(sed -e 's/#.*//' -e 's/[[:space:]]//g' "$NETWORKS_FILE" | grep -v '^$' || true)
if [ -z "$networks" ]; then
    echo "$TAG: no networks in $NETWORKS_FILE" >&2
    exit 1
fi

v4=''
v6=''
for net in $networks; do
    # Require numeric address/prefix so nft never falls back to DNS resolution.
    case $net in
        */*) ;;
        *)
            echo "$TAG: not a network (missing /prefix): $net" >&2
            exit 1
            ;;
    esac
    case $net in
        *[!0-9a-fA-F.:/]*)
            echo "$TAG: invalid characters in network: $net" >&2
            exit 1
            ;;
    esac
    case $net in
        *:*) v6="${v6}${v6:+, }$net" ;;
        *) v4="${v4}${v4:+, }$net" ;;
    esac
done

{
    echo "# Managed by TargetNetGuard. Generated from $NETWORKS_FILE."
    echo "# Priority -5 runs before fw4 flow_offloading (priority 0) and default rules."
    echo ""
    if [ -n "$v4" ]; then
        echo "set target_net_guard_v4 {"
        echo "	type ipv4_addr"
        echo "	flags interval"
        echo "	auto-merge"
        echo "	elements = { $v4 }"
        echo "}"
        echo ""
    fi
    if [ -n "$v6" ]; then
        echo "set target_net_guard_v6 {"
        echo "	type ipv6_addr"
        echo "	flags interval"
        echo "	auto-merge"
        echo "	elements = { $v6 }"
        echo "}"
        echo ""
    fi
    echo "chain target_net_guard_forward {"
    echo "	type filter hook forward priority -5; policy accept;"
    [ -n "$v4" ] && echo "	oifname != \"$TUN_IFACE\" ip daddr @target_net_guard_v4 counter reject comment \"$TAG\""
    [ -n "$v6" ] && echo "	oifname != \"$TUN_IFACE\" ip6 daddr @target_net_guard_v6 counter reject comment \"$TAG\""
    echo "}"
    echo ""
    echo "chain target_net_guard_output {"
    echo "	type filter hook output priority -5; policy accept;"
    [ -n "$v4" ] && echo "	oifname != \"lo\" oifname != \"$TUN_IFACE\" ip daddr @target_net_guard_v4 counter reject comment \"$TAG\""
    [ -n "$v6" ] && echo "	oifname != \"lo\" oifname != \"$TUN_IFACE\" ip6 daddr @target_net_guard_v6 counter reject comment \"$TAG\""
    echo "}"
} > "$TMP"

# Dry-run validate with nft before touching /etc/nftables.d or live rules.
if ! { echo "table inet tng_check_$$ {"; cat "$TMP"; echo "}"; } | nft -c -f -; then
    echo "$TAG: nft validation failed; existing rules unchanged" >&2
    exit 1
fi

if [ "${1:-}" = --check ]; then
    cat "$TMP"
    exit 0
fi

had_old=''
if [ -f "$OUT" ]; then
    cp -p "$OUT" "$BAK"
    had_old=1
fi
cp "$TMP" "$STAGE"
chmod 644 "$STAGE"
mv "$STAGE" "$OUT"

if ! fw4 check; then
    echo "$TAG: fw4 check failed; restoring previous config" >&2
    if [ -n "$had_old" ]; then
        cp -p "$BAK" "$OUT"
    else
        rm -f "$OUT"
    fi
    exit 1
fi
fw4 reload
