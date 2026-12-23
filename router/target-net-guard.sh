#!/bin/sh
# Reject direct egress to the protected networks, from the router itself
# (OUTPUT) and from LAN clients (FORWARD), unless the packet leaves through
# the Clash TUN interface (or `lo` on OUTPUT for local TPROXY rerouting).
#
# TPROXY and TCP-redirect traffic from LAN clients is delivered to the local
# listener and never enters FORWARD; router-originated TPROXY traffic is
# policy-routed via `lo` into PREROUTING; TUN traffic leaves via $TUN_IFACE.
# When Clash is stopped, or a rule sends traffic DIRECT, packets head for the
# WAN and are rejected.
#
# Idempotent, so it can run on every firewall reload. New rules are added
# before stale ones are removed, leaving no gap.
#
#   target-net-guard.sh           apply the rules
#   target-net-guard.sh --check   validate the networks file and print the
#                                 networks as iptables will show them
set -eu

NETWORKS_FILE=${NETWORKS_FILE:-/data/target-net-guard.networks}
TUN_IFACE=${TUN_IFACE:-utun}
TAG=target-net-guard
# Per-run name, so overlapping runs do not flush each other's scratch chain.
SCRATCH="tng-n-$$"

networks=$(sed -e 's/#.*//' -e 's/[[:space:]]//g' "$NETWORKS_FILE" | grep -v '^$' || true)
if [ -z "$networks" ]; then
    echo "$TAG: no networks in $NETWORKS_FILE" >&2
    exit 1
fi

cleanup() {
    for tool in iptables ip6tables; do
        "$tool" -w 5 -F "$SCRATCH" 2>/dev/null || true
        "$tool" -w 5 -X "$SCRATCH" 2>/dev/null || true
    done
}
trap cleanup EXIT

# Prints the networks of one family in the form iptables reports them
# (host bits cleared, IPv6 compressed), so later comparisons are exact.
# Fails on any entry iptables cannot parse. Errors are checked explicitly:
# `set -e` is not reliable inside command substitution, and an empty result
# here would remove every rule.
normalize() {
    tool=$1
    family=$2
    count=0
    "$tool" -w 5 -N "$SCRATCH" 2>/dev/null || "$tool" -w 5 -F "$SCRATCH" || return 1
    for net in $networks; do
        case $net in
            *:*) [ "$family" = 6 ] || continue ;;
            *) [ "$family" = 4 ] || continue ;;
        esac
        count=$((count + 1))
        # Require address/prefix: iptables would resolve a bare host name via DNS.
        case $net in
            */*) ;;
            *)
                echo "$TAG: not a network (missing /prefix): $net" >&2
                return 1
                ;;
        esac
        if ! "$tool" -w 5 -A "$SCRATCH" -d "$net" -j RETURN 2>/dev/null; then
            echo "$TAG: invalid network: $net" >&2
            return 1
        fi
    done
    listing=$("$tool" -w 5 -S "$SCRATCH") || return 1
    "$tool" -w 5 -F "$SCRATCH" || return 1
    "$tool" -w 5 -X "$SCRATCH" || return 1
    result=$(printf '%s\n' "$listing" | sed -n 's/^-A .* -d \([^ ]*\) .*/\1/p')
    found=$(printf '%s\n' "$result" | grep -c . || true)
    if [ "$found" != "$count" ]; then
        echo "$TAG: read back $found of $count networks from $tool" >&2
        return 1
    fi
    printf '%s\n' "$result" | sort -u
}

apply() {
    tool=$1
    wanted=$2
    for net in $wanted; do
        if ! "$tool" -w 5 -C FORWARD -d "$net" ! -o "$TUN_IFACE" -m comment --comment "$TAG" -j REJECT 2>/dev/null; then
            "$tool" -w 5 -I FORWARD 1 -d "$net" ! -o "$TUN_IFACE" -m comment --comment "$TAG" -j REJECT
        fi
        # Insert REJECT before the `lo` ACCEPT exception so there is never a
        # fail-open window, then ensure `-o lo -j ACCEPT` precedes REJECT so
        # local TPROXY policy-routed packets (`fwmark -> dev lo`) reach PREROUTING.
        if ! "$tool" -w 5 -C OUTPUT -d "$net" ! -o "$TUN_IFACE" -m comment --comment "$TAG" -j REJECT 2>/dev/null; then
            "$tool" -w 5 -I OUTPUT 1 -d "$net" ! -o "$TUN_IFACE" -m comment --comment "$TAG" -j REJECT
        fi
        if ! "$tool" -w 5 -C OUTPUT -d "$net" -o lo -m comment --comment "$TAG" -j ACCEPT 2>/dev/null; then
            "$tool" -w 5 -I OUTPUT 1 -d "$net" -o lo -m comment --comment "$TAG" -j ACCEPT
        else
            # Repair ordering if REJECT ever ended up ahead of `-o lo -j ACCEPT`.
            lo_ln=$("$tool" -w 5 -S OUTPUT | awk -v d=" -d $net " -v t=" --comment $TAG " 'index($0, d) && index($0, t) && / -o lo / && / -j ACCEPT$/ {print NR; exit}')
            rj_ln=$("$tool" -w 5 -S OUTPUT | awk -v d=" -d $net " -v t=" --comment $TAG " 'index($0, d) && index($0, t) && / -j REJECT/ {print NR; exit}')
            if [ -n "$lo_ln" ] && [ -n "$rj_ln" ] && [ "$lo_ln" -gt "$rj_ln" ]; then
                "$tool" -w 5 -D OUTPUT -d "$net" -o lo -m comment --comment "$TAG" -j ACCEPT
                "$tool" -w 5 -I OUTPUT 1 -d "$net" -o lo -m comment --comment "$TAG" -j ACCEPT
            fi
        fi
    done

    # Drop tagged rules whose destination is no longer listed.
    for chain in FORWARD OUTPUT; do
        "$tool" -w 5 -S "$chain" | grep -- "--comment $TAG " | while read -r rule; do
            dest=$(echo "$rule" | sed -n 's/.* -d \([^ ]*\) .*/\1/p')
            keep=''
            for net in $wanted; do
                [ "$dest" = "$net" ] && keep=1
            done
            [ -n "$keep" ] && continue
            # shellcheck disable=SC2046 # the rule spec must be split into words
            "$tool" -w 5 -D $(echo "$rule" | sed 's/^-A //')
        done
    done
}

# Normalise both families before touching any rule, so a bad entry changes nothing.
v4=$(normalize iptables 4) || exit 1
v6=$(normalize ip6tables 6) || exit 1

if [ "${1:-}" = --check ]; then
    printf '%s\n' $v4 $v6
    exit 0
fi

apply iptables "$v4"
apply ip6tables "$v6"
