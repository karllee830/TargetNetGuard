#!/bin/sh
# Manage TargetNetGuard domain-level NXDOMAIN blocks inside OpenWrt dnsmasq.
#
# Writes a `# BEGIN TargetNetGuard` ... `# END TargetNetGuard` block of
# `local=/<domain>/` rules directly into /etc/dnsmasq.conf (keeping it inside
# procd's jail mount on OpenWrt 22.03+ while remaining compatible with 18.06).
#
# - Clients routed through ShellCrash have port 53 redirected to Clash (:1053),
#   bypassing dnsmasq completely.
# - When Clash is stopped, or for LAN clients excluded from Clash (e.g. MAC
#   filtering), dnsmasq answers NXDOMAIN for these domains without forwarding.
#
#   dnsmasq-guard.sh           apply domains and restart dnsmasq
#   dnsmasq-guard.sh --check   validate domains and dry-run `dnsmasq --test`
#   dnsmasq-guard.sh --remove  remove the managed block and restart dnsmasq
set -eu

DOMAINS_FILE=${DOMAINS_FILE:-/etc/target-net-guard/domains}
DNSMASQ_CONF=${DNSMASQ_CONF:-/etc/dnsmasq.conf}
TAG=target-net-guard-dns
BEGIN_MARKER='# BEGIN TargetNetGuard'
END_MARKER='# END TargetNetGuard'

STAGE="/tmp/${TAG}.stage.$$"
BAK="/tmp/${TAG}.bak.$$"
CLEAN="/tmp/${TAG}.clean.$$"
BLOCK="/tmp/${TAG}.block.$$"
NEW_CONF="${DNSMASQ_CONF}.new.$$"

cleanup() {
    rm -f "$STAGE" "$BAK" "$CLEAN" "$BLOCK" "$NEW_CONF"
}
trap cleanup EXIT

strip_managed_block() {
    src=$1
    dst=$2
    if [ ! -f "$src" ]; then
        : > "$dst"
        return 0
    fi
    awk -v begin="$BEGIN_MARKER" -v end="$END_MARKER" '
        $0 == begin {
            if (inside) { print "Nested TargetNetGuard markers in dnsmasq.conf" > "/dev/stderr"; exit 2 }
            inside = 1
            next
        }
        $0 == end {
            if (!inside) { print "Unmatched end marker in dnsmasq.conf" > "/dev/stderr"; exit 2 }
            inside = 0
            next
        }
        !inside {
            lines[++n] = $0
        }
        END {
            if (inside) { print "Unclosed TargetNetGuard marker in dnsmasq.conf" > "/dev/stderr"; exit 2 }
            while (n > 0 && lines[n] == "") n--
            for (i = 1; i <= n; i++) print lines[i]
        }
    ' "$src" > "$dst"
}

validate_active_configs() {
    for cfg in /var/etc/dnsmasq.conf*; do
        [ -f "$cfg" ] || continue
        dnsmasq --test -C "$cfg" >/dev/null 2>&1 || return 1
    done
    return 0
}

restart_dnsmasq() {
    if [ -x /etc/init.d/dnsmasq ]; then
        /etc/init.d/dnsmasq restart
    fi
}

mode=${1:-apply}

if [ "$mode" = --remove ]; then
    [ -f "$DNSMASQ_CONF" ] || exit 0
    strip_managed_block "$DNSMASQ_CONF" "$STAGE"
    if cmp -s "$DNSMASQ_CONF" "$STAGE"; then
        exit 0
    fi
    if ! dnsmasq --test -C "$STAGE" >/dev/null 2>&1; then
        echo "$TAG: edited $DNSMASQ_CONF failed dnsmasq --test; left unchanged" >&2
        dnsmasq --test -C "$STAGE" >&2 || true
        exit 1
    fi
    cp -p "$DNSMASQ_CONF" "$BAK"
    cp "$STAGE" "$NEW_CONF"
    chmod 644 "$NEW_CONF"
    mv "$NEW_CONF" "$DNSMASQ_CONF"
    if ! validate_active_configs; then
        echo "$TAG: active dnsmasq config failed test; restoring backup" >&2
        cp -p "$BAK" "$DNSMASQ_CONF"
        exit 1
    fi
    restart_dnsmasq
    exit 0
fi

if [ "$mode" != apply ] && [ "$mode" != --check ]; then
    echo "Usage: sh $0 [--check|--remove]" >&2
    exit 2
fi

if [ ! -f "$DOMAINS_FILE" ]; then
    echo "$TAG: domains file not found: $DOMAINS_FILE" >&2
    exit 1
fi

raw_domains=$(sed -e 's/#.*//' -e 's/[[:space:]]//g' "$DOMAINS_FILE" | tr 'A-Z' 'a-z' | grep -v '^$' | sort -u || true)
if [ -z "$raw_domains" ]; then
    echo "$TAG: no domains in $DOMAINS_FILE" >&2
    exit 1
fi

{
    echo "$BEGIN_MARKER"
    echo "# Managed by TargetNetGuard. Do not edit manually."
    for dom in $raw_domains; do
        case $dom in
            *[!a-z0-9.-]*|.*|*.|-*|*-|*..*|*.-*|*-.*)
                echo "$TAG: invalid domain: $dom" >&2
                exit 1
                ;;
            *.*) ;;
            *)
                echo "$TAG: not a valid domain (missing dot): $dom" >&2
                exit 1
                ;;
        esac
        echo "local=/$dom/"
    done
    echo "$END_MARKER"
} > "$BLOCK"

strip_managed_block "$DNSMASQ_CONF" "$CLEAN"
cat "$CLEAN" > "$STAGE"
if [ -s "$STAGE" ]; then
    printf '\n' >> "$STAGE"
fi
cat "$BLOCK" >> "$STAGE"

if ! dnsmasq --test -C "$STAGE" >/dev/null 2>&1; then
    echo "$TAG: dnsmasq --test failed; existing config unchanged" >&2
    dnsmasq --test -C "$STAGE" >&2 || true
    exit 1
fi

if [ "$mode" = --check ]; then
    printf '%s\n' "$raw_domains"
    exit 0
fi

had_old=''
if [ -f "$DNSMASQ_CONF" ]; then
    if cmp -s "$DNSMASQ_CONF" "$STAGE"; then
        exit 0
    fi
    cp -p "$DNSMASQ_CONF" "$BAK"
    had_old=1
fi

cp "$STAGE" "$NEW_CONF"
chmod 644 "$NEW_CONF"
mv "$NEW_CONF" "$DNSMASQ_CONF"

if ! validate_active_configs; then
    echo "$TAG: active dnsmasq config failed test; restoring previous config" >&2
    if [ -n "$had_old" ]; then
        cp -p "$BAK" "$DNSMASQ_CONF"
    else
        rm -f "$DNSMASQ_CONF"
    fi
    exit 1
fi

restart_dnsmasq
