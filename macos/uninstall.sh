#!/bin/sh
# Remove TargetNetGuard. This lifts the protection.
#
#   sudo uninstall.sh           keep config, logs and backups
#   sudo uninstall.sh --purge   also delete the install directory
set -eu

label=local.target-net-guard
anchor=$label
base='/Library/Application Support/TargetNetGuard'

if [ "$(id -u)" != 0 ]; then
    echo 'Run with sudo.' >&2
    exit 1
fi
purge=''
[ "${1:-}" = --purge ] && purge=1

launchctl bootout "system/$label" 2>/dev/null || true
rm -f "/Library/LaunchDaemons/$label.plist"

# Remove only this anchor's rules and only its own PF enable reference.
pfctl -a "$anchor" -F rules 2>/dev/null || true
if [ -f "$base/pf-token" ]; then
    pfctl -X "$(cat "$base/pf-token")" 2>/dev/null || true
    rm -f "$base/pf-token"
fi

tmp=$(mktemp /etc/pf.conf.tng.XXXXXX)
trap 'rm -f "$tmp"' EXIT
/usr/bin/awk '
    $0 == "# BEGIN TargetNetGuard" { omit = 1; next }
    $0 == "# END TargetNetGuard" { omit = 0; next }
    !omit { print }
' /etc/pf.conf > "$tmp"
if ! check=$(pfctl -nf "$tmp" 2>&1); then
    echo "The edited /etc/pf.conf does not parse; it was left unchanged:" >&2
    echo "$check" >&2
    exit 1
fi
chown root:wheel "$tmp"
chmod 644 "$tmp"
mv "$tmp" /etc/pf.conf
# The now-empty anchor stays attached to the live ruleset until the next PF
# reload; reloading here would also reload unrelated system and VPN rules.

if [ -n "$purge" ]; then
    rm -rf "$base"
    echo 'Uninstalled and removed the install directory.'
else
    echo "Uninstalled. Config, logs and backups are kept in: $base"
fi
