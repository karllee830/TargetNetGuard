#!/bin/sh
# Build, install or upgrade the TargetNetGuard daemon.
#
#   sudo macos/install.sh path/to/config.json
#
# Re-run it after editing the config. Protection stays in place throughout:
# a stopped daemon leaves its fallback (block-only) rules loaded. If the new
# daemon does not report healthy, the previous install is restored.
set -eu

label=local.target-net-guard
base='/Library/Application Support/TargetNetGuard'
prev="$base/previous"
plist="/Library/LaunchDaemons/$label.plist"
here=$(cd "$(dirname "$0")" && pwd)

if [ "$(id -u)" != 0 ]; then
    echo 'Run with sudo.' >&2
    exit 1
fi
if [ $# -ne 1 ] || [ ! -f "$1" ]; then
    echo "Usage: sudo $0 CONFIG.json" >&2
    exit 2
fi
config=$1

# Build as the invoking user so the build directory is not root-owned.
builder=${SUDO_USER:-root}
sudo -u "$builder" swift build -c release --package-path "$here"
bin="$here/.build/release/target-net-guard"
"$bin" check-config --config "$config" >/dev/null

mkdir -p "$base" "$prev"
chown root:wheel "$base" "$prev"
chmod 755 "$base"
chmod 700 "$prev"
[ -f "$base/pf.conf.before" ] || cp -p /etc/pf.conf "$base/pf.conf.before"

# Keep what is installed now, for rollback.
had_binary=''
had_plist=''
for f in target-net-guard config.json blocked.pf uninstall.sh launchd.plist; do
    rm -f "$prev/$f"
done
if [ -f "$base/target-net-guard" ]; then
    cp -p "$base/target-net-guard" "$prev/target-net-guard"
    had_binary=1
fi
for f in config.json blocked.pf uninstall.sh; do
    if [ -f "$base/$f" ]; then cp -p "$base/$f" "$prev/$f"; fi
done
if [ -f "$plist" ]; then
    cp -p "$plist" "$prev/launchd.plist"
    had_plist=1
fi

# `launchctl bootout` returns before the job has exited (our daemon still
# loads its block-only rules on SIGTERM), and bootstrapping a label that is
# still present fails. Wait until the job is gone.
stop_service() {
    launchctl bootout "system/$1" 2>/dev/null || true
    i=0
    while launchctl print "system/$1" >/dev/null 2>&1; do
        if [ $i -ge 100 ]; then
            echo "Timed out waiting for $1 to stop." >&2
            return 1
        fi
        sleep 0.1
        i=$((i + 1))
    done
}

# Older installs that run the same program under another label. Stopping them
# first leaves their block-only rules loaded until the new daemon is healthy.
legacy_labels=''
legacy_plists=''
for f in /Library/LaunchDaemons/*.plist; do
    [ -f "$f" ] && [ "$f" != "$plist" ] || continue
    program=$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:0' "$f" 2>/dev/null || true)
    [ "$program" = "$base/target-net-guard" ] || continue
    old=$(/usr/libexec/PlistBuddy -c 'Print :Label' "$f")
    echo "Stopping older install: $old"
    stop_service "$old"
    legacy_labels="$legacy_labels $old"
    legacy_plists="$legacy_plists $f"
done
stop_service "$label"

# Waits up to 30 seconds for the running daemon to report healthy.
wait_healthy() {
    i=0
    while [ $i -lt 30 ]; do
        if [ -f "$base/status.json" ] && [ "$(plutil -extract healthy raw "$base/status.json" 2>/dev/null)" = true ]; then
            return 0
        fi
        sleep 1
        i=$((i + 1))
    done
    return 1
}

rollback() {
    echo 'Restoring the previous install.' >&2
    stop_service "$label" || return 1
    cp -p "$prev/target-net-guard" "$base/target-net-guard"
    for f in config.json blocked.pf uninstall.sh; do
        if [ -f "$prev/$f" ]; then cp -p "$prev/$f" "$base/$f"; else rm -f "$base/$f"; fi
    done
    rm -f "$base/status.json"
    if [ -n "$had_plist" ]; then
        cp -p "$prev/launchd.plist" "$plist"
        launchctl bootstrap system "$plist" || echo "Could not start $label." >&2
    else
        rm -f "$plist"
    fi
    for f in $legacy_plists; do
        launchctl bootstrap system "$f" || echo "Could not start $f." >&2
    done
    if ! wait_healthy; then
        echo 'The previous install did not report healthy either; the block-only rules stay loaded.' >&2
        return 1
    fi
    # An older install uses its own anchor, which it has now put first; the new
    # anchor still holds block-only rules and would hide its exceptions.
    if [ -z "$had_plist" ] && [ -n "$legacy_labels" ]; then
        pfctl -a "$label" -F rules 2>/dev/null || true
    fi
    echo 'Previous install restored.' >&2
}

install -m 755 -o root -g wheel "$bin" "$base/target-net-guard"
install -m 644 -o root -g wheel "$config" "$base/config.json"
"$base/target-net-guard" blocked > "$base/blocked.pf.new"
chmod 644 "$base/blocked.pf.new"
mv "$base/blocked.pf.new" "$base/blocked.pf"
install -m 755 -o root -g wheel "$here/uninstall.sh" "$base/uninstall.sh"

cat > "$plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$label</string>
  <key>ProgramArguments</key><array>
    <string>$base/target-net-guard</string>
    <string>run</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>2</integer>
  <key>StandardOutPath</key><string>$base/service.log</string>
  <key>StandardErrorPath</key><string>$base/service-error.log</string>
</dict></plist>
EOF
chown root:wheel "$plist"
chmod 644 "$plist"
plutil -lint "$plist" >/dev/null

rm -f "$base/status.json"
if ! launchctl bootstrap system "$plist" || ! wait_healthy; then
    echo 'The new daemon did not start or did not report healthy within 30 seconds.' >&2
    if [ -f "$base/status.json" ]; then cat "$base/status.json" >&2; fi
    if [ -n "$had_binary" ]; then
        rollback || true
    else
        echo 'Nothing to roll back to; the daemon keeps retrying with block-only rules loaded.' >&2
    fi
    exit 1
fi

# The new anchor now comes first; retire the older ones.
for old in $legacy_labels; do
    pfctl -a "$old" -F rules 2>/dev/null || true
done
for f in $legacy_plists; do
    rm -f "$f"
done

echo 'Installed. Current rules:'
pfctl -a "$label" -sr 2>/dev/null
