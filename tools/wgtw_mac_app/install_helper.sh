#!/bin/zsh
# Install the app helper in its own directory. --stage uses the exact same
# layout and config generator in a disposable, unprivileged directory.
set -euo pipefail
umask 077
BASE="/Library/Application Support/WGTWMacApp"
PLIST="/Library/LaunchDaemons/net.wgtw.helper.plist"
SERVICE="system/net.wgtw.helper"
STAGE=0
if [[ "${1:-}" == --stage ]]; then
    [[ $# -eq 4 && $EUID -ne 0 ]] || exit 2
    STAGE=1
    BASE="$2"
    [[ "$BASE" =~ '^/private/tmp/wgtw-install-test\.[A-Za-z0-9_]+/app$' ]] || exit 2
    shift 2
    PLIST="$BASE/net.wgtw.helper.plist"
else
    [[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 2; }
fi

HELPER_SRC="${1:-}"
WG_SRC="${2:-}"
[[ -f "$HELPER_SRC" && -x "$HELPER_SRC" && -f "$WG_SRC" && -x "$WG_SRC" ]] || {
    echo "usage: install_helper.sh [--stage DIRECTORY] HELPER_BINARY WIREGUARD_BINARY [OPERATOR_UID]" >&2
    exit 2
}
if (( STAGE )); then
    RUN_UID=$EUID
else
    RUN_UID="${3:-$(/usr/bin/id -u "${SUDO_USER:-$(/usr/bin/stat -f %Su /dev/console)}")}"
fi
[[ "$RUN_UID" =~ '^[1-9][0-9]*$' ]] || { echo "an approved non-root uid is required" >&2; exit 2; }
/usr/bin/id -un "$RUN_UID" >/dev/null

[[ ! -e "$BASE" && ! -L "$BASE" && ! -e "$PLIST" && ! -L "$PLIST" ]] || {
    echo "helper already installed or staging path exists" >&2
    exit 1
}
STATE="$BASE/private"
SOCKET="$BASE/helper.sock"
CONFIG="$STATE/helper.json"

# mkdir without -p refuses an existing leaf, including a symlink.
mkdir -m 0755 "$BASE"
mkdir -m 0700 "$STATE" "$STATE/bin" "$STATE/run" "$STATE/keys"
/usr/bin/install -m 0700 "$HELPER_SRC" "$STATE/bin/wgtw_mac_helper"
/usr/bin/install -m 0700 "$WG_SRC" "$STATE/bin/wgtw-wireguard"
printf '{"allowed_uid":%s,"base":"%s","socket":"%s"}\n' "$RUN_UID" "$STATE" "$SOCKET" > "$CONFIG"
chmod 0600 "$CONFIG"

cat > "$PLIST" <<PLIST_XML
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>net.wgtw.helper</string>
    <key>ProgramArguments</key>
    <array>
        <string>$STATE/bin/wgtw_mac_helper</string>
        <string>--config</string>
        <string>$CONFIG</string>
    </array>
    <key>KeepAlive</key><true/>
    <key>RunAtLoad</key><true/>
</dict>
</plist>
PLIST_XML
chmod 0644 "$PLIST"
/usr/bin/plutil -lint "$PLIST" >/dev/null
if (( STAGE )); then exit 0; fi

chgrp -R wheel "$BASE"
chgrp wheel "$PLIST"
/bin/launchctl bootstrap system "$PLIST"
for attempt in {1..50}; do
    if [[ -S "$SOCKET" ]] && [[ "$(/usr/bin/stat -f '%u:%Lp' "$SOCKET")" == "$RUN_UID:600" ]]; then
        echo "installed: WGTW Mac helper for uid $RUN_UID"
        exit 0
    fi
    sleep 0.1
done
/bin/launchctl bootout "$SERVICE"
echo "helper did not create its approved socket; run uninstall_helper.sh before retrying" >&2
exit 1
