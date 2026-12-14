#!/bin/zsh
# Disconnect in the app before uninstalling.
set -euo pipefail
BASE="/Library/Application Support/WGTWMacApp"
PLIST="/Library/LaunchDaemons/net.wgtw.helper.plist"
SERVICE="system/net.wgtw.helper"
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 2; }

# Keep the service registered if the app still has a live tunnel.
STATE="$BASE/private/run/state.json"
if [[ -f "$STATE" ]]; then
    PID=$(/usr/bin/plutil -extract pid raw -o - "$STATE")
    if [[ "$PID" =~ '^[1-9][0-9]*$' ]] &&
        [[ "$(/bin/ps -p "$PID" -o comm=)" == "$BASE/private/bin/wgtw-wireguard" ]]; then
        echo "disconnect WGTW before uninstalling" >&2
        exit 1
    fi
fi
if /bin/launchctl print "$SERVICE" >/dev/null 2>&1; then
    /bin/launchctl bootout "$SERVICE"
fi
rm -f "$PLIST"
rm -rf "$BASE"
echo "uninstalled: WGTW Mac app helper and its private runtime data"
