#!/bin/zsh
# Package a staged, signed WGTW app as a drag-to-Applications disk image.
set -euo pipefail

if [[ $# != 2 || ! -d "$1/Contents" || "$2" != *.dmg ]]; then
    echo "Usage: $0 PATH_TO_APP OUTPUT.dmg" >&2
    exit 2
fi
APP="$1"
OUTPUT="$2"
if [[ -e "$OUTPUT" ]]; then
    echo "Disk image already exists: $OUTPUT" >&2
    exit 2
fi
codesign --verify --deep --strict "$APP"
VERSION="$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$APP/Contents/Info.plist")"

STAGING="$(mktemp -d)"
trap 'rm -rf "$STAGING"' EXIT
ditto "$APP" "$STAGING/${APP:t}"
ln -s /Applications "$STAGING/Applications"
hdiutil create -quiet -volname "WGTW $VERSION Beta" -srcfolder "$STAGING" -format UDZO "$OUTPUT"
hdiutil verify -quiet "$OUTPUT"
