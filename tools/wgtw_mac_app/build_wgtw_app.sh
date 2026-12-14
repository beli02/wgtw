#!/bin/zsh
# Build the WGTW Mac development app (SwiftUI window over the native
# operator in app mode) and the local controller tests. swiftc only — no
# Xcode project, unsigned/ad-hoc; development use on the operator's Mac.
#
#   build_wgtw_app.sh [OUT_DIR] [OPERATOR_BINARY]
# Produces OUT_DIR/WGTW.app and OUT_DIR/wgtw_app_tests.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/dist}"
OPERATOR="${2:-$(cd "$HERE/../wgtw_operator/native" 2>/dev/null && pwd)}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$OUT"
swiftc -o "$OUT/wgtw_app_tests" "$HERE/OperatorController.swift" "$HERE/ProfileStore.swift" "$HERE/tests/main.swift"
swiftc -o "$OUT/fake_operator" "$HERE/fake_operator.swift"

# The app bundle: SwiftUI entry point plus the controller, linked against
# the system frameworks. Ad-hoc signed for local development.
APP="$OUT/WGTW.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
xcrun actool --compile "$APP/Contents/Resources" --platform macosx \
    --minimum-deployment-target 26.0 --app-icon WGTW \
    --output-partial-info-plist "$TMP/icon-info.plist" "$HERE/WGTW.icon"
sips -z 38 38 "$HERE/WGTW.icon/Assets/Dragon.png" \
    --out "$APP/Contents/Resources/MenuDragon.png" >/dev/null
cat > "$APP/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key><string>WGTW</string>
    <key>CFBundleIdentifier</key><string>net.wgtw.dev.app</string>
    <key>CFBundleName</key><string>WGTW</string>
    <key>CFBundleShortVersionString</key><string>0.1.3</string>
    <key>CFBundleVersion</key><string>4</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>LSMinimumSystemVersion</key><string>26.0</string>
    <key>NSPrincipalClass</key><string>NSApplication</string>
</dict>
</plist>
EOF
/usr/libexec/PlistBuddy -c "Merge $TMP/icon-info.plist" "$APP/Contents/Info.plist"
# The window renders the approved preview screen, compiled verbatim from the
# preview target so Canvas and the app cannot drift; the adapter maps backend
# state onto it and owns no visuals. Release configuration: optimized and
# pinned to macOS 26, which the screen's system glass APIs require.
# WGTW_BUILD_CAPTURE=1 adds the dev-only window capture support for visual
# verification builds; never set it for a release package.
SOURCES=("$HERE/OperatorController.swift" "$HERE/ProfileStore.swift" \
         "$HERE/preview/ConnectionScreen.swift" "$HERE/ConnectionScreenAdapter.swift" \
         "$HERE/WGTWApp.swift")
FLAGS=(-O -target arm64-apple-macos26.0)
if [[ "${WGTW_BUILD_CAPTURE:-0}" == "1" ]]; then
    SOURCES+=("$HERE/preview/CaptureSupport.swift")
    FLAGS+=(-D WGTW_UI_CAPTURE)
fi
swiftc "${FLAGS[@]}" -o "$APP/Contents/MacOS/WGTW" "${SOURCES[@]}" \
    -framework SwiftUI -framework AppKit
if [[ -f "$OPERATOR" && -x "$OPERATOR" ]]; then
    cp "$OPERATOR" "$APP/Contents/MacOS/wgtw_mac_operator"
    codesign --force -s - "$APP/Contents/MacOS/wgtw_mac_operator"
fi
codesign --force -s - "$APP"

# The fake operator next to the tests, with its mode default.
echo "app ready: $APP"
echo "tests ready: $OUT/wgtw_app_tests (fake operator: $OUT/fake_operator)"
