#!/bin/zsh
# Build and run the Mac app's local controller tests against the fake
# operator backend. Arguments: the native operator, helper, and fake-helper
# binaries from the CMake build (only the controller tests run here; the
# helper protocol test is a separate CTest entry).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
OPERATOR="${1:?operator binary path required}"
FAKE="$OUT/fake_operator"
swiftc -o "$FAKE" "$HERE/fake_operator.swift"
swiftc -o "$OUT/wgtw_app_tests" "$HERE/OperatorController.swift" "$HERE/ProfileStore.swift" "$HERE/tests/main.swift"
"$OUT/wgtw_app_tests" "$FAKE"
