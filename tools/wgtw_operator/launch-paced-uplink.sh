#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    printf 'usage: %s OWNER_ONLY_OPERATOR_PROFILE\n' "$0" >&2
    exit 2
fi

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
PROFILE=$1
BINARY="$PROFILE/wgtw_mac_operator"
RESULTS="$PROFILE/results-paced-uplink"

test -x "$BINARY"
test -d "$PROFILE"
test -x "$PROFILE/client/wgtw_runtime"
test -x "$PROFILE/client/wgtw_parallel_mux"
exec python3 "$ROOT/tools/wgtw_operator/capture_run.py" \
  --binary "$BINARY" \
  --operator-dir "$PROFILE" \
  --results-dir "$RESULTS" \
  --lanes 40 \
  --paced-uplink
