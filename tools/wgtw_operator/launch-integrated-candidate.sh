#!/bin/sh
# Integrated candidate entry point (macOS).
#
# Directly executes the native operator with the integrated client, the
# selected 30/40/60-lane paced-uplink profile and real internet exit mode. No
# Python capture wrapper participates in the launch or supervision chain;
# the native operator owns the whole session lifecycle as in the existing
# launchers. The launch-paced-uplink.sh and per-process launchers remain the
# rollback paths.
#
# The integrated selection is explicit: --integrated-client launches one
# wgtw_shared_runtime child whose embedded mux plane owns the stable WG
# endpoints 39201/39202; the former per-lane client ports stay unbound
# identities. Without that flag the same profile runs the separate
# mux-per-process topology (rollback).
set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    printf 'usage: %s OWNER_ONLY_OPERATOR_PROFILE [30|40|60]\n' "$0" >&2
    exit 2
fi

PROFILE=$1
LANES=${2:-40}
case "$LANES" in
    30|40|60) ;;
    *) printf 'hook count must be 30, 40 or 60\n' >&2; exit 2 ;;
esac
BINARY="$PROFILE/wgtw_mac_operator"

test -d "$PROFILE"
test -x "$BINARY"
# Integrated selection plus the WG helper artifact the interface
# installation consumes; the per-process rollback binaries stay staged.
test -x "$PROFILE/client/wgtw_shared_runtime"
test -x "$PROFILE/client/wgtw-wireguard"
test -x "$PROFILE/client/wgtw_runtime"
test -x "$PROFILE/client/wgtw_parallel_mux"
test -f "$PROFILE/client/wireguard.json"
test -f "$PROFILE/client/client.cfg"

# Paced-uplink profile with the explicit integrated client. Periodic OS test
# transfers are disabled after the required initial tunnel verification. The
# operator performs its own protected-profile validation, lane preparation,
# VK provisioning through the call-link file, staged administrator
# activation, readiness gating, metrics and bounded cleanup.
exec "$BINARY" \
  --operator-dir "$PROFILE" \
  --internet-ipv4 \
  "--experimental-$LANES" \
  --integrated-client \
  --paced-uplink \
  --no-periodic-os-probes
