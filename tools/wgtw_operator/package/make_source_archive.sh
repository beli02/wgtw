#!/bin/sh
# Pack the sanitized WGTW source archive from exact Git-tracked files at an
# explicit checkpoint.
#
# The archive contains exactly what the named checkpoint tracks under the
# declared roots — the Linux build-source closure plus its tests and the
# packaging tooling itself. Untracked working-tree content (nested build
# trees, binaries, caches, logs) can never leak, because nothing untracked is
# read; a root with uncommitted or untracked files is refused instead, so the
# checkpoint identity stays complete. The tarball is deterministic for a given
# checkpoint and git version (fixed entry order, commit-time mtimes, gzip -n).
#
# usage: make_source_archive.sh OUT [CHECKPOINT]   (default: HEAD)
set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    printf 'usage: %s OUT [CHECKPOINT]\n' "$0" >&2
    exit 2
fi
OUT=$1
CHECKPOINT=${2:-HEAD}

ROOTS="src
tools/wgtw_runtime
tools/local_media_turn_probe
tools/return_build_probe
tools/media_session_probe
tools/vk_provision_probe
tools/wgtw_operator
tools/wgtw_wireguard"

cd "$(git rev-parse --show-toplevel)"
REV=$(git rev-parse --verify "$CHECKPOINT^{commit}")
for root in $ROOTS; do
    if [ ! -d "$root" ]; then
        printf 'declared source root missing at %s: %s\n' "$REV" "$root" >&2
        exit 1
    fi
    if [ -n "$(git status --porcelain -- "$root")" ]; then
        printf 'source root has uncommitted changes at %s: %s\n' "$REV" "$root" >&2
        exit 1
    fi
    if [ -n "$(git ls-files --others --exclude-standard -- "$root")" ]; then
        printf 'source root has untracked files: %s\n' "$root" >&2
        exit 1
    fi
done

git archive --format=tar "$REV" -- $ROOTS | gzip -n > "$OUT"
printf '%s\n' "$REV"
