#!/usr/bin/env bash
# Fail when the engine mixes errnos, Mach codes, exit codes and signals again.
# How a status keeps them apart is in libjailbreak's status.h.
#
# Reads the Git index, so stage new files first.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

# Codes of other libraries that the engine prints under their own name.
OTHER_CODES='(libarchive|archive|csops)_status=%d'

status=0
hits="$(git grep --cached -nE 'strerror|WEXITSTATUS|WIFEXITED|WTERMSIG|[sS]tatus[= ]%d' \
    -- RelaxinEngine RelaxinPostJailbreak)" || status=$?
[ "$status" -le 1 ] || exit 2
hits="$(grep -vE "$OTHER_CODES" <<<"$hits" || true)"
[ -z "$hits" ] || {
    echo "error: a status is described without jbstatus_string" >&2
    sed 's/^/    /' <<<"$hits" | cut -c1-200 >&2
    exit 1
}

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/relaxinbase-status.XXXXXX")"
trap 'rm -rf -- "${WORK_DIR:?}"' EXIT
SOURCES=Vendor/Dopamine/BaseBin/libjailbreak/src
xcrun --sdk macosx clang -Wall -Wextra -Werror -fsanitize=address,undefined -I"$SOURCES" \
    -o "$WORK_DIR/check-status" DevKit/Helpers/check-status.c "$SOURCES/status.c"
"$WORK_DIR/check-status"
echo "Status check passed"
