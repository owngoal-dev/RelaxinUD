#!/usr/bin/env bash
# Host unit test for trustcache_diag and trustcache_nokcall failure reporting.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/relaxinbase-tcdiag.XXXXXX")"
trap 'rm -rf -- "${WORK_DIR:?}"' EXIT

SOURCES=Vendor/Dopamine/BaseBin/libjailbreak/src
xcrun --sdk macosx clang -Wall -Wextra -Werror -fsanitize=address,undefined -I"$SOURCES" \
    -o "$WORK_DIR/check-trustcache-diag" \
    DevKit/Helpers/check-trustcache-diag.c \
    "$SOURCES/log.c" \
    "$SOURCES/status.c" \
    "$SOURCES/trustcache_diag.c" \
    "$SOURCES/trustcache_nokcall_layout.c" \
    "$SOURCES/trustcache_nokcall_model.c" \
    "$SOURCES/trustcache_nokcall_word32.c" \
    "$SOURCES/trustcache_nokcall_kernel.c" \
    "$SOURCES/trustcache_nokcall_controller.c"
"$WORK_DIR/check-trustcache-diag"
echo "Trustcache diagnostics check passed"
