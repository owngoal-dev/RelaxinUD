#!/usr/bin/env bash
# Host unit tests for trustcache_diag, trustcache_nokcall failure reporting and appending.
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

xcrun --sdk macosx clang -Wall -Wextra -Werror -fsanitize=address,undefined -I"$SOURCES" \
    -o "$WORK_DIR/check-trustcache-append" \
    DevKit/Helpers/check-trustcache-append.c \
    "$SOURCES/trustcache_nokcall_layout.c" \
    "$SOURCES/trustcache_nokcall_model.c" \
    "$SOURCES/trustcache_nokcall_controller.c"
"$WORK_DIR/check-trustcache-append"
echo "Trustcache diagnostics check passed"
