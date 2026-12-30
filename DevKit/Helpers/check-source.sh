#!/usr/bin/env bash
# Fail when exploit code, or a platform other than iOS, is back in the tree.
#
# usage: check-source.sh [built-product...]
#
# Reads the Git index, so stage new files first. Every product given is a file
# or a directory. Its Mach-O files, also those inside tar and deb archives, are
# checked for the same names. Irisin and Umbra come from their own releases and
# know other platforms, so only the names of exploits count there.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

EXPLOIT_NAMES='darksword|rocket|momentarius|coruna|dmafail|kernel_exploit|exploit_init'
PLATFORM_NAMES='TARGET_OS_(TV|VISION|XR)|appletvos|visionos|xros|AppleTV|RealityDevice|RelaxinTV|RelaxinLite'
FAILED=0

# Files that may still use the names. Remove an entry once it is not needed.
EXCLUDED=(
    ':!DevKit/Helpers/check-source.sh'
    # Not built. Needs the static profile before it can lose the old names.
    ':!RelaxinEngine/KernelAccess/Analysis/RLXXPFSession.h'
    ':!RelaxinEngine/KernelAccess/Analysis/RLXXPFSession.m'
    # Licence lists that name RocketBootstrap, an unrelated library.
    ':!Vendor/Dopamine/BaseBin/_external/include/LICENSE.md'
    ':!Vendor/Dopamine/BaseBin/_external/lib/LICENSE.md'
)

# The README, which says what was removed, and upstream code that names every
# platform: SDK headers and Swift libraries.
OTHER_PLATFORMS_NAMED=(
    ':!README.md'
    ':!Vendor/SwiftTerm'
    ':!Vendor/ZIPFoundation'
    ':!Vendor/Dopamine/BaseBin/_external/include'
    ':!Vendor/Dopamine/BaseBin/XPF/external/ios/include'
)

report() {
    echo "error: $1" >&2
    sed 's/^/    /' <<<"$2" | cut -c1-200 >&2
    FAILED=1
}

# grep exits 1 for no match, which is the good case, and above 1 for an error.
search() {
    local status=0
    "$@" || status=$?
    [ "$status" -le 1 ] || {
        echo "error: search failed: $*" >&2
        exit 2
    }
}

hits="$(git ls-files | search grep -iE "$EXPLOIT_NAMES|KernelAccess/Exploit/")"
[ -z "$hits" ] || report "file names of removed exploits" "$hits"

hits="$(search git grep --cached -nIiE "$EXPLOIT_NAMES" -- . "${EXCLUDED[@]}")"
[ -z "$hits" ] || report "names of removed exploits" "$hits"

hits="$(search git grep --cached -nIiE "$PLATFORM_NAMES" -- . "${EXCLUDED[@]}" "${OTHER_PLATFORMS_NAMED[@]}")"
[ -z "$hits" ] || report "code for another platform or for Relaxin Lite" "$hits"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/relaxinbase-check.XXXXXX")"
trap 'rm -rf -- "${WORK_DIR:?}"' EXIT
COUNT=0

# usage: check_product <file-or-directory> <names>
check_product() {
    local file hits names unpacked
    while IFS= read -r -d '' file; do
        case "$file" in
            *.tar | *.deb)
                unpacked="$(mktemp -d "$WORK_DIR/archive.XXXXXX")"
                if [ "${file##*.}" = deb ]; then
                    dpkg-deb -x "$file" "$unpacked"
                else
                    tar -xf "$file" -C "$unpacked"
                fi
                case "${file##*/}" in
                    irisin.deb | umbra.deb) names="$EXPLOIT_NAMES" ;;
                    *) names="$2" ;;
                esac
                check_product "$unpacked" "$names"
                continue
                ;;
        esac
        case "$(head -c 4 "$file" | xxd -p)" in
            cffaedfe | cafebabe | cafebabf) ;;
            *) continue ;;
        esac
        COUNT=$((COUNT + 1))
        hits="$({ nm "$file" 2>/dev/null || true; strings -a "$file"; } |
            search grep -iE "$2" | sort -u)"
        [ -z "$hits" ] || report "forbidden names in ${file#"$WORK_DIR"/}" "$hits"
    done < <(find "$1" -type f -print0)
}

for product in "$@"; do
    [ -e "$product" ] || {
        echo "error: no such product: $product" >&2
        exit 2
    }
    COUNT=0
    check_product "$product" "$EXPLOIT_NAMES|$PLATFORM_NAMES"
    [ "$COUNT" -gt 0 ] || report "no Mach-O file in $product" "nothing was checked"
    echo "Checked $COUNT Mach-O files in $product"
done

[ "$FAILED" -eq 0 ] || exit 1
echo "No exploit code and no platform other than iOS."
