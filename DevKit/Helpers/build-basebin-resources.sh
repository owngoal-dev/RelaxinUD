#!/usr/bin/env bash

set -Eeuo pipefail
# With pipefail, `grep -q` can fail a check that passed: it stops reading early
# and the command before it dies of SIGPIPE. Use `grep ... >/dev/null` instead.

CURRENT_STAGE="starting"

log_stage() {
    CURRENT_STAGE="$1"
    printf 'note: [BaseBin] %s\n' "$CURRENT_STAGE"
}

report_failure() {
    local status=$?
    printf 'error: [BaseBin] failed while %s (exit %d)\n' \
        "$CURRENT_STAGE" "$status" >&2
    exit "$status"
}

trap report_failure ERR

# SUPPORTED_PLATFORMS does not stop `xcodebuild -sdk iphonesimulator`.
case "${PLATFORM_NAME:-iphoneos}" in
    iphoneos) ;;
    *)
        echo "error: Relaxin builds for iphoneos only, not for $PLATFORM_NAME" >&2
        exit 64
        ;;
esac

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
. "$ROOT_DIR/.env.sh"
TOOL_CHECKER="$ROOT_DIR/DevKit/Helpers/check-tools.sh"
BASE_CONFIGURATION="$ROOT_DIR/Configuration/Base.xcconfig"
VENDOR_DIRECTORY="$ROOT_DIR/Vendor"
VENDOR_DOPAMINE="$VENDOR_DIRECTORY/Dopamine"
VENDOR_CAPTAINHOOK="$VENDOR_DIRECTORY/CaptainHook"
VENDOR_ELLEKIT="$VENDOR_DIRECTORY/ElleKit"
VENDOR_VMAPPLEPHYRW="$VENDOR_DIRECTORY/libvmapplephyrw"
WORK_DIRECTORY="$ROOT_DIR/build/BaseBinWork"
CACHE_DIRECTORY="$ROOT_DIR/build/BaseBinCaches"
OUTPUT_DIRECTORY="$ROOT_DIR/build/BaseBinResources"
ICLI_PACKAGE="$ROOT_DIR/build/BootstrapResources/icli.deb"
TRUSTCACHE="$ROOT_DIR/build/BootstrapResources/trustcache"
LOCK_PATH="$ROOT_DIR/build/.BaseBinResources.lock"
PLATFORM_SDK=iphoneos
STAMP_PATH="$OUTPUT_DIRECTORY/.input-sha256"
MANIFEST_PATH="$OUTPUT_DIRECTORY/.artifact-sha256"

EXPECTED_OUTPUTS=(
    basebin.tar
    basebin.tc
    libchoma.dylib
    libjailbreak.dylib
    libxpf.dylib
    libroot.deb
    libkrw-relaxin.deb
    basebin-link.deb
)

export LC_ALL=C
export SOURCE_DATE_EPOCH=0
export ZERO_AR_DATE=1

log_stage "checking required build tools"
if ! (cd "$VENDOR_ELLEKIT" && shasum -a 256 -c SHA256SUMS >/dev/null); then
    echo "error: the ElleKit fallback does not match Vendor/ElleKit/SHA256SUMS" >&2
    exit 65
fi
"$TOOL_CHECKER" xcode make gtar dpkg-deb git ldid rsync shasum
"$ROOT_DIR/DevKit/Helpers/fetch-resources.sh" icli.deb trustcache
chmod 0755 "$TRUSTCACHE"

if command -v gmake >/dev/null 2>&1; then
    GNU_MAKE="$(command -v gmake)"
else
    GNU_MAKE="$(command -v make)"
fi
if ! "$GNU_MAKE" --version | grep -F "GNU Make" >/dev/null; then
    echo "error: $GNU_MAKE is not GNU Make" >&2
    exit 69
fi
echo "note: [BaseBin] using $("$GNU_MAKE" --version | sed -n '1p')"

log_stage "preparing isolated build caches"
relaxin_prepare_build_environment "$CACHE_DIRECTORY"

log_stage "waiting for the resource-build lock"
exec 9>"$LOCK_PATH"
/usr/bin/lockf 9

read_xcconfig_value() {
    local key="$1"

    awk -F= -v key="$key" '
        $1 ~ "^[[:space:]]*" key "[[:space:]]*$" {
            value = $2
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
            print value
            exit
        }
    ' "$BASE_CONFIGURATION"
}

MINIMUM_VERSION_KEY=RELAXIN_BASEBIN_DEPLOYMENT_TARGET
MIN_IOS_VERSION="$(read_xcconfig_value "$MINIMUM_VERSION_KEY")"
if [[ ! "$MIN_IOS_VERSION" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
    echo "error: invalid $MINIMUM_VERSION_KEY in $BASE_CONFIGURATION" >&2
    exit 65
fi

APP_BUNDLE_IDENTIFIER="$(read_xcconfig_value PRODUCT_BUNDLE_IDENTIFIER)"
if [[ ! "$APP_BUNDLE_IDENTIFIER" =~ ^[A-Za-z0-9-]+([.][A-Za-z0-9-]+)+$ ]]; then
    echo "error: invalid PRODUCT_BUNDLE_IDENTIFIER in $BASE_CONFIGURATION" >&2
    exit 65
fi
APP_NAME="$(read_xcconfig_value RELAXIN_APP_NAME)"
if [[ ! "$APP_NAME" =~ ^[A-Za-z0-9]+$ ]]; then
    echo "error: invalid RELAXIN_APP_NAME in $BASE_CONFIGURATION" >&2
    exit 65
fi
STARTUP_PLIST_NAME="$APP_BUNDLE_IDENTIFIER.startup.plist"
IDOWNLOAD_LABEL="$APP_BUNDLE_IDENTIFIER.idownloadd"
IDOWNLOAD_PLIST_NAME="$IDOWNLOAD_LABEL.plist"
BASEBIN_DEBUG=0
if [[ "${CONFIGURATION:-Release}" == "Debug" ]]; then
    BASEBIN_DEBUG=1
fi
RELAXIN_DISABLE_A15_PLUS_FULL_PHYSRW="${RELAXIN_DISABLE_A15_PLUS_FULL_PHYSRW:-1}"
if [[ "$RELAXIN_DISABLE_A15_PLUS_FULL_PHYSRW" != 0 && "$RELAXIN_DISABLE_A15_PLUS_FULL_PHYSRW" != 1 ]]; then
    echo "error: RELAXIN_DISABLE_A15_PLUS_FULL_PHYSRW must be 0 or 1" >&2
    exit 65
fi
RELAXIN_LEGACY_FRIDA_HOOKS="${RELAXIN_LEGACY_FRIDA_HOOKS:-0}"
if [[ "$RELAXIN_LEGACY_FRIDA_HOOKS" != 0 && "$RELAXIN_LEGACY_FRIDA_HOOKS" != 1 ]]; then
    echo "error: RELAXIN_LEGACY_FRIDA_HOOKS must be 0 or 1" >&2
    exit 65
fi
# The Makefile of hookd reads this from the environment.
export HOOKD_SKIP_CALLER_VERIFICATION="${HOOKD_SKIP_CALLER_VERIFICATION:-0}"
if [[ "$HOOKD_SKIP_CALLER_VERIFICATION" != 0 && "$HOOKD_SKIP_CALLER_VERIFICATION" != 1 ]]; then
    echo "error: HOOKD_SKIP_CALLER_VERIFICATION must be 0 or 1" >&2
    exit 65
fi

calculate_basebin_input_fingerprint() {
    local relative_file
    local digest

    {
        printf 'minimum-ios=%s\n' "$MIN_IOS_VERSION"
        printf 'app-bundle-identifier=%s\n' "$APP_BUNDLE_IDENTIFIER"
        printf 'app-name=%s\n' "$APP_NAME"
        printf 'architectures=arm64 arm64e\n'
        printf 'basebin-debug=%s\n' "$BASEBIN_DEBUG"
        printf 'disable-full-physrw-a15-plus=%s\n' "$RELAXIN_DISABLE_A15_PLUS_FULL_PHYSRW"
        printf 'legacy-frida-hooks=%s\n' "$RELAXIN_LEGACY_FRIDA_HOOKS"
        printf 'hookd-skip-caller-verification=%s\n' "$HOOKD_SKIP_CALLER_VERIFICATION"

        while IFS= read -r -d '' relative_file; do
            [[ -e "$ROOT_DIR/$relative_file" || -L "$ROOT_DIR/$relative_file" ]] || continue
            if [[ -L "$ROOT_DIR/$relative_file" ]]; then
                printf 'symlink:%s  %s\n' \
                    "$(readlink "$ROOT_DIR/$relative_file")" \
                    "$relative_file"
            else
                digest="$(shasum -a 256 "$ROOT_DIR/$relative_file")"
                printf '%s  %s\n' "${digest%% *}" "$relative_file"
            fi
        done < <(
            git -C "$ROOT_DIR" ls-files -z --cached --others --exclude-standard -- \
                Vendor/Dopamine \
                Vendor/CaptainHook \
                Vendor/ElleKit \
                Vendor/libvmapplephyrw \
                Configuration/Base.xcconfig \
                .env.sh \
                DevKit/Helpers/build-basebin-resources.sh |
                LC_ALL=C sort -z
        )

        xcodebuild -version
        xcrun --sdk "$PLATFORM_SDK" --show-sdk-version
        env -u SDKROOT "$(xcrun --find clang)" --version 2>&1 | sed -n '1p'
        env -u SDKROOT "$(xcrun --find swiftc)" --version 2>&1 | sed -n '1p'
        "$GNU_MAKE" --version | sed -n '1p'
        gtar --version | sed -n '1p'
        ldid 2>&1 | sed -n '1p'
        shasum -a 256 <"$TRUSTCACHE"
        shasum -a 256 <"$ICLI_PACKAGE"
    } | shasum -a 256 | awk '{print $1}'
}

# The full fingerprint owns cache freshness; the first ten hexadecimal
# characters are the runtime identity compared with installed basebin/.version.
BASEBIN_INPUT_FINGERPRINT="$(calculate_basebin_input_fingerprint)"
if [[ ! "$BASEBIN_INPUT_FINGERPRINT" =~ ^[0-9a-f]{64}$ ]]; then
    echo "error: failed to calculate the BaseBin input fingerprint" >&2
    exit 65
fi
BASEBIN_VERSION="${BASEBIN_INPUT_FINGERPRINT:0:10}"

cache_is_current() {
    local output

    [[ -f "$STAMP_PATH" && -f "$MANIFEST_PATH" ]] || return 1
    [[ "$(cat "$STAMP_PATH")" == "$BASEBIN_INPUT_FINGERPRINT" ]] || return 1
    for output in "${EXPECTED_OUTPUTS[@]}"; do
        [[ -f "$OUTPUT_DIRECTORY/$output" ]] || return 1
    done
    (
        cd "$OUTPUT_DIRECTORY"
        shasum -a 256 "${EXPECTED_OUTPUTS[@]}" |
            cmp -s - "$(basename "$MANIFEST_PATH")"
    )
}

if cache_is_current; then
    echo "note: [BaseBin] inputs unchanged; reusing generated resources"
    exit 0
fi

require_architectures() {
    local path="$1"
    local expected="$2"
    local actual

    actual="$(lipo -archs "$path")"
    if [[ "$actual" != "$expected" ]]; then
        echo "error: unexpected architectures for $path" >&2
        echo "expected: $expected" >&2
        echo "actual:   $actual" >&2
        exit 65
    fi
}

require_minimum_ios() {
    local path="$1"
    shift

    local architecture
    for architecture in "$@"; do
        if ! vtool -arch "$architecture" -show-build "$path" |
            grep -E "minos[[:space:]]+${MIN_IOS_VERSION}([.]0)?$" >/dev/null; then
            echo "error: $path ($architecture) does not target iOS $MIN_IOS_VERSION" >&2
            vtool -arch "$architecture" -show-build "$path" >&2
            exit 65
        fi
    done
}

require_dylib_contract() {
    local path="$1"
    local expected_install_name="$2"
    local expected_rpaths="$3"
    local expected_version="${4:-0.0.0}"
    local actual_install_name
    local actual_rpaths

    actual_install_name="$(otool -D "$path" | sed -n '2p')"
    if [[ "$actual_install_name" != "$expected_install_name" ]]; then
        echo "error: unexpected LC_ID_DYLIB for $path" >&2
        echo "expected: $expected_install_name" >&2
        echo "actual:   $actual_install_name" >&2
        exit 65
    fi
    if ! otool -L "$path" |
        sed -n '2p' |
        grep -F \
            "(compatibility version $expected_version, current version $expected_version)" >/dev/null; then
        echo "error: unexpected dylib version fields for $path" >&2
        otool -L "$path" | sed -n '2p' >&2
        exit 65
    fi

    actual_rpaths="$(
        otool -l "$path" |
            awk '
                /cmd LC_RPATH/ {
                    capture = 1
                    next
                }
                capture && /path / {
                    print $2
                    capture = 0
                }
            ' |
            LC_ALL=C sort |
            paste -sd, -
    )"
    [[ "$expected_rpaths" == "-" ]] && expected_rpaths=""
    if [[ "$actual_rpaths" != "$expected_rpaths" ]]; then
        echo "error: LC_RPATH set drifted for $path" >&2
        echo "expected: ${expected_rpaths:-(none)}" >&2
        echo "actual:   ${actual_rpaths:-(none)}" >&2
        exit 65
    fi
}

require_export() {
    local path="$1"
    local symbol="$2"

    nm -gjU "$path" | grep -Fx "$symbol" >/dev/null || {
        echo "error: required export $symbol is missing from $path" >&2
        exit 65
    }
}

require_dependency() {
    local path="$1"
    local dependency="$2"

    otool -L "$path" |
        tail -n +2 |
        sed -E 's/^[[:space:]]+([^[:space:]]+).*/\1/' |
        grep -Fx "$dependency" >/dev/null || {
        echo "error: required dependency $dependency is missing from $path" >&2
        exit 65
    }
}

require_import_from() {
    local path="$1"
    local architecture="$2"
    local symbol="$3"
    local dependency="$4"

    nm -m -arch "$architecture" "$path" |
        grep -F "(undefined) external $symbol (from $dependency)" >/dev/null || {
        echo "error: $symbol in $path ($architecture) is not bound to $dependency" >&2
        exit 65
    }
}

require_entitlements() {
    local path="$1"
    local expected_plist="$2"
    local actual
    local expected

    actual="$(
        /usr/bin/codesign -d --entitlements :- "$path" 2>/dev/null |
            plutil -p -
    )"
    expected="$(plutil -p "$expected_plist")"
    if [[ "$actual" != "$expected" ]]; then
        echo "error: entitlement dictionary drifted for $path" >&2
        echo "expected source: $expected_plist" >&2
        exit 65
    fi
}

require_debian_field() {
    local package_path="$1"
    local field="$2"
    local expected="$3"
    local actual

    actual="$(dpkg-deb -f "$package_path" "$field")"
    if [[ "$actual" != "$expected" ]]; then
        echo "error: invalid $field in $(basename "$package_path")" >&2
        echo "expected: $expected" >&2
        echo "actual:   $actual" >&2
        exit 65
    fi
}

require_symlink_target() {
    local path="$1"
    local expected="$2"
    local actual

    [[ -L "$path" ]] || {
        echo "error: expected package symlink is missing: $path" >&2
        exit 65
    }
    actual="$(readlink "$path")"
    if [[ "$actual" != "$expected" ]]; then
        echo "error: invalid symlink target for $path" >&2
        echo "expected: $expected" >&2
        echo "actual:   $actual" >&2
        exit 65
    fi
}

validate_build() {
    local dopamine_root="$WORK_DIRECTORY/Vendor/Dopamine"
    local basebin_root="$dopamine_root/BaseBin"
    local staged_root="$basebin_root/.build"

    local fat_binaries=(
        "$staged_root/fallback/CydiaSubstrate.framework/CydiaSubstrate"
        "$staged_root/launchdhook.dylib"
        "$staged_root/libchoma.dylib"
        "$staged_root/libjailbreak.dylib"
        "$staged_root/libxpf.dylib"
        "$staged_root/roothidehooks.dylib"
        "$staged_root/systemhook.dylib"
        "$staged_root/watchdoghook.dylib"
        "$staged_root/boomerang"
        "$staged_root/idownloadd"
        "$staged_root/jailbreakd"
        "$staged_root/hookd"
        "$staged_root/jbctl"
        "$staged_root/opainject"
    )
    local compiled_fat_binaries=("${fat_binaries[@]:1}")
    local binary
    for binary in "${fat_binaries[@]}"; do
        require_architectures "$binary" "arm64 arm64e"
    done
    for binary in "${compiled_fat_binaries[@]}"; do
        require_minimum_ios "$binary" arm64 arm64e
    done

    require_architectures "$staged_root/icli" arm64
    require_architectures "$staged_root/forkfix.dylib" arm64e
    require_minimum_ios "$staged_root/forkfix.dylib" arm64e

    while IFS='|' read -r relative_path install_name rpaths; do
        require_dylib_contract \
            "$staged_root/$relative_path" \
            "$install_name" \
            "$rpaths"
    done <<'DYLIB_CONTRACTS'
libchoma.dylib|@loader_path/libchoma.dylib|-
libxpf.dylib|@loader_path/libxpf.dylib|-
libjailbreak.dylib|@loader_path/libjailbreak.dylib|-
systemhook.dylib|systemhook.dylib|-
launchdhook.dylib|launchdhook.dylib|@loader_path/fallback,@loader_path/present
watchdoghook.dylib|watchdoghook.dylib|@loader_path/fallback,@loader_path/present
roothidehooks.dylib|/basebin/roothidehooks.dylib|@loader_path/fallback,@loader_path/present
forkfix.dylib|forkfix.dylib|-
DYLIB_CONTRACTS
    require_dylib_contract \
        "$staged_root/fallback/CydiaSubstrate.framework/CydiaSubstrate" \
        '@rpath/CydiaSubstrate.framework/CydiaSubstrate' \
        '-' \
        '1.0.0'

    while IFS='|' read -r relative_path symbol; do
        require_export "$staged_root/$relative_path" "$symbol"
    done <<'REQUIRED_EXPORTS'
libchoma.dylib|_macho_init
libchoma.dylib|_pfmetric_string_init
libxpf.dylib|_gXPF
libxpf.dylib|_xpf_construct_offset_dictionary
libxpf.dylib|_xpf_start_with_kernel_path
libxpf.dylib|_xpf_stop
libjailbreak.dylib|_gPrimitives
libjailbreak.dylib|_gSystemInfo
libjailbreak.dylib|_jbinfo_get_serialized
libjailbreak.dylib|_physrw_pte_prepare_for_process_exit
systemhook.dylib|___posix_spawn_hook
launchdhook.dylib|_boomerang_recover_primitives
fallback/CydiaSubstrate.framework/CydiaSubstrate|_EKHookMemoryRaw
watchdoghook.dylib|_IOServiceOpen_hook
roothidehooks.dylib|_cfprefsd_init
roothidehooks.dylib|_lsd_init
roothidehooks.dylib|_springboard_init
forkfix.dylib|_apply_fork_hook
REQUIRED_EXPORTS

    while IFS='|' read -r relative_path dependency; do
        require_dependency "$staged_root/$relative_path" "$dependency"
    done <<'REQUIRED_DEPENDENCIES'
libxpf.dylib|@loader_path/libchoma.dylib
libjailbreak.dylib|@loader_path/libchoma.dylib
launchdhook.dylib|@loader_path/libjailbreak.dylib
launchdhook.dylib|@rpath/CydiaSubstrate.framework/CydiaSubstrate
watchdoghook.dylib|@rpath/CydiaSubstrate.framework/CydiaSubstrate
roothidehooks.dylib|@loader_path/libjailbreak.dylib
roothidehooks.dylib|@loader_path/.jbroot/usr/lib/libroothide.dylib
roothidehooks.dylib|@rpath/CydiaSubstrate.framework/CydiaSubstrate
idownloadd|@loader_path/libjailbreak.dylib
idownloadd|@loader_path/.jbroot/usr/lib/libvrootapi.dylib
REQUIRED_DEPENDENCIES

    for architecture in arm64 arm64e; do
        while IFS= read -r symbol; do
            require_import_from "$staged_root/idownloadd" "$architecture" "$symbol" libvrootapi
        done <<'IDOWNLOAD_VROOT_IMPORTS'
_chdir
_lstat
_opendir
_posix_spawnp
_readdir
_readlink
_stat
IDOWNLOAD_VROOT_IMPORTS
    done

    require_entitlements \
        "$staged_root/boomerang" \
        "$basebin_root/boomerang/entitlements.plist"
    require_entitlements \
        "$staged_root/idownloadd" \
        "$basebin_root/idownloadd/entitlements.plist"
    require_entitlements \
        "$staged_root/icli" \
        "$basebin_root/icli.entitlements"
    require_entitlements \
        "$staged_root/jailbreakd" \
        "$basebin_root/jailbreakd/entitlements.plist"
    require_entitlements \
        "$staged_root/hookd" \
        "$basebin_root/hookd/entitlements.plist"
    require_entitlements \
        "$staged_root/jbctl" \
        "$basebin_root/jbctl/entitlements.plist"
    require_entitlements \
        "$staged_root/opainject" \
        "$basebin_root/opainject/entitlements.plist"

    local tar_listing
    tar_listing="$(gtar -tf "$basebin_root/basebin.tar")"
    local archived_version
    archived_version="$(gtar -xOf "$basebin_root/basebin.tar" basebin/.version)"
    if [[ "$archived_version" != "$BASEBIN_VERSION" ]]; then
        echo "error: BaseBin archive version does not match its update identity" >&2
        exit 65
    fi
    local expected_tar_listing
    expected_tar_listing="$(
        printf '%s\n' \
            basebin/ \
            basebin/.AppIdentifier \
            basebin/.version \
            basebin/LaunchDaemons/ \
            "basebin/LaunchDaemons/$IDOWNLOAD_PLIST_NAME" \
            "basebin/LaunchDaemons/$STARTUP_PLIST_NAME" \
            basebin/basebin.tc \
            basebin/boomerang \
            basebin/fallback/ \
            basebin/fallback/CydiaSubstrate.framework/ \
            basebin/fallback/CydiaSubstrate.framework/.this_is_ellekit_not_substrate \
            basebin/fallback/CydiaSubstrate.framework/CydiaSubstrate \
            basebin/forkfix.dylib \
            basebin/hookd \
            basebin/icli \
            basebin/idownloadd \
            basebin/jailbreakd \
            basebin/jbctl \
            basebin/launchdhook.dylib \
            basebin/libchoma.dylib \
            basebin/libjailbreak.dylib \
            basebin/libxpf.dylib \
            basebin/opainject \
            basebin/roothidehooks.dylib \
            basebin/system-info-profile \
            basebin/systemhook.dylib \
            basebin/watchdoghook.dylib |
            LC_ALL=C sort
    )"
    if [[ "$(LC_ALL=C sort <<<"$tar_listing")" != "$expected_tar_listing" ]]; then
        echo "error: unexpected BaseBin archive member set" >&2
        diff -u \
            <(printf '%s\n' "$expected_tar_listing") \
            <(LC_ALL=C sort <<<"$tar_listing") >&2 || true
        exit 65
    fi

    local startup_plist="$staged_root/LaunchDaemons/$STARTUP_PLIST_NAME"
    local startup_label
    startup_label="$(plutil -extract Label raw -o - "$startup_plist")"
    if [[ "$startup_label" != "$APP_BUNDLE_IDENTIFIER.startup" ]]; then
        echo "error: invalid Relaxin startup label: $startup_label" >&2
        exit 65
    fi
    local idownload_plist="$staged_root/LaunchDaemons/$IDOWNLOAD_PLIST_NAME"
    local idownload_label
    idownload_label="$(plutil -extract Label raw -o - "$idownload_plist")"
    if [[ "$idownload_label" != "$IDOWNLOAD_LABEL" ]]; then
        echo "error: invalid iDownload service label: $idownload_label" >&2
        exit 65
    fi
    if [[ "$(plutil -extract ProgramArguments.0 raw -o - "$idownload_plist")" != \
        '@JBROOT@/basebin/idownloadd' ]]; then
        echo "error: invalid iDownload daemon path" >&2
        exit 65
    fi
    if [[ "$(plutil -extract UserName raw -o - "$idownload_plist")" != root ]] ||
        [[ "$(plutil -extract RunAtLoad raw -o - "$idownload_plist")" != true ]] ||
        [[ "$(plutil -extract KeepAlive raw -o - "$idownload_plist")" != true ]] ||
        [[ "$(plutil -extract ProcessType raw -o - "$idownload_plist")" != Interactive ]] ||
        [[ "$(plutil -extract Disabled raw -o - "$idownload_plist")" != true ]]; then
        echo "error: invalid iDownload launch daemon policy" >&2
        exit 65
    fi
    local staged_identifier
    staged_identifier="$(cat "$staged_root/.AppIdentifier")"
    if [[ "$staged_identifier" != "$APP_BUNDLE_IDENTIFIER" ]]; then
        echo "error: BaseBin app identifier does not match $BASE_CONFIGURATION" >&2
        exit 65
    fi

    require_architectures \
        "$dopamine_root/Packages/libroot/libroot.dylib" \
        "arm64 arm64e"
    require_minimum_ios \
        "$dopamine_root/Packages/libroot/libroot.dylib" \
        arm64 arm64e
    require_architectures \
        "$dopamine_root/Packages/libkrw-provider/libkrw-relaxin.dylib" \
        "arm64 arm64e"
    require_minimum_ios \
        "$dopamine_root/Packages/libkrw-provider/libkrw-relaxin.dylib" \
        arm64 arm64e
    local libroot_deb="$dopamine_root/Packages/libroot/libroot.deb"
    local libkrw_deb="$dopamine_root/Packages/libkrw-provider/libkrw-relaxin.deb"
    local basebin_link_deb="$dopamine_root/Packages/basebin-link/basebin-link.deb"
    require_debian_field "$libroot_deb" Package libroot-dopamine
    require_debian_field "$libroot_deb" Architecture iphoneos-arm64
    require_debian_field "$libkrw_deb" Package libkrw0-dopamine
    require_debian_field "$libkrw_deb" Architecture iphoneos-arm64e
    require_debian_field "$libkrw_deb" Provides libkrw0-plugin
    require_debian_field "$libkrw_deb" Conflicts libkrw0-relaxin
    require_debian_field "$libkrw_deb" Replaces libkrw0-relaxin
    require_debian_field "$basebin_link_deb" Package dopamine-basebin-link
    require_debian_field "$basebin_link_deb" Architecture iphoneos-arm64e

    local validation_root="$WORK_DIRECTORY/PackageValidation"
    rm -rf "$validation_root"
    mkdir -p \
        "$validation_root/libroot" \
        "$validation_root/libkrw" \
        "$validation_root/basebin-link"
    dpkg-deb -x "$libroot_deb" "$validation_root/libroot"
    dpkg-deb -x "$libkrw_deb" "$validation_root/libkrw"
    dpkg-deb -x "$basebin_link_deb" "$validation_root/basebin-link"

    local extracted_libroot="$validation_root/libroot/var/jb/usr/lib/libroot.dylib"
    local extracted_libkrw="$validation_root/libkrw/usr/lib/libkrw/libkrw-relaxin.dylib"
    cmp -s \
        "$dopamine_root/Packages/libroot/libroot.dylib" \
        "$extracted_libroot" || {
        echo "error: libroot.deb does not contain the validated libroot.dylib" >&2
        exit 65
    }
    cmp -s \
        "$dopamine_root/Packages/libkrw-provider/libkrw-relaxin.dylib" \
        "$extracted_libkrw" || {
        echo "error: libkrw-relaxin.deb does not contain the validated dylib" >&2
        exit 65
    }

    local payload_count
    payload_count="$(
        find "$validation_root/libroot" \( -type f -o -type l \) -print |
            wc -l |
            tr -d ' '
    )"
    [[ "$payload_count" == 1 ]] || {
        echo "error: libroot.deb has unexpected payload members" >&2
        exit 65
    }
    payload_count="$(
        find "$validation_root/libkrw" \( -type f -o -type l \) -print |
            wc -l |
            tr -d ' '
    )"
    [[ "$payload_count" == 1 ]] || {
        echo "error: libkrw-relaxin.deb has unexpected payload members" >&2
        exit 65
    }
    payload_count="$(
        find "$validation_root/basebin-link" \( -type f -o -type l \) -print |
            wc -l |
            tr -d ' '
    )"
    [[ "$payload_count" == 3 ]] || {
        echo "error: basebin-link.deb has unexpected payload members" >&2
        exit 65
    }
    require_symlink_target \
        "$validation_root/basebin-link/usr/bin/jbctl" \
        ../../basebin/jbctl
    require_symlink_target \
        "$validation_root/basebin-link/usr/bin/opainject" \
        ../../basebin/opainject
    require_symlink_target \
        "$validation_root/basebin-link/usr/lib/libjailbreak.dylib" \
        ../../basebin/libjailbreak.dylib

}

publish_outputs() {
    local dopamine_root="$WORK_DIRECTORY/Vendor/Dopamine"
    local publish_directory="$OUTPUT_DIRECTORY/.publish.$$"

    rm -rf "$publish_directory"
    mkdir -p "$publish_directory" "$OUTPUT_DIRECTORY"
    trap 'rm -rf "$publish_directory"' RETURN

    cp -p "$dopamine_root/BaseBin/basebin.tar" \
        "$publish_directory/basebin.tar"
    cp -p "$dopamine_root/BaseBin/basebin.tc" \
        "$publish_directory/basebin.tc"
    cp -p "$dopamine_root/BaseBin/.build/libchoma.dylib" \
        "$publish_directory/libchoma.dylib"
    cp -p "$dopamine_root/BaseBin/.build/libjailbreak.dylib" \
        "$publish_directory/libjailbreak.dylib"
    cp -p "$dopamine_root/BaseBin/.build/libxpf.dylib" \
        "$publish_directory/libxpf.dylib"
    cp -p "$dopamine_root/Packages/libroot/libroot.deb" \
        "$publish_directory/libroot.deb"
    cp -p "$dopamine_root/Packages/libkrw-provider/libkrw-relaxin.deb" \
        "$publish_directory/libkrw-relaxin.deb"
    cp -p "$dopamine_root/Packages/basebin-link/basebin-link.deb" \
        "$publish_directory/basebin-link.deb"

    (
        cd "$publish_directory"
        shasum -a 256 "${EXPECTED_OUTPUTS[@]}" >.artifact-sha256
        printf '%s\n' "$BASEBIN_INPUT_FINGERPRINT" >.input-sha256
    )

    local output
    for output in "${EXPECTED_OUTPUTS[@]}"; do
        mv -f "$publish_directory/$output" "$OUTPUT_DIRECTORY/$output"
    done
    mv -f "$publish_directory/.artifact-sha256" "$MANIFEST_PATH"
    mv -f "$publish_directory/.input-sha256" "$STAMP_PATH"
    rm -rf "$publish_directory"
    trap - RETURN
}

log_stage "staging vendor sources for $PLATFORM_SDK $MIN_IOS_VERSION"
rm -rf "$WORK_DIRECTORY"
mkdir -p "$WORK_DIRECTORY/Vendor"
rsync -a \
    --exclude .DS_Store \
    "$VENDOR_DOPAMINE/" \
    "$WORK_DIRECTORY/Vendor/Dopamine/"
rsync -a --exclude .DS_Store "$VENDOR_CAPTAINHOOK/" \
    "$WORK_DIRECTORY/Vendor/CaptainHook/"
rsync -a --exclude .DS_Store "$VENDOR_VMAPPLEPHYRW/" \
    "$WORK_DIRECTORY/Vendor/libvmapplephyrw/"

STARTUP_PLIST="$WORK_DIRECTORY/Vendor/Dopamine/BaseBin/_external/basebin/LaunchDaemons/$STARTUP_PLIST_NAME"
plutil -replace Label -string "$APP_BUNDLE_IDENTIFIER.startup" "$STARTUP_PLIST"
IDOWNLOAD_PLIST_DIRECTORY="$WORK_DIRECTORY/Vendor/Dopamine/BaseBin/_external/basebin/LaunchDaemons"
IDOWNLOAD_PLIST="$IDOWNLOAD_PLIST_DIRECTORY/$IDOWNLOAD_PLIST_NAME"
mv "$IDOWNLOAD_PLIST_DIRECTORY/idownloadd.plist" "$IDOWNLOAD_PLIST"
plutil -replace Label -string "$IDOWNLOAD_LABEL" "$IDOWNLOAD_PLIST"
printf '%s\n' "$APP_BUNDLE_IDENTIFIER" \
    >"$WORK_DIRECTORY/Vendor/Dopamine/BaseBin/_external/basebin/.AppIdentifier"
printf '%s\n' "$BASEBIN_VERSION" \
    >"$WORK_DIRECTORY/Vendor/Dopamine/BaseBin/_external/basebin/.version"

FALLBACK_FRAMEWORK="$WORK_DIRECTORY/Vendor/Dopamine/BaseBin/_external/basebin/fallback/CydiaSubstrate.framework"
mkdir -p "$FALLBACK_FRAMEWORK"
ELLEKIT_BINARY="$VENDOR_ELLEKIT/CydiaSubstrate.framework/CydiaSubstrate"
cp -p \
    "$ELLEKIT_BINARY" \
    "$FALLBACK_FRAMEWORK/CydiaSubstrate"
cp -p \
    "$VENDOR_ELLEKIT/CydiaSubstrate.framework/.this_is_ellekit_not_substrate" \
    "$FALLBACK_FRAMEWORK/.this_is_ellekit_not_substrate"

# iOS 27 dyld requires a dylib's LC_ID_DYLIB leaf name to match the @rpath
# request that loaded it. The upstream fallback binary still advertises
# /usr/local/lib/libellekit.dylib; launchdhook/watchdoghook/roothidehooks ask
# for @rpath/CydiaSubstrate.framework/CydiaSubstrate, so normalize the install
# name before signing and trust-cache generation.
/usr/bin/install_name_tool -id \
    '@rpath/CydiaSubstrate.framework/CydiaSubstrate' \
    "$FALLBACK_FRAMEWORK/CydiaSubstrate"

# icli comes from its release. It gets a signature that codesign accepts, with the same entitlements.
dpkg-deb -x "$ICLI_PACKAGE" "$WORK_DIRECTORY/icli"
ICLI_BINARY="$WORK_DIRECTORY/icli/usr/bin/icli"
cp -p "$ICLI_BINARY" "$WORK_DIRECTORY/Vendor/Dopamine/BaseBin/_external/basebin/icli"
ldid -e "$ICLI_BINARY" >"$WORK_DIRECTORY/Vendor/Dopamine/BaseBin/icli.entitlements"

CLANG_DIRECTORY="$(dirname "$(xcrun --find clang)")"
export PATH="$CLANG_DIRECTORY:$PATH"
export RELAXIN_BASEBIN_STAGED_BUILD=1

MIN_VERSION_FLAG="-miphoneos-version-min=$MIN_IOS_VERSION"
IOKIT_LDFLAGS="-framework IOKit"

log_stage "building the BaseBin archive"
"$GNU_MAKE" \
    -C "$WORK_DIRECTORY/Vendor/Dopamine/BaseBin" \
    ARCHS="arm64 arm64e" \
    PLATFORM_SDK="$PLATFORM_SDK" \
    MIN_VERSION_FLAG="$MIN_VERSION_FLAG" \
    MIN_IOS_VERSION="$MIN_IOS_VERSION" \
    DEBUG="$BASEBIN_DEBUG" \
    RELAXIN_DISABLE_A15_PLUS_FULL_PHYSRW="$RELAXIN_DISABLE_A15_PLUS_FULL_PHYSRW" \
    RELAXIN_LEGACY_FRIDA_HOOKS="$RELAXIN_LEGACY_FRIDA_HOOKS" \
    RELAXIN_APP_NAME="$APP_NAME" \
    IOKIT_LDFLAGS="$IOKIT_LDFLAGS" \
    TRUSTCACHE="$TRUSTCACHE" \
    basebin.tar

log_stage "building BaseBin Debian packages"
"$GNU_MAKE" \
    -C "$WORK_DIRECTORY/Vendor/Dopamine/Packages" \
    ARCHS="arm64 arm64e" \
    PLATFORM_SDK="$PLATFORM_SDK" \
    MIN_VERSION_FLAG="$MIN_VERSION_FLAG" \
    MIN_IOS_VERSION="$MIN_IOS_VERSION" \
    DEBUG="$BASEBIN_DEBUG" \
    all

log_stage "validating generated artifacts"
validate_build

log_stage "publishing generated artifacts"
publish_outputs
echo "note: [BaseBin] published resources to $OUTPUT_DIRECTORY"
