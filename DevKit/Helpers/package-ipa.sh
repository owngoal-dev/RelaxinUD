#!/usr/bin/env bash
# Sign the built app ad hoc and pack it.
#
# usage: package-ipa.sh <app> <entitlements> <output.ipa>
set -euo pipefail

[ "$#" -eq 3 ] || {
    echo "usage: $0 <app> <entitlements> <output.ipa>" >&2
    exit 64
}
APP="$1"
ENTITLEMENTS="$2"
OUTPUT="$3"
EXECUTABLE="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$APP/Info.plist")"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/relaxin-ipa.XXXXXX")"
trap 'rm -rf -- "${WORK_DIR:?}"' EXIT
STAGED="$WORK_DIR/Payload/${APP##*/}"
mkdir "$WORK_DIR/Payload"
/usr/bin/ditto --norsrc --noextattr --noqtn --noacl "$APP" "$STAGED"

# From the inside out: the app's signature covers those of its libraries.
sign() {
    /usr/bin/codesign --force --sign - --timestamp=none --pagesize 4096 "$@" 2>/dev/null
}
sign "$STAGED"/*.dylib "$STAGED"/Frameworks/*.framework
sign --generate-entitlement-der --entitlements "$ENTITLEMENTS" "$STAGED"
/usr/bin/codesign --verify --deep --strict "$STAGED"

# Every entitlement has to be in the signature of every architecture.
/usr/bin/plutil -convert xml1 -o "$WORK_DIR/expected.plist" "$ENTITLEMENTS"
for architecture in $(/usr/bin/lipo -archs "$STAGED/$EXECUTABLE"); do
    /usr/bin/codesign -d --architecture "$architecture" --entitlements - --xml "$STAGED/$EXECUTABLE" 2>/dev/null |
        /usr/bin/plutil -convert xml1 -o "$WORK_DIR/signed.plist" -
    cmp -s "$WORK_DIR/expected.plist" "$WORK_DIR/signed.plist" || {
        echo "error: the $architecture signature does not have the entitlements in $ENTITLEMENTS" >&2
        exit 65
    }
done

rm -f -- "$OUTPUT"
(cd "$WORK_DIR" && COPYFILE_DISABLE=1 /usr/bin/zip -qry -X packed.ipa Payload)
/usr/bin/unzip -tq "$WORK_DIR/packed.ipa" >/dev/null
mv -f -- "$WORK_DIR/packed.ipa" "$OUTPUT"
echo "Packed $OUTPUT"
