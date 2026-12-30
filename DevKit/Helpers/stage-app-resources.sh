#!/usr/bin/env bash
# Build phase of the app: copy the bootstrap, the packages and BaseBin into it.
set -euo pipefail

APP="$TARGET_BUILD_DIR/$UNLOCALIZED_RESOURCES_FOLDER_PATH"
BOOTSTRAP="$SRCROOT/build/BootstrapResources"
BASEBIN="$RELAXIN_BASEBIN_LIBRARY_DIR"

"$SRCROOT/DevKit/Helpers/fetch-resources.sh"
for file in \
    "$BOOTSTRAP"/{bootstrap-iphoneos-arm64e.tar.zst,irisin.deb,umbra.deb} \
    "$BASEBIN"/{basebin.tar,basebin.tc,libroot.deb,libkrw-relaxin.deb,basebin-link.deb} \
    "$BASEBIN"/{libjailbreak,libxpf,libchoma}.dylib; do
    /usr/bin/ditto "$file" "$APP/${file##*/}"
done

# launchd starts the app only when this file is next to its executable.
/usr/bin/touch "$TARGET_BUILD_DIR/$EXECUTABLE_PATH.roothide"
