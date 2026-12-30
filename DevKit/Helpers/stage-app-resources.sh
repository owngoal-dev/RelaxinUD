#!/usr/bin/env bash
# Build phase of the app: copy the start of the jailbreak root, the packages and BaseBin into it.
set -euo pipefail

APP="$TARGET_BUILD_DIR/$UNLOCALIZED_RESOURCES_FOLDER_PATH"
BOOTSTRAP="$SRCROOT/build/BootstrapResources"
BASEBIN="$RELAXIN_BASEBIN_LIBRARY_DIR"

"$SRCROOT/DevKit/Helpers/fetch-resources.sh" roothide.deb irisin.deb
"$SRCROOT/DevKit/Helpers/check-irisin-managed.py" "$BOOTSTRAP/irisin.deb"
"$SRCROOT/DevKit/Helpers/build-root-archive.py" "$BOOTSTRAP/roothide.deb" "$BOOTSTRAP/root.tar"
for file in \
    "$BOOTSTRAP"/{root.tar,irisin.deb} \
    "$BASEBIN"/{basebin.tar,basebin.tc,libroot.deb,libkrw-relaxin.deb,basebin-link.deb} \
    "$BASEBIN"/{libjailbreak,libxpf,libchoma}.dylib; do
    /usr/bin/ditto "$file" "$APP/${file##*/}"
done

# launchd starts the app only when this file is next to its executable.
/usr/bin/touch "$TARGET_BUILD_DIR/$EXECUTABLE_PATH.roothide"
