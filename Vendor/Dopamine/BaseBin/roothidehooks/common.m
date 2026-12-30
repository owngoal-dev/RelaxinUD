#include "common.h"

#import <Foundation/Foundation.h>
#include <roothide.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>

bool is_jailbreak_bundle_path(const char *path) {
    // A missing path may represent a system bundle.
    if (!path)
        return false;

    struct statfs fileSystemInfo;
    if (statfs(path, &fileSystemInfo) != 0) {
        // A nonexistent path may represent a jailbreak bundle.
        return true;
    }

    if (strcmp(fileSystemInfo.f_mntonname, "/") == 0) {
        // Anything on the root filesystem is not a jailbreak bundle.
        return false;
    }

    if (strcmp(fileSystemInfo.f_mntonname, "/private/preboot") == 0) {
        // System bundles on preboot are not jailbreak bundles.
        return false;
    }

    if (isRemovableBundlePath(path)) {
        if (!hasTrollstoreMarker(path)) {
            // Normal app bundle.
            return false;
        }
    }

    return true;
}
