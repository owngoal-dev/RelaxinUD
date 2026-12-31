#include "common.h"

#import <Foundation/Foundation.h>
#include <roothide.h>
#import <substrate.h>

CFURLRef (*orig__CFCopyHomeDirURLForUser)(const char *username, bool fallbackToHome) = NULL;

CFURLRef new__CFCopyHomeDirURLForUser(const char *username, bool fallbackToHome) {
    CFURLRef homeDirectoryURL = orig__CFCopyHomeDirURLForUser(username, fallbackToHome);

    char homeDirectoryPath[PATH_MAX] = {0};
    if (CFURLGetFileSystemRepresentation(homeDirectoryURL, 0, (UInt8 *)homeDirectoryPath, sizeof(homeDirectoryPath))) {
        const char *rootFileSystemPath = rootfs(homeDirectoryPath);
        if (strncmp(rootFileSystemPath, "/rootfs/", sizeof("/rootfs/") - 1) == 0) {
            CFRelease(homeDirectoryURL);

            const char *redirectedPath = jbroot(homeDirectoryPath);
            homeDirectoryURL = CFURLCreateFromFileSystemRepresentation(kCFAllocatorDefault,
                                                                       (const UInt8 *)redirectedPath,
                                                                       strlen(redirectedPath),
                                                                       true);
        }
    }

    return homeDirectoryURL;
}

__attribute__((visibility("default"))) void pathhook() {
    MSImageRef coreFoundationImage = MSGetImageByName(
        "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation");
    void *cfCopyHomeDirURLForUserPointer = MSFindSymbol(coreFoundationImage, "__CFCopyHomeDirURLForUser");
    if (cfCopyHomeDirURLForUserPointer) {
        MSHookFunction(cfCopyHomeDirURLForUserPointer,
                       (void *)&new__CFCopyHomeDirURLForUser,
                       (void **)&orig__CFCopyHomeDirURLForUser);
    }
}
