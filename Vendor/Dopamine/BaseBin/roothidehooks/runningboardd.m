#include "common.h"

#import <Foundation/Foundation.h>
#include <roothide.h>
#import <substrate.h>

@interface RBProcess : NSObject
- (pid_t)rbs_pid;
@end

static NSSet<NSString *> *current_jailbreak_root_paths(void) {
    unsigned long long jailbreakBrand = jbrand();
    return [NSSet setWithObjects:[NSString stringWithFormat:@"/var/containers/Bundle/Application/.jbroot-%016llX",
                                                            jailbreakBrand],
                                 [NSString stringWithFormat:@"/var/mobile/Containers/Shared/AppGroup/.jbroot-%016llX",
                                                            jailbreakBrand],
                                 nil];
}

static NSSet<NSString *> *(*originalAllowedLockedFilePaths)(id process, SEL selector);

static NSSet<NSString *> *replacement_allowed_locked_file_paths(id process, SEL selector) {
    NSSet *originalPaths = originalAllowedLockedFilePaths(process, selector);
    if (!originalPaths)
        return nil;

    pid_t pid = [(RBProcess *)process rbs_pid];
    if (pid <= 0)
        return originalPaths;

    const char *processPath = proc_get_path(pid, NULL);
    if (!processPath)
        return originalPaths;
    const char *rootFileSystemPath = rootfs(processPath);
    if (!rootFileSystemPath || strncmp(rootFileSystemPath, "/rootfs/", sizeof("/rootfs/") - 1) == 0)
        return originalPaths;

    NSMutableSet *allowedPaths = [originalPaths mutableCopy];
    [allowedPaths unionSet:current_jailbreak_root_paths()];
    return [allowedPaths copy];
}

void runningboardd_init(void) {
    MSImageRef runningBoardImage = MSGetImageByName(
        "/System/Library/PrivateFrameworks/RunningBoard.framework/RunningBoard");
    void *allowedLockedFilePaths = runningBoardImage
        ? MSFindSymbol(runningBoardImage, "-[RBProcess _allowedLockedFilePaths]")
        : NULL;
    if (!allowedLockedFilePaths) {
        RHLogError(@"RootHide Hooks: missing -[RBProcess _allowedLockedFilePaths]");
        return;
    }

    MSHookFunction(allowedLockedFilePaths,
                   (void *)&replacement_allowed_locked_file_paths,
                   (void **)&originalAllowedLockedFilePaths);
    RHLogDebug(@"RunningBoard hooks initialized");
}
