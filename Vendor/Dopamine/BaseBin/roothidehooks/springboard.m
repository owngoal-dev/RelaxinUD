#import <Foundation/Foundation.h>
#import <fcntl.h>
#include <roothide.h>

#include "Hooking.h"
#include "common.h"

static int (*originalFcntl)(int fileDescriptor, int command, ...);

static int replacement_fcntl(int fileDescriptor, int command, ...) {
    if (command == F_SETPROTECTIONCLASS) {
        char filePath[PATH_MAX];
        if (originalFcntl(fileDescriptor, F_GETPATH, filePath) != -1
            && isSubPathOf(filePath, jbroot("/var/mobile/Library/SplashBoard/Snapshots/"))) {
            return 0;
        }
    }

    va_list arguments;
    va_start(arguments, command);
    const void *argument1 = va_arg(arguments, void *);
    const void *argument2 = va_arg(arguments, void *);
    const void *argument3 = va_arg(arguments, void *);
    const void *argument4 = va_arg(arguments, void *);
    const void *argument5 = va_arg(arguments, void *);
    const void *argument6 = va_arg(arguments, void *);
    const void *argument7 = va_arg(arguments, void *);
    const void *argument8 = va_arg(arguments, void *);
    const void *argument9 = va_arg(arguments, void *);
    const void *argument10 = va_arg(arguments, void *);
    va_end(arguments);

    return originalFcntl(fileDescriptor,
                         command,
                         argument1,
                         argument2,
                         argument3,
                         argument4,
                         argument5,
                         argument6,
                         argument7,
                         argument8,
                         argument9,
                         argument10);
}

@interface XBSnapshotContainerIdentity : NSObject
@property NSString *bundleIdentifier;
@end

CHDeclareClass(XBSnapshotContainerIdentity);

CHMethod0(NSString *, XBSnapshotContainerIdentity, snapshotContainerPath) {
    NSString *path = CHSuper0(XBSnapshotContainerIdentity, snapshotContainerPath);

    if ([path hasPrefix:@"/var/mobile/Library/SplashBoard/Snapshots/"]
        && (![self.bundleIdentifier hasPrefix:@"com.apple."]
            || is_apple_internal_identifier(self.bundleIdentifier.UTF8String))) {
        path = jbroot(path);
    }

    return path;
}

void springboard_init(void) {
    CHLoadLateClass(XBSnapshotContainerIdentity);

    CHHook0(XBSnapshotContainerIdentity, snapshotContainerPath);

    MSHookFunction((void *)&fcntl, (void *)&replacement_fcntl, (void **)&originalFcntl);

    RHLogDebug(@"SpringBoard hooks initialized");
}
