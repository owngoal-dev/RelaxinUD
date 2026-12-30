#include "common.h"

#import <Foundation/Foundation.h>
#include <TargetConditionals.h>
#import <mach-o/dyld.h>

NSString *safe_get_executable_path() {
    char executablePathC[PATH_MAX];
    uint32_t executablePathCSize = sizeof(executablePathC);
    _NSGetExecutablePath(&executablePathC[0], &executablePathCSize);
    return [NSString stringWithUTF8String:executablePathC];
}

NSString *get_process_name() {
    return safe_get_executable_path().lastPathComponent;
}

__attribute__((constructor)) static void roothide_hooks_initialize(void) {
    NSString *processName = get_process_name();
    if ([processName isEqualToString:@"cfprefsd"]) {
        extern void cfprefsd_init(void);
        cfprefsd_init();
    } else if ([processName isEqualToString:@"lsd"]) {
        extern void lsd_init(void);
        lsd_init();
    } else if ([processName isEqualToString:@"SpringBoard"]) {
        extern void springboard_init(void);
        springboard_init();
    } else if ([processName isEqualToString:@"runningboardd"]) {
        extern void runningboardd_init(void);
        runningboardd_init();
    } else if ([processName isEqualToString:@"com.apple.DocumentManager.Service"]) {
        extern void documentmanager_init(void);
        documentmanager_init();
    }
}
