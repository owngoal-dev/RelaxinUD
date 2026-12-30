#import <Foundation/Foundation.h>
#include <roothide.h>
#include <spawn.h>
#import <substrate.h>

#include "common.h"

extern char **environ;

// Or -[Copier initWithSourceURL:uniqueIdentifier:destURL:callbackTarget:selector:options:] in transitd.
NSURL *(*orig_LSGetInboxURLForBundleIdentifier)(NSString *bundleIdentifier) = NULL;

NSURL *new_LSGetInboxURLForBundleIdentifier(NSString *bundleIdentifier) {
    NSURL *pathURL = orig_LSGetInboxURLForBundleIdentifier(bundleIdentifier);

    if (![bundleIdentifier hasPrefix:@"com.apple."] &&
        [pathURL.path hasPrefix:@"/var/mobile/Library/Application Support/Containers/"]) {
        pathURL = [NSURL
            fileURLWithPath:
                jbroot(pathURL.path)]; // Requires file read/write sandbox access to the jailbreak root under /var/.
    }

    return pathURL;
}

int (*orig_LSServer_RebuildApplicationDatabases)() = NULL;

int new_LSServer_RebuildApplicationDatabases() {
    int result = orig_LSServer_RebuildApplicationDatabases();

    if (access(jbroot("/.disable_auto_uicache"), F_OK) == 0)
        return result;

    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        // Ensure jailbreak apps are re-added to the icon cache after the system reloads it.
        char *const arguments[] = {"/usr/bin/uicache", "-a", NULL};
        const char *uicachePath = jbroot(arguments[0]);
        if (access(uicachePath, F_OK) == 0) {
            pid_t pid = 0;
            int spawnError = posix_spawn(&pid, uicachePath, NULL, NULL, arguments, environ);
            if (spawnError == 0) {
                cmd_wait_for_exit(pid);
            }
        }
    });

    return result;
}

void lsd_init(void) {
    MSImageRef coreServicesImage = MSGetImageByName("/System/Library/Frameworks/CoreServices.framework/CoreServices");

    void *lsGetInboxURLForBundleIdentifierPointer = MSFindSymbol(coreServicesImage,
                                                                 "__LSGetInboxURLForBundleIdentifier");
    if (lsGetInboxURLForBundleIdentifierPointer) {
        MSHookFunction(lsGetInboxURLForBundleIdentifierPointer,
                       (void *)&new_LSGetInboxURLForBundleIdentifier,
                       (void **)&orig_LSGetInboxURLForBundleIdentifier);
    }

    void *lsServerRebuildApplicationDatabasesPointer = MSFindSymbol(coreServicesImage,
                                                                    "__LSServer_RebuildApplicationDatabases");
    if (lsServerRebuildApplicationDatabasesPointer) {
        MSHookFunction(lsServerRebuildApplicationDatabasesPointer,
                       (void *)&new_LSServer_RebuildApplicationDatabases,
                       (void **)&orig_LSServer_RebuildApplicationDatabases);
    }

    RHLogDebug(@"lsd hooks initialized");
}
