#import <Foundation/Foundation.h>

#include "../libjailbreak.h"
#include "../log.h"
#include "common.h"

#define APP_PATH_PREFIX "/private/var/containers/Bundle/Application/"
#define NULL_UUID "00000000-0000-0000-0000-000000000000"

NSString *getAppBundlePathFromSpawnPath(const char *path) {
    if (!path)
        return nil;

    char absolutePath[PATH_MAX];
    if (!realpath(path, absolutePath))
        return nil;

    if (strncmp(absolutePath, APP_PATH_PREFIX, sizeof(APP_PATH_PREFIX) - 1) != 0)
        return nil;

    char *bundleIdentifierStart = absolutePath + sizeof(APP_PATH_PREFIX) - 1;
    char *bundleIdentifierEnd = strchr(bundleIdentifierStart, '/');
    if (!bundleIdentifierEnd)
        return nil;

    // Determine whether this is a normal app or a jailbreak app or daemon.
    if ((bundleIdentifierEnd - bundleIdentifierStart) != (sizeof(NULL_UUID) - 1))
        return nil;

    char *appExtension = strstr(bundleIdentifierEnd, ".app/");
    if (!appExtension)
        return nil;

    appExtension[sizeof(".app/") - 1] = '\0';

    return [NSString stringWithUTF8String:absolutePath];
}

// Get the app's main bundle identifier from a plug-in executable path.
NSString *getAppIdentifierFromPath(const char *path) {
    if (!path)
        return nil;

    NSString *bundlePath = getAppBundlePathFromSpawnPath(path);
    if (!bundlePath)
        return nil;

    NSDictionary *applicationInfo = [NSDictionary
        dictionaryWithContentsOfFile:[NSString stringWithFormat:@"%@/Info.plist", bundlePath]];
    if (!applicationInfo)
        return nil;

    NSString *identifier = applicationInfo[@"CFBundleIdentifier"];
    if (!identifier)
        return nil;

    return identifier;
}

NSSet *builtin_apps() {
    static NSSet *apps = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        apps = [NSSet setWithObjects:@"com.aapl.relaxin", nil];
        NSString *customBundleID = [NSString stringWithContentsOfFile:JBROOT_PATH(@"/basebin/.AppIdentifier")
                                                             encoding:NSUTF8StringEncoding
                                                                error:nil];
        if (customBundleID && customBundleID.length > 0) {
            apps = [apps setByAddingObject:customBundleID];
        }
    });
    return apps;
}

bool isBlacklistedApp(const char *identifier) {
    if (!identifier)
        return false;

    if ([builtin_apps() containsObject:@(identifier)])
        return false;

    NSString *configFilePath = JBROOT_PATH(@"/var/mobile/Library/RootHide/RootHideConfig.plist");
    NSDictionary *rootHideConfig = [NSDictionary dictionaryWithContentsOfFile:configFilePath];
    if (!rootHideConfig)
        return false;

    NSDictionary *appConfig = rootHideConfig[@"appconfig"];
    if (!appConfig)
        return false;

    NSNumber *blacklisted = appConfig[@(identifier)];
    if (!blacklisted)
        return false;

    return blacklisted.boolValue;
}

bool isBlacklistedPath(const char *path) {
    if (!path)
        return false;
    NSString *identifier = getAppIdentifierFromPath(path);
    if (!identifier)
        return false;
    return isBlacklistedApp(identifier.UTF8String);
}

bool isBlacklistedPid(pid_t pid) {
    char path[PATH_MAX] = {0};
    return isBlacklistedPath(proc_get_path(pid, path));
}
