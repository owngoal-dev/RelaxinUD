#import "util.h"
#include "info.h"

#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <errno.h>
#import <fcntl.h>
#import <stdio.h>
#import <sys/stat.h>
#import <unistd.h>

#define JB_CF_PREFERENCES_NO_CONTAINER CFSTR("kCFPreferencesNoContainer")

void _CFPreferencesSetValueWithContainer(CFStringRef key,
                                         CFPropertyListRef value,
                                         CFStringRef applicationID,
                                         CFStringRef userName,
                                         CFStringRef hostName,
                                         CFStringRef containerPath);
Boolean _CFPreferencesSynchronizeWithContainer(CFStringRef applicationID,
                                               CFStringRef userName,
                                               CFStringRef hostName,
                                               CFStringRef containerPath);
CFDictionaryRef _CFPreferencesCopyMultipleWithContainer(CFArrayRef keysToFetch,
                                                        CFStringRef applicationID,
                                                        CFStringRef userName,
                                                        CFStringRef hostName,
                                                        CFStringRef containerPath);

static NSString *const JBSpringBoardPreferencesPath = @"/var/mobile/Library/Preferences/com.apple.springboard.plist";
static NSString *const JBShowNonDefaultSystemAppsKey = @"SBShowNonDefaultSystemApps";
static const uid_t JBSpringBoardPreferencesOwner = 501;
static const gid_t JBSpringBoardPreferencesGroup = 501;
static const mode_t JBSpringBoardPreferencesMode = 0600;

NSString *NSPrebootUUIDPath(NSString *relativePath) {
    @autoreleasepool {
        return [NSString stringWithUTF8String:prebootUUIDPath(relativePath.UTF8String)];
    }
}

void _JBFixMobilePermissionsOfDirectory(NSString *directoryPath, BOOL recursive) {
    struct stat s;
    NSURL *directoryURL = [NSURL fileURLWithPath:directoryPath];

    if (stat(directoryURL.fileSystemRepresentation, &s) == 0) {
        if (s.st_uid != 501 || s.st_gid != 501) {
            chown(directoryURL.fileSystemRepresentation, 501, 501);
        }
    }

    if (recursive) {
        NSDirectoryEnumerator *enumerator = [[NSFileManager defaultManager] enumeratorAtURL:directoryURL
                                                                 includingPropertiesForKeys:nil
                                                                                    options:0
                                                                               errorHandler:nil];
        for (NSURL *fileURL in enumerator) {
            if (stat(fileURL.fileSystemRepresentation, &s) == 0) {
                if (s.st_uid != 501 || s.st_gid != 501) {
                    chown(fileURL.fileSystemRepresentation, 501, 501);
                }
            }
        }
    }
}

void JBFixMobilePermissions(void) {
    @autoreleasepool {
        _JBFixMobilePermissionsOfDirectory(JBROOT_PATH(@"/var/mobile"), NO);
        _JBFixMobilePermissionsOfDirectory(JBROOT_PATH(@"/var/mobile/Library"), NO);
        _JBFixMobilePermissionsOfDirectory(JBROOT_PATH(@"/var/mobile/Library/SplashBoard"), YES);
        _JBFixMobilePermissionsOfDirectory(JBROOT_PATH(@"/var/mobile/Library/Application Support"), YES);
        _JBFixMobilePermissionsOfDirectory(JBROOT_PATH(@"/var/mobile/Library/Preferences"), YES);
    }
}

static int JBSetSpringBoardPreferencesPermissions(int descriptor) {
    if (fchown(descriptor, JBSpringBoardPreferencesOwner, JBSpringBoardPreferencesGroup) != 0
        || fchmod(descriptor, JBSpringBoardPreferencesMode) != 0) {
        return errno ?: EIO;
    }
    return 0;
}

static int JBSetNonDefaultSystemAppsVisibleInPlist(bool visible) {
    struct stat originalMetadata = {0};
    BOOL exists = lstat(JBSpringBoardPreferencesPath.fileSystemRepresentation, &originalMetadata) == 0;
    if (!exists && errno != ENOENT)
        return errno ?: EIO;
    if (exists && !S_ISREG(originalMetadata.st_mode))
        return EINVAL;

    NSError *error = nil;
    NSPropertyListFormat format = NSPropertyListBinaryFormat_v1_0;
    NSMutableDictionary *preferences = [NSMutableDictionary dictionary];
    if (exists) {
        NSData *sourceData = [NSData dataWithContentsOfFile:JBSpringBoardPreferencesPath options:0 error:&error];
        if (!sourceData)
            return EIO;
        id propertyList = [NSPropertyListSerialization propertyListWithData:sourceData
                                                                    options:NSPropertyListMutableContainers
                                                                     format:&format
                                                                      error:&error];
        if (![propertyList isKindOfClass:NSMutableDictionary.class])
            return EINVAL;
        preferences = propertyList;
    }

    NSNumber *desiredValue = @(visible);
    if (!exists || ![preferences[JBShowNonDefaultSystemAppsKey] isEqual:desiredValue]) {
        preferences[JBShowNonDefaultSystemAppsKey] = desiredValue;
        NSData *updatedData = [NSPropertyListSerialization dataWithPropertyList:preferences format:format options:0
                                                                          error:&error];
        if (!updatedData)
            return EIO;

        NSString *temporaryPath = [JBSpringBoardPreferencesPath
            stringByAppendingFormat:@".relaxin.%@", NSUUID.UUID.UUIDString];
        if (![updatedData writeToFile:temporaryPath options:NSDataWritingWithoutOverwriting error:&error])
            return EIO;

        const char *temporaryFile = temporaryPath.fileSystemRepresentation;
        int status = 0;
        int temporaryFD = open(temporaryFile, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        if (temporaryFD < 0)
            status = errno ?: EIO;
        if (temporaryFD >= 0) {
            status = JBSetSpringBoardPreferencesPermissions(temporaryFD);
            if (status == 0 && fsync(temporaryFD) != 0)
                status = errno ?: EIO;
            if (close(temporaryFD) != 0 && status == 0)
                status = errno ?: EIO;
        }
        if (status == 0 && rename(temporaryFile, JBSpringBoardPreferencesPath.fileSystemRepresentation) != 0)
            status = errno ?: EIO;
        if (status != 0) {
            unlink(temporaryFile);
            return status;
        }
    }

    int descriptor = open(JBSpringBoardPreferencesPath.fileSystemRepresentation, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0)
        return errno ?: EIO;
    int status = JBSetSpringBoardPreferencesPermissions(descriptor);
    struct stat finalMetadata = {0};
    if (status == 0 && fstat(descriptor, &finalMetadata) != 0)
        status = errno ?: EIO;
    if (status == 0 && fsync(descriptor) != 0)
        status = errno ?: EIO;
    if (close(descriptor) != 0 && status == 0)
        status = errno ?: EIO;
    if (status != 0)
        return status;

    NSDictionary *readback = [NSDictionary dictionaryWithContentsOfFile:JBSpringBoardPreferencesPath];
    if (![readback[JBShowNonDefaultSystemAppsKey] isEqual:desiredValue] || !S_ISREG(finalMetadata.st_mode)
        || finalMetadata.st_uid != JBSpringBoardPreferencesOwner
        || finalMetadata.st_gid != JBSpringBoardPreferencesGroup
        || (finalMetadata.st_mode & 07777) != JBSpringBoardPreferencesMode) {
        return EIO;
    }
    return 0;
}

static int JBSetNonDefaultSystemAppsVisibleWithPreferences(bool visible) {
    uid_t originalEffectiveUser = geteuid();
    gid_t originalEffectiveGroup = getegid();
    bool changedGroup = originalEffectiveGroup != JBSpringBoardPreferencesGroup;
    bool changedUser = originalEffectiveUser != JBSpringBoardPreferencesOwner;

    // CFPreferences sends the task's audit token to cfprefsd. The bootstrap's root
    // credential adoption refreshes that token, so use mobile's identity for this call.
    if (changedGroup && setegid(JBSpringBoardPreferencesGroup) != 0)
        return errno ?: EIO;
    if (changedUser && seteuid(JBSpringBoardPreferencesOwner) != 0) {
        int status = errno ?: EIO;
        if (changedGroup && setegid(originalEffectiveGroup) != 0)
            return errno ?: EIO;
        return status;
    }

    _CFPreferencesSetValueWithContainer((__bridge CFStringRef)JBShowNonDefaultSystemAppsKey,
                                        visible ? kCFBooleanTrue : kCFBooleanFalse,
                                        CFSTR("com.apple.springboard"),
                                        CFSTR("mobile"),
                                        kCFPreferencesAnyHost,
                                        JB_CF_PREFERENCES_NO_CONTAINER);
    Boolean synchronized = _CFPreferencesSynchronizeWithContainer(CFSTR("com.apple.springboard"),
                                                                  CFSTR("mobile"),
                                                                  kCFPreferencesAnyHost,
                                                                  JB_CF_PREFERENCES_NO_CONTAINER);
    NSDictionary *readback = (__bridge_transfer NSDictionary *)
        _CFPreferencesCopyMultipleWithContainer((__bridge CFArrayRef) @[ JBShowNonDefaultSystemAppsKey ],
                                                CFSTR("com.apple.springboard"),
                                                CFSTR("mobile"),
                                                kCFPreferencesAnyHost,
                                                JB_CF_PREFERENCES_NO_CONTAINER);
    int status = synchronized && [readback[JBShowNonDefaultSystemAppsKey] isEqual:@(visible)] ? 0 : EIO;
    if (changedUser && seteuid(originalEffectiveUser) != 0)
        status = errno ?: EIO;
    if (changedGroup && setegid(originalEffectiveGroup) != 0)
        status = errno ?: EIO;
    return status;
}

int JBSetNonDefaultSystemAppsVisible(bool visible) {
    @autoreleasepool {
        // Conservative safety boundary, not a known OS behavior seam: preserve the CFPreferences
        // path verified through iOS 17.3.1; direct plist writes were introduced only to extend
        // A13/A14 support across iOS 17.4–26.0.1. The exact transition build is unknown.
        if (@available(iOS 17.4, tvOS 17.4, visionOS 1.1, *)) {
            if (JBSetNonDefaultSystemAppsVisibleInPlist(visible) == 0) {
                // Keep cfprefsd's cache in sync so it cannot overwrite the file
                // with the old value before the userspace reboot.
                int status = JBSetNonDefaultSystemAppsVisibleWithPreferences(visible);
                if (status != 0)
                    JBLogError("SpringBoard visibility preferences sync/readback failed visible=%d status=%d",
                               visible,
                               status);
                return 0;
            }
        }
        return JBSetNonDefaultSystemAppsVisibleWithPreferences(visible);
    }
}
