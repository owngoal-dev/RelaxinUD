#include <errno.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <xpc/xpc.h>

#import <Foundation/Foundation.h>
#import <libjailbreak/util.h>

#import "update.h"

static const char *const kJBUpdateProfileRequirementsEntry = "basebin/system-info-profile";

static int jbupdate_validate_basebin_profile(const char *baseBinTarPath) {
    void *requirements = NULL;
    size_t requirementsSize = 0;
    int status = libarchive_read_entry_allocated(baseBinTarPath,
                                                 kJBUpdateProfileRequirementsEntry,
                                                 &requirements,
                                                 &requirementsSize);
    if (status != 0) {
        JBLogError("BaseBin update profile validation failed phase=read-requirements status=%d entry=%s",
                   status,
                   kJBUpdateProfileRequirementsEntry);
        return status == ENOENT ? EPROTO : status;
    }

    xpc_object_t currentProfile = jbinfo_get_serialized();
    char *invalidField = NULL;
    status = jbinfo_validate_profile_requirements(currentProfile, requirements, requirementsSize, &invalidField);
    if (status != 0) {
        const char *recovery = "abort-update";
        if (status == ENOTSUP)
            recovery = "full-rejailbreak";
        else if (status == EPROTO)
            recovery = "full-rejailbreak-or-replace-package";
        JBLogError("BaseBin update profile validation failed phase=compatibility status=%d field=%s recovery=%s",
                   status,
                   invalidField ?: "(manifest)",
                   recovery);
    }
    free(invalidField);
    free(requirements);
    return status;
}

int jbupdate_stage_basebin(const char *baseBinTarPath) {
    int status = jbupdate_validate_basebin_profile(baseBinTarPath);
    if (status != 0)
        return status;
    return setenv("STAGED_JAILBREAK_UPDATE", baseBinTarPath, 1) == 0 ? 0 : errno;
}

static void jbupdate_patch_launch_daemons(void) {
    NSURL *launchDaemonsURL = [NSURL fileURLWithPath:JBROOT_PATH(@"/basebin/LaunchDaemons")];
    NSArray<NSURL *> *launchDaemons = [NSFileManager.defaultManager contentsOfDirectoryAtURL:launchDaemonsURL
                                                                  includingPropertiesForKeys:nil
                                                                                     options:0
                                                                                       error:nil];
    for (NSURL *launchDaemonURL in launchDaemons) {
        NSString *propertyListPath = launchDaemonURL.path;
        NSMutableDictionary *propertyList = [NSMutableDictionary dictionaryWithContentsOfFile:propertyListPath];
        NSMutableArray *arguments = [propertyList[@"ProgramArguments"] mutableCopy];
        if (!propertyList || !arguments)
            continue;

        BOOL changed = NO;
        for (NSUInteger index = 0; index < arguments.count; index++) {
            NSString *argument = arguments[index];
            if (![argument containsString:@"@JBROOT@"]) {
                continue;
            }

            arguments[index] = [argument stringByReplacingOccurrencesOfString:@"@JBROOT@" withString:JBROOT_PATH(@"/")];
            changed = YES;
        }
        if (changed) {
            propertyList[@"ProgramArguments"] = arguments;
            [propertyList writeToFile:propertyListPath atomically:NO];
        }
    }
}

int jbupdate_basebin(const char *baseBinTarPath) {
    @autoreleasepool {
        int status = jbupdate_validate_basebin_profile(baseBinTarPath);
        if (status != 0)
            return status;

        NSString *previousVersion = [NSString stringWithContentsOfFile:JBROOT_PATH(@"/basebin/.version")
                                                              encoding:NSUTF8StringEncoding
                                                                 error:nil]
            ?: @"2.0";
        NSString *extractionPath = [NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
        status = libarchive_unarchive(baseBinTarPath, extractionPath.fileSystemRepresentation);
        if (status != 0) {
            [NSFileManager.defaultManager removeItemAtPath:extractionPath error:nil];
            return status;
        }

        NSString *stagedBaseBin = [extractionPath stringByAppendingPathComponent:@"basebin"];
        NSString *trustCachePath = [stagedBaseBin stringByAppendingPathComponent:@"basebin.tc"];
        if (![NSFileManager.defaultManager fileExistsAtPath:trustCachePath]) {
            [NSFileManager.defaultManager removeItemAtPath:extractionPath error:nil];
            return ENOENT;
        }

        status = randomizeAndAppendBasebinTrustcache(stagedBaseBin.fileSystemRepresentation);
        if (status != 0) {
            [NSFileManager.defaultManager removeItemAtPath:extractionPath error:nil];
            return status;
        }
        [NSFileManager.defaultManager removeItemAtPath:trustCachePath error:nil];

        NSArray<NSString *> *stagedItems = [NSFileManager.defaultManager contentsOfDirectoryAtPath:stagedBaseBin
                                                                                             error:nil];
        for (NSString *item in stagedItems) {
            NSString *source = [stagedBaseBin stringByAppendingPathComponent:item];
            NSString *destination = [JBROOT_PATH(@"/basebin") stringByAppendingPathComponent:item];
            [NSFileManager.defaultManager removeItemAtPath:destination error:nil];
            if (![NSFileManager.defaultManager copyItemAtPath:source toPath:destination error:nil]) {
                [NSFileManager.defaultManager removeItemAtPath:extractionPath error:nil];
                return EIO;
            }
        }
        [NSFileManager.defaultManager removeItemAtPath:extractionPath error:nil];

        if (chmod(JBROOT_PATH("/basebin/jbctl"), S_ISUID | 0755) != 0)
            return errno;
        jbupdate_patch_launch_daemons();

        NSString *newVersion = [NSString stringWithContentsOfFile:JBROOT_PATH(@"/basebin/.version")
                                                         encoding:NSUTF8StringEncoding
                                                            error:nil];
        if (!newVersion)
            return EINVAL;

        setenv("JBUPDATE_PREV_VERSION", previousVersion.UTF8String, 1);
        setenv("JBUPDATE_NEW_VERSION", newVersion.UTF8String, 1);
        return 0;
    }
}

void jbupdate_finalize_stage2(void) {
    JBFixMobilePermissions();
}
