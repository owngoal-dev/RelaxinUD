//
//  RLXJailbreakApplications.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXJailbreakApplications.h"
#import "RLXBootstrapRootScanner.h"

#import <CoreServices/LSApplicationProxy.h>

#import "Log/RLXEngineLog.h"

#include <errno.h>

#include <libjailbreak/status.h>

@interface LSApplicationWorkspace : NSObject

+ (instancetype)defaultWorkspace;
- (NSArray<LSApplicationProxy *> *)allApplications;
- (BOOL)unregisterApplication:(NSURL *)url;

@end

static NSString *rlx_normalized_application_path(NSString *path) {
    path = path.stringByStandardizingPath;
    if ([path hasPrefix:@"/private/var/"]) {
        path = [path substringFromIndex:@"/private".length];
    }
    return path;
}

static int rlx_matching_jailbreak_apps(NSString *root, NSArray<NSURL *> **matchesOut) {
    *matchesOut = @[];
    NSString *applicationsDirectory = [root stringByAppendingPathComponent:@"Applications"];
    NSError *directoryError = nil;
    NSArray<NSString *> *applications = [NSFileManager.defaultManager contentsOfDirectoryAtPath:applicationsDirectory
                                                                                          error:&directoryError];
    if (!applications) {
        if ([directoryError.domain isEqualToString:NSCocoaErrorDomain]
            && (directoryError.code == NSFileNoSuchFileError || directoryError.code == NSFileReadNoSuchFileError)) {
            return 0;
        }
        return EIO;
    }
    if (applications.count == 0) {
        return 0;
    }

    NSMutableSet<NSString *> *applicationPaths = [NSMutableSet setWithCapacity:applications.count];
    for (NSString *application in applications) {
        NSString *path = [applicationsDirectory stringByAppendingPathComponent:application];
        [applicationPaths addObject:rlx_normalized_application_path(path)];
    }

    Class workspaceClass = NSClassFromString(@"LSApplicationWorkspace");
    if (!workspaceClass || ![workspaceClass respondsToSelector:@selector(defaultWorkspace)]) {
        return ENOSYS;
    }

    @try {
        LSApplicationWorkspace *workspace = [workspaceClass defaultWorkspace];
        if (![workspace respondsToSelector:@selector(allApplications)]
            || ![workspace respondsToSelector:@selector(unregisterApplication:)]) {
            return ENOSYS;
        }

        NSArray<LSApplicationProxy *> *installedApplications = workspace.allApplications;
        if (![installedApplications isKindOfClass:NSArray.class]) {
            return EIO;
        }

        NSMutableArray<NSURL *> *matches = [NSMutableArray array];
        for (LSApplicationProxy *application in installedApplications) {
            NSURL *applicationURL = application.bundleURL;
            NSString *applicationPath = rlx_normalized_application_path(applicationURL.path);
            if (!applicationPath || ![applicationPaths containsObject:applicationPath]) {
                continue;
            }
            [matches addObject:applicationURL];
        }
        *matchesOut = matches;
    } @catch (__unused NSException *exception) {
        return EIO;
    }
    return 0;
}

void rlx_unregister_jailbreak_root_applications(NSString *directory, NSUInteger *unregisteredCount) {
    RLXBootstrapRootScanner *scanner = [[RLXBootstrapRootScanner alloc] init];
    NSArray<NSString *> *items = [NSFileManager.defaultManager contentsOfDirectoryAtPath:directory error:nil];
    for (NSString *item in items) {
        if (![scanner rootName:item containsBrand:NULL]) {
            continue;
        }

        NSString *root = [directory stringByAppendingPathComponent:item];
        NSArray<NSURL *> *matches = nil;
        int status = rlx_matching_jailbreak_apps(root, &matches);
        if (status == 0 && matches.count > 0) {
            @try {
                LSApplicationWorkspace *workspace = [NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace];
                for (NSURL *url in matches) {
                    if (![workspace unregisterApplication:url]) {
                        NSString *message = [NSString
                            stringWithFormat:@"application unregister rejected path=%@", url.path];
                        rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXBootstrapRemoval", message.UTF8String);
                    } else {
                        *unregisteredCount += 1;
                    }
                }
            } @catch (__unused NSException *exception) {
                status = EIO;
            }
        }
        if (status != 0) {
            NSString *message = [NSString
                stringWithFormat:@"application unregistration failed path=%@ status=%s", root, jbstatus_string(status)];
            rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXBootstrapRemoval", message.UTF8String);
        }
    }
}

NSArray<NSString *> *rlx_jailbreak_application_directories_with_records(void) {
    RLXBootstrapRootScanner *scanner = [[RLXBootstrapRootScanner alloc] init];
    NSMutableArray<NSString *> *directories = [NSMutableArray array];
    for (NSString *item in [NSFileManager.defaultManager contentsOfDirectoryAtPath:RLXPrimaryRootDirectory error:nil]) {
        if (![scanner rootName:item containsBrand:NULL])
            continue;
        NSString *root = [RLXPrimaryRootDirectory stringByAppendingPathComponent:item];
        NSArray<NSURL *> *matches = nil;
        int status = rlx_matching_jailbreak_apps(root, &matches);
        if (status != 0) {
            NSString *message = [NSString
                stringWithFormat:@"application discovery failed path=%@ status=%s", root, jbstatus_string(status)];
            rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXBootstrapRemoval", message.UTF8String);
        } else if (matches.count > 0) {
            [directories addObject:[root stringByAppendingPathComponent:@"Applications"]];
        }
    }
    return directories;
}
