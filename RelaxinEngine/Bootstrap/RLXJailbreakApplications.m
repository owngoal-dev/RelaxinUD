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
    while (path.length > 1 && [path hasSuffix:@"/"]) {
        path = [path substringToIndex:path.length - 1];
    }
    return path;
}

static NSString *_Nullable rlx_jailbreak_applications_directory_for_path(NSString *path,
                                                                       NSString *rootsDirectory,
                                                                       RLXBootstrapRootScanner *scanner) {
    if (path.length == 0 || rootsDirectory.length == 0) {
        return nil;
    }

    NSString *normalizedPath = rlx_normalized_application_path(path);
    NSString *normalizedRoots = rlx_normalized_application_path(rootsDirectory);
    NSString *prefix = [normalizedRoots stringByAppendingString:@"/"];
    if (![normalizedPath hasPrefix:prefix]) {
        return nil;
    }

    NSString *remainder = [normalizedPath substringFromIndex:prefix.length];
    NSRange separator = [remainder rangeOfString:@"/"];
    if (separator.location == NSNotFound || separator.location == 0) {
        return nil;
    }

    NSString *rootName = [remainder substringToIndex:separator.location];
    if (![scanner rootName:rootName containsBrand:NULL]) {
        return nil;
    }

    NSString *subpath = [remainder substringFromIndex:separator.location + 1];
    static NSString *const applicationsPrefix = @"Applications/";
    if (![subpath hasPrefix:applicationsPrefix]) {
        return nil;
    }

    NSString *entry = [subpath substringFromIndex:applicationsPrefix.length];
    if (entry.length == 0 || [entry containsString:@"/"] || [entry isEqualToString:@"."]
        || [entry isEqualToString:@".."]) {
        return nil;
    }

    return [[normalizedRoots stringByAppendingPathComponent:rootName] stringByAppendingPathComponent:@"Applications"];
}

static int rlx_collect_jailbreak_applications(NSString *rootsDirectory,
                                              NSArray<NSURL *> *_Nullable *_Nullable matchesOut,
                                              NSArray<NSString *> *_Nullable *_Nullable directoriesOut) {
    if (matchesOut) {
        *matchesOut = @[];
    }
    if (directoriesOut) {
        *directoriesOut = @[];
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

        RLXBootstrapRootScanner *scanner = [[RLXBootstrapRootScanner alloc] init];
        NSMutableArray<NSURL *> *matches = [NSMutableArray array];
        NSMutableSet<NSString *> *directories = [NSMutableSet set];
        for (LSApplicationProxy *application in installedApplications) {
            NSURL *applicationURL = application.bundleURL;
            if (!applicationURL.isFileURL || applicationURL.path.length == 0) {
                continue;
            }
            NSString *applicationsDirectory = rlx_jailbreak_applications_directory_for_path(applicationURL.path,
                                                                                            rootsDirectory,
                                                                                            scanner);
            if (!applicationsDirectory) {
                continue;
            }
            [matches addObject:applicationURL];
            [directories addObject:applicationsDirectory];
        }
        if (matchesOut) {
            *matchesOut = matches;
        }
        if (directoriesOut) {
            *directoriesOut = [directories.allObjects sortedArrayUsingSelector:@selector(compare:)];
        }
    } @catch (__unused NSException *exception) {
        return EIO;
    }
    return 0;
}

void rlx_unregister_jailbreak_root_applications(NSString *directory, NSUInteger *unregisteredCount) {
    NSArray<NSURL *> *matches = nil;
    int status = rlx_collect_jailbreak_applications(directory, &matches, NULL);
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
            stringWithFormat:@"application unregistration failed path=%@ status=%s", directory, jbstatus_string(status)];
        rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXBootstrapRemoval", message.UTF8String);
    }
}

NSArray<NSString *> *rlx_jailbreak_application_directories_with_records(void) {
    NSArray<NSString *> *directories = nil;
    int status = rlx_collect_jailbreak_applications(RLXPrimaryRootDirectory, NULL, &directories);
    if (status != 0) {
        NSString *message = [NSString stringWithFormat:@"application discovery failed path=%@ status=%s",
                                                       RLXPrimaryRootDirectory,
                                                       jbstatus_string(status)];
        rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXBootstrapRemoval", message.UTF8String);
        return @[];
    }
    return directories ?: @[];
}
