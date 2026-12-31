//
//  RLXBootstrapRemover.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXBootstrapRemover.h"
#import "RLXBootstrapRootScanner.h"
#import "RLXJailbreakApplications.h"
#import "RLXStagedJbctl.h"

#import "Diagnostic/RLXEngineDiagnostic.h"
#import "Engine/RLXEngine.h"
#import "Log/RLXEngineLog.h"

#include <libjailbreak/jbroot_removal.h>
#include <libjailbreak/trustcache_diag.h>
#include <libjailbreak/trustcache_runtime.h>
#include <libjailbreak/util.h>

#include <sys/stat.h>
#include <unistd.h>

static const unsigned int RLXApplicationUnregistrationSettleSeconds = 5;

static NSString *rlx_jbctl_staging_parent_directory(void) {
    RLXBootstrapRootScanner *scanner = [[RLXBootstrapRootScanner alloc] init];
    NSArray<NSString *> *items = [NSFileManager.defaultManager contentsOfDirectoryAtPath:RLXPrimaryRootDirectory
                                                                                   error:nil];
    for (NSString *item in [items sortedArrayUsingSelector:@selector(compare:)]) {
        if (![scanner rootName:item containsBrand:NULL]) {
            continue;
        }
        NSString *candidate = [RLXPrimaryRootDirectory stringByAppendingPathComponent:item];
        struct stat metadata = {0};
        if (lstat(candidate.fileSystemRepresentation, &metadata) == 0 && S_ISDIR(metadata.st_mode)) {
            return candidate;
        }
    }
    return RLXPrimaryRootDirectory;
}

static void rlx_log_jailbreak_root_removal_failure(NSString *phase, NSString *path, NSError *error) {
    RLXEngineDiagnostic *diagnostic = [RLXEngineDiagnostic diagnosticWithStage:@"remove_bootstrap"];
    [diagnostic appendPhase:phase];
    [diagnostic appendKey:@"path" value:path];
    [diagnostic appendKey:@"error_domain" value:error.domain];
    [diagnostic appendKey:@"error_code" integerValue:error.code];
    [diagnostic appendKey:@"reason" value:error.localizedDescription];
    [diagnostic appendKey:@"reported_path" value:error.userInfo[NSFilePathErrorKey] fallback:@"unavailable"];

    NSError *underlyingError = error.userInfo[NSUnderlyingErrorKey];
    if (underlyingError) {
        [diagnostic appendKey:@"underlying_domain" value:underlyingError.domain];
        [diagnostic appendKey:@"underlying_code" integerValue:underlyingError.code];
        [diagnostic appendKey:@"underlying_reason" value:underlyingError.localizedDescription];
    }
    rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXBootstrapRemoval", diagnostic.renderedValue.UTF8String);
}

static void rlx_remove_jailbreak_roots(NSString *directory, NSUInteger *removedCount) {
    NSFileManager *fileManager = NSFileManager.defaultManager;
    NSError *directoryError = nil;
    NSArray<NSString *> *items = [fileManager contentsOfDirectoryAtPath:directory error:&directoryError];
    if (!items) {
        rlx_log_jailbreak_root_removal_failure(@"enumerate_jailbreak_roots", directory, directoryError);
        return;
    }

    RLXBootstrapRootScanner *scanner = [[RLXBootstrapRootScanner alloc] init];
    for (NSString *item in items) {
        if (![scanner rootName:item containsBrand:NULL]) {
            continue;
        }

        NSString *path = [directory stringByAppendingPathComponent:item];
        NSString *message = [NSString stringWithFormat:@"remove %@ @ %@", item, directory];
        rlx_engine_log(RLX_ENGINE_LOG_VERBOSE, "RLXBootstrapRemoval", message.UTF8String);
        NSError *error = nil;
        if (!JBRemoveJailbreakRoot(path, &error)) {
            rlx_log_jailbreak_root_removal_failure(@"remove_jailbreak_root", path, error);
            continue;
        }
        *removedCount += 1;
    }
}

static void rlx_reset_system_app_visibility(void) {
    int status = JBSetNonDefaultSystemAppsVisible(false);
    if (status == 0) {
        return;
    }

    NSString *message = [NSString
        stringWithFormat:@"failed to hide or verify non-default system apps status=%s; continuing removal",
                         jbstatus_string(status)];
    rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXBootstrapRemoval", message.UTF8String);
}

@implementation RLXBootstrapRemover

+ (nullable NSError *)removeBootstrapReportingRestoreFailure:(BOOL *)restoreFailureOut {
    *restoreFailureOut = NO;
    rlx_engine_log(RLX_ENGINE_LOG_INFO, "RLXBootstrapRemoval", "Removing Jailbreak");

    trustcache_bootstrap_restore *restore = NULL;
    if (__builtin_available(iOS 18.4, *)) {
        NSArray<NSString *> *directories = rlx_jailbreak_application_directories_with_records();
        if (directories.count > 0) {
            NSString *stagedDirectory = nil;
            NSString *stagingParent = rlx_jbctl_staging_parent_directory();
            int status = rlx_stage_jbctl(stagingParent, &stagedDirectory);
            if (status == 0)
                status = rlx_trust_staged_jbctl(stagedDirectory, &restore);
            if (status == 0)
                status = rlx_run_staged_jbctl(stagedDirectory, directories);
            if (status != 0) {
                NSString *message = [NSString
                    stringWithFormat:@"bundled jbctl unregister failed status=%s; continuing removal",
                                     jbstatus_string(status)];
                rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXBootstrapRemoval", message.UTF8String);
            }
            if (stagedDirectory) {
                NSError *cleanupError = nil;
                if (![NSFileManager.defaultManager removeItemAtPath:stagedDirectory error:&cleanupError]) {
                    NSString *message = [NSString stringWithFormat:@"staged jbctl cleanup failed path=%@ error=%@",
                                                                   stagedDirectory,
                                                                   cleanupError.localizedDescription];
                    rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXBootstrapRemoval", message.UTF8String);
                }
            }
        }
    } else {
        NSUInteger unregisteredCount = 0;
        rlx_unregister_jailbreak_root_applications(RLXPrimaryRootDirectory, &unregisteredCount);
        if (unregisteredCount > 0)
            sleep(RLXApplicationUnregistrationSettleSeconds);
    }

    rlx_reset_system_app_visibility();

    NSUInteger primaryRemovedCount = 0;
    rlx_remove_jailbreak_roots(RLXPrimaryRootDirectory, &primaryRemovedCount);
    NSUInteger secondaryRemovedCount = 0;
    rlx_remove_jailbreak_roots(RLXSecondaryRootDirectory, &secondaryRemovedCount);

    if (restore) {
        trustcache_diag_reset();
        int status = trustcache_bootstrap_restore_source(restore);
        trustcache_bootstrap_restore_dispose(restore);
        char diagBuffer[TRUSTCACHE_DIAG_CAPACITY];
        NSString *capturedDiagnostics = trustcache_diag_copy(diagBuffer, sizeof(diagBuffer)) > 0
            ? ([NSString stringWithUTF8String:diagBuffer] ?: @"")
            : @"";
        if (status != 0) {
            *restoreFailureOut = YES;
            NSString *message = [NSString
                stringWithFormat:@"signed trustcache carrier restore failed status=%s; full reboot required",
                                 jbstatus_string(status)];
            if (capturedDiagnostics.length > 0) {
                NSString *detailedLog = [NSString stringWithFormat:@"%@\n%@", message, capturedDiagnostics];
                rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXBootstrapRemoval", detailedLog.UTF8String);
            } else {
                rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXBootstrapRemoval", message.UTF8String);
            }
            NSMutableDictionary<NSErrorUserInfoKey, id> *userInfo = [NSMutableDictionary
                dictionaryWithObject:message
                              forKey:NSLocalizedDescriptionKey];
            if (capturedDiagnostics.length > 0) {
                userInfo[RLXEngineDiagnosticKey] = capturedDiagnostics;
            }
            return [NSError errorWithDomain:NSPOSIXErrorDomain code:jbstatus_errno(status) userInfo:userInfo];
        }
        if (capturedDiagnostics.length > 0) {
            rlx_engine_log(RLX_ENGINE_LOG_VERBOSE, "RLXBootstrapRemoval", capturedDiagnostics.UTF8String);
        }
    }

    NSString *completionMessage = [NSString stringWithFormat:@"Bootstrap Removal Complete (%lu primary, %lu secondary)",
                                                             (unsigned long)primaryRemovedCount,
                                                             (unsigned long)secondaryRemovedCount];
    rlx_engine_log(RLX_ENGINE_LOG_VERBOSE, "RLXBootstrapRemoval", completionMessage.UTF8String);
    return nil;
}

@end
