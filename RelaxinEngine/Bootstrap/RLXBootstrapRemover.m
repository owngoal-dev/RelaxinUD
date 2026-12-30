//
//  RLXBootstrapRemover.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXBootstrapRemover.h"

#import <CoreServices/LSApplicationProxy.h>

#import "Diagnostic/RLXEngineDiagnostic.h"
#import "Log/RLXEngineLog.h"

#include <libjailbreak/jbroot_removal.h>
#include <libjailbreak/signatures.h>
#include <libjailbreak/trustcache_runtime.h>
#include <libjailbreak/util.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *const RLXJailbreakRootPrefix = ".jbroot-";
static const size_t RLXJailbreakRootBrandLength = sizeof(uint64_t) * sizeof(char) * 2;
static const unsigned int RLXApplicationUnregistrationSettleSeconds = 5;

extern char **environ;

@interface LSApplicationWorkspace : NSObject

+ (instancetype)defaultWorkspace;
- (NSArray<LSApplicationProxy *> *)allApplications;
- (BOOL)unregisterApplication:(NSURL *)url;

@end

static BOOL rlx_is_jailbreak_brand(uint64_t value) {
    uint8_t checksum = (uint8_t)(value >> 8) ^ (uint8_t)(value >> 16) ^ (uint8_t)(value >> 24) ^ (uint8_t)(value >> 32)
        ^ (uint8_t)(value >> 40) ^ (uint8_t)(value >> 48) ^ (uint8_t)(value >> 56);
    return checksum == (uint8_t)value;
}

static BOOL rlx_is_jailbreak_root_name(const char *name) {
    size_t prefixLength = strlen(RLXJailbreakRootPrefix);
    if (strlen(name) != prefixLength + RLXJailbreakRootBrandLength) {
        return NO;
    }
    if (strncmp(name, RLXJailbreakRootPrefix, prefixLength) != 0) {
        return NO;
    }

    char *end = NULL;
    uint64_t value = strtoull(name + prefixLength, &end, 16);
    if (!end || *end != '\0') {
        return NO;
    }
    return rlx_is_jailbreak_brand(value);
}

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

static void rlx_unregister_jailbreak_root_applications(NSString *directory, NSUInteger *unregisteredCount) {
    NSArray<NSString *> *items = [NSFileManager.defaultManager contentsOfDirectoryAtPath:directory error:nil];
    for (NSString *item in items) {
        if (!rlx_is_jailbreak_root_name(item.UTF8String)) {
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
                stringWithFormat:@"application unregistration failed path=%@ status=%d", root, status];
            rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXBootstrapRemoval", message.UTF8String);
        }
    }
}

static NSArray<NSString *> *rlx_jailbreak_application_directories_with_records(void) {
    NSString *container = @"/var/containers/Bundle/Application/";
    NSMutableArray<NSString *> *directories = [NSMutableArray array];
    for (NSString *item in [NSFileManager.defaultManager contentsOfDirectoryAtPath:container error:nil]) {
        if (!rlx_is_jailbreak_root_name(item.UTF8String))
            continue;
        NSString *root = [container stringByAppendingPathComponent:item];
        NSArray<NSURL *> *matches = nil;
        int status = rlx_matching_jailbreak_apps(root, &matches);
        if (status != 0) {
            NSString *message = [NSString
                stringWithFormat:@"application discovery failed path=%@ status=%d", root, status];
            rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXBootstrapRemoval", message.UTF8String);
        } else if (matches.count > 0) {
            [directories addObject:[root stringByAppendingPathComponent:@"Applications"]];
        }
    }
    return directories;
}

static int rlx_stage_jbctl(NSString *root, NSString **directoryOut) {
    *directoryOut = nil;
    NSString *archive = [NSBundle.mainBundle pathForResource:@"basebin" ofType:@"tar"];
    if (!archive)
        return ENOENT;
    NSString *templatePath = [root stringByAppendingPathComponent:@".rlx-jbctl-XXXXXX"];
    char path[PATH_MAX] = {0};
    if (![templatePath getFileSystemRepresentation:path maxLength:sizeof(path)] || !mkdtemp(path))
        return errno ?: EIO;
    NSString *directory = [NSFileManager.defaultManager stringWithFileSystemRepresentation:path length:strlen(path)];
    // Both dylibs are loaded through @loader_path, so keep them beside jbctl.
    static const char *const names[] = {"jbctl", "libjailbreak.dylib", "libchoma.dylib"};
    int status = 0;
    for (size_t index = 0; index < sizeof(names) / sizeof(names[0]); index++) {
        char member[64] = {0};
        snprintf(member, sizeof(member), "basebin/%s", names[index]);
        void *bytes = NULL;
        size_t size = 0;
        status = libarchive_read_entry_allocated(archive.fileSystemRepresentation, member, &bytes, &size);
        if (status != 0)
            break;
        NSString *file = [directory stringByAppendingPathComponent:[NSString stringWithUTF8String:names[index]]];
        int fd = open(file.fileSystemRepresentation,
                      O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
                      index == 0 ? 0700 : 0600);
        if (fd < 0) {
            status = errno ?: EIO;
        } else {
            const uint8_t *cursor = bytes;
            size_t remaining = size;
            while (remaining > 0) {
                ssize_t written = write(fd, cursor, remaining);
                if (written < 0 && errno == EINTR)
                    continue;
                if (written <= 0) {
                    status = errno ?: EIO;
                    break;
                }
                cursor += written;
                remaining -= (size_t)written;
            }
            if (close(fd) != 0 && status == 0)
                status = errno ?: EIO;
        }
        free(bytes);
        if (status != 0)
            break;
    }
    if (status != 0) {
        [NSFileManager.defaultManager removeItemAtPath:directory error:nil];
        return status;
    }
    *directoryOut = directory;
    return 0;
}

static int rlx_trust_staged_jbctl(NSString *directory, trustcache_bootstrap_restore **restoreOut) {
    static NSString *const names[] = {@"jbctl", @"libjailbreak.dylib", @"libchoma.dylib"};
    cdhash_t *hashes = NULL;
    uint32_t hashCount = 0;
    int status = 0;
    for (size_t index = 0; index < sizeof(names) / sizeof(names[0]); index++) {
        NSString *file = [directory stringByAppendingPathComponent:names[index]];
        cdhash_t *fileHashes = NULL;
        uint32_t fileHashCount = 0;
        status = file_collect_untrusted_cdhashes_by_path(file.fileSystemRepresentation, &fileHashes, &fileHashCount);
        if (status == 0 && fileHashCount > UINT32_MAX - hashCount)
            status = EOVERFLOW;
        if (status == 0 && fileHashCount > 0) {
            cdhash_t *expanded = realloc(hashes, ((size_t)hashCount + fileHashCount) * sizeof(cdhash_t));
            if (!expanded)
                status = ENOMEM;
            else {
                hashes = expanded;
                memcpy(&hashes[hashCount], fileHashes, (size_t)fileHashCount * sizeof(cdhash_t));
                hashCount += fileHashCount;
            }
        }
        free(fileHashes);
        if (status != 0)
            break;
    }
    if (status == 0 && hashCount == 0) {
        free(hashes);
        return 0;
    }
    trustcache_entry_v1 *entries = NULL;
    if (status == 0) {
        entries = calloc(hashCount, sizeof(*entries));
        if (!entries)
            status = ENOMEM;
    }
    if (status == 0) {
        for (uint32_t index = 0; index < hashCount; index++) {
            memcpy(entries[index].hash, hashes[index], sizeof(cdhash_t));
            entries[index].hash_type = 2;
        }
        status = trustcache_bootstrap_append_entries_reversible(entries, hashCount, hashes, hashCount, restoreOut);
    }
    free(entries);
    free(hashes);
    return status;
}

static int rlx_run_staged_jbctl(NSString *directory, NSArray<NSString *> *applications) {
    NSString *binary = [directory stringByAppendingPathComponent:@"jbctl"];
    if (applications.count > SIZE_MAX / sizeof(char *) - 4)
        return EOVERFLOW;
    char **arguments = calloc(applications.count + 4, sizeof(char *));
    if (!arguments)
        return ENOMEM;
    arguments[0] = (char *)binary.fileSystemRepresentation;
    arguments[1] = "internal";
    arguments[2] = "unregister_apps";
    for (NSUInteger index = 0; index < applications.count; index++)
        arguments[index + 3] = (char *)applications[index].fileSystemRepresentation;

    int descriptors[2] = {-1, -1};
    int status = pipe(descriptors) == 0 ? 0 : (errno ?: EIO);
    posix_spawn_file_actions_t actions;
    BOOL actionsInitialized = NO;
    if (status == 0) {
        status = posix_spawn_file_actions_init(&actions);
        actionsInitialized = status == 0;
    }
    if (status == 0)
        status = posix_spawn_file_actions_adddup2(&actions, descriptors[1], STDOUT_FILENO);
    if (status == 0)
        status = posix_spawn_file_actions_adddup2(&actions, descriptors[1], STDERR_FILENO);
    if (status == 0)
        status = posix_spawn_file_actions_addclose(&actions, descriptors[0]);
    pid_t pid = -1;
    if (status == 0)
        status = posix_spawn(&pid, arguments[0], &actions, NULL, arguments, environ);
    if (descriptors[1] >= 0)
        close(descriptors[1]);
    if (descriptors[0] >= 0 && pid > 0) {
        NSMutableData *output = [NSMutableData data];
        uint8_t buffer[4096];
        for (;;) {
            ssize_t count = read(descriptors[0], buffer, sizeof(buffer));
            if (count == 0)
                break;
            if (count < 0) {
                if (errno == EINTR)
                    continue;
                status = errno ?: EIO;
                break;
            }
            if (output.length < 65536) {
                NSUInteger kept = MIN((NSUInteger)count, 65536 - output.length);
                [output appendBytes:buffer length:kept];
            }
        }
        NSString *message = [[NSString alloc] initWithData:output encoding:NSUTF8StringEncoding];
        if (message.length)
            rlx_engine_log(RLX_ENGINE_LOG_INFO, "RLXBootstrapRemoval", message.UTF8String);
        int waitStatus = 0;
        while (waitpid(pid, &waitStatus, 0) == -1) {
            if (errno != EINTR) {
                status = errno ?: EIO;
                break;
            }
        }
        if (status == 0)
            status = WIFEXITED(waitStatus) ? WEXITSTATUS(waitStatus) : ECHILD;
    }
    if (descriptors[0] >= 0)
        close(descriptors[0]);
    if (actionsInitialized)
        posix_spawn_file_actions_destroy(&actions);
    free(arguments);
    return status;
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

    for (NSString *item in items) {
        if (!rlx_is_jailbreak_root_name(item.UTF8String)) {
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
        stringWithFormat:@"failed to hide or verify non-default system apps status=%d (%s); continuing removal",
                         status,
                         strerror(status)];
    rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXBootstrapRemoval", message.UTF8String);
}

@interface RLXBootstrapRemover ()

+ (nullable NSError *)removeBootstrapUsingBundledJBCTL:(BOOL)useBundledJBCTL
                                 carrierRestoreFailure:(BOOL *_Nullable)restoreFailureOut;

@end

@implementation RLXBootstrapRemover

+ (nullable NSError *)removeBootstrapReportingRestoreFailure:(BOOL *)restoreFailureOut {
    return [self removeBootstrapUsingBundledJBCTL:YES carrierRestoreFailure:restoreFailureOut];
}

+ (int)runTrollStoreRemovalHelper {
    if (getuid() != 0 || geteuid() != 0 || getgid() != 0 || getegid() != 0) {
        return EPERM;
    }

    NSError *error = [self removeBootstrapUsingBundledJBCTL:NO carrierRestoreFailure:NULL];
    return error ? EXIT_FAILURE : 0;
}

+ (nullable NSError *)removeBootstrapUsingBundledJBCTL:(BOOL)useBundledJBCTL
                                 carrierRestoreFailure:(BOOL *_Nullable)restoreFailureOut {
    if (restoreFailureOut)
        *restoreFailureOut = NO;
    rlx_engine_log(RLX_ENGINE_LOG_INFO, "RLXBootstrapRemoval", "Removing Jailbreak");

    trustcache_bootstrap_restore *restore = NULL;
    BOOL useStagedJBCTL = NO;
    if (__builtin_available(iOS 18.4, *))
        useStagedJBCTL = useBundledJBCTL;
    if (useStagedJBCTL) {
        NSArray<NSString *> *directories = rlx_jailbreak_application_directories_with_records();
        if (directories.count > 0) {
            NSString *stagedDirectory = nil;
            NSString *root = directories.firstObject.stringByDeletingLastPathComponent;
            int status = rlx_stage_jbctl(root, &stagedDirectory);
            if (status == 0)
                status = rlx_trust_staged_jbctl(stagedDirectory, &restore);
            if (status == 0)
                status = rlx_run_staged_jbctl(stagedDirectory, directories);
            if (status != 0) {
                NSString *message = [NSString
                    stringWithFormat:@"bundled jbctl unregister failed status=%d; continuing removal", status];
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
        rlx_unregister_jailbreak_root_applications(@"/var/containers/Bundle/Application/", &unregisteredCount);
        if (unregisteredCount > 0)
            sleep(RLXApplicationUnregistrationSettleSeconds);
    }

    rlx_reset_system_app_visibility();

    NSUInteger primaryRemovedCount = 0;
    rlx_remove_jailbreak_roots(@"/var/containers/Bundle/Application/", &primaryRemovedCount);
    NSUInteger secondaryRemovedCount = 0;
    rlx_remove_jailbreak_roots(@"/var/mobile/Containers/Shared/AppGroup/", &secondaryRemovedCount);

    if (restore) {
        int status = trustcache_bootstrap_restore_source(restore);
        trustcache_bootstrap_restore_dispose(restore);
        if (status != 0) {
            if (restoreFailureOut)
                *restoreFailureOut = YES;
            NSString *message = [NSString
                stringWithFormat:@"signed trustcache carrier restore failed status=%d; full reboot required", status];
            rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXBootstrapRemoval", message.UTF8String);
            return [NSError errorWithDomain:NSPOSIXErrorDomain code:status
                                   userInfo:@{NSLocalizedDescriptionKey : message}];
        }
    }

    NSString *completionMessage = [NSString stringWithFormat:@"Bootstrap Removal Complete (%lu primary, %lu secondary)",
                                                             (unsigned long)primaryRemovedCount,
                                                             (unsigned long)secondaryRemovedCount];
    rlx_engine_log(RLX_ENGINE_LOG_VERBOSE, "RLXBootstrapRemoval", completionMessage.UTF8String);
    return nil;
}

@end
