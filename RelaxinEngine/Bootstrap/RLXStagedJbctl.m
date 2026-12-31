//
//  RLXStagedJbctl.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXStagedJbctl.h"

#import "Log/RLXEngineLog.h"

#include <libjailbreak/signatures.h>
#include <libjailbreak/trustcache_diag.h>
#include <libjailbreak/util.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// Both dylibs are loaded through @loader_path, so keep them beside jbctl.
static const char *const RLXStagedJbctlFiles[] = {"jbctl", "libjailbreak.dylib", "libchoma.dylib"};

extern char **environ;

int rlx_stage_jbctl(NSString *root, NSString **directoryOut) {
    *directoryOut = nil;
    NSString *archive = [NSBundle.mainBundle pathForResource:@"basebin" ofType:@"tar"];
    if (!archive)
        return ENOENT;
    NSString *templatePath = [root stringByAppendingPathComponent:@".rlx-jbctl-XXXXXX"];
    char path[PATH_MAX] = {0};
    if (![templatePath getFileSystemRepresentation:path maxLength:sizeof(path)] || !mkdtemp(path))
        return errno ?: EIO;
    NSString *directory = [NSFileManager.defaultManager stringWithFileSystemRepresentation:path length:strlen(path)];
    int status = 0;
    for (size_t index = 0; index < sizeof(RLXStagedJbctlFiles) / sizeof(RLXStagedJbctlFiles[0]); index++) {
        char member[64] = {0};
        snprintf(member, sizeof(member), "basebin/%s", RLXStagedJbctlFiles[index]);
        void *bytes = NULL;
        size_t size = 0;
        status = libarchive_read_entry_allocated(archive.fileSystemRepresentation, member, &bytes, &size);
        if (status != 0)
            break;
        NSString *file = [directory stringByAppendingPathComponent:@(RLXStagedJbctlFiles[index])];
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

int rlx_trust_staged_jbctl(NSString *directory, trustcache_bootstrap_restore **restoreOut) {
    cdhash_t *hashes = NULL;
    uint32_t hashCount = 0;
    int status = 0;
    for (size_t index = 0; index < sizeof(RLXStagedJbctlFiles) / sizeof(RLXStagedJbctlFiles[0]); index++) {
        NSString *file = [directory stringByAppendingPathComponent:@(RLXStagedJbctlFiles[index])];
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
        trustcache_diag_reset();
        status = trustcache_bootstrap_append_entries_reversible(entries, hashCount, hashes, hashCount, restoreOut);
        char diagBuffer[TRUSTCACHE_DIAG_CAPACITY];
        if (trustcache_diag_copy(diagBuffer, sizeof(diagBuffer)) > 0) {
            rlx_engine_log(status == 0 ? RLX_ENGINE_LOG_VERBOSE : RLX_ENGINE_LOG_ERROR,
                           "RLXBootstrapRemoval",
                           diagBuffer);
        }
    }
    free(entries);
    free(hashes);
    return status;
}

int rlx_run_staged_jbctl(NSString *directory, NSArray<NSString *> *applications) {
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
        int exitStatus = cmd_wait_for_exit(pid);
        if (status == 0)
            status = exitStatus;
    }
    if (descriptors[0] >= 0)
        close(descriptors[0]);
    if (actionsInitialized)
        posix_spawn_file_actions_destroy(&actions);
    free(arguments);
    return status;
}
