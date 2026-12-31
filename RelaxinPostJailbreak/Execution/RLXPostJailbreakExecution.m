//
//  RLXPostJailbreakExecution.m
//  RelaxinPostJailbreak
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXPostJailbreakExecution.h"

#import "RLXPostJailbreakExecutionInternal.h"

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include <libjailbreak/info.h>
#include <libjailbreak/jbclient_xpc.h>
#include <libjailbreak/jbroot.h>
#include <libjailbreak/util.h>

static NSString *const RLXIDownloadDaemonPath = @"/basebin/LaunchDaemons/com.aapl.relaxin.idownloadd.plist";

dispatch_queue_t RLXPostJailbreakActionQueue(void) {
    static dispatch_queue_t queue;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dispatch_queue_attr_t attributes
            = dispatch_queue_attr_make_with_autorelease_frequency(DISPATCH_QUEUE_SERIAL,
                                                                  DISPATCH_AUTORELEASE_FREQUENCY_WORK_ITEM);
        queue = dispatch_queue_create("com.aapl.relaxin.post-jailbreak.actions", attributes);
    });
    return queue;
}

void RLXPostJailbreakSetFailurePhase(NSString *_Nullable __strong *_Nullable failurePhase, NSString *phase) {
    if (failurePhase && !*failurePhase) {
        *failurePhase = phase;
    }
}

int RLXPostJailbreakLoadRoot(NSString *_Nullable __strong *_Nullable failurePhase) {
    const char *rootPath = jbclient_get_jbroot();
    if (!rootPath || !rootPath[0]) {
        RLXPostJailbreakSetFailurePhase(failurePhase, @"jailbreak_root");
        return ENOENT;
    }
    if (jbinfo(rootPath) && strcmp(jbinfo(rootPath), rootPath) == 0) {
        return 0;
    }

    char *rootPathCopy = strdup(rootPath);
    if (!rootPathCopy) {
        RLXPostJailbreakSetFailurePhase(failurePhase, @"jailbreak_root");
        return ENOMEM;
    }
    gSystemInfo.jailbreakInfo.rootPath = rootPathCopy;
    return 0;
}

int RLXPostJailbreakRunUnsandboxed(RLXPostJailbreakOperation operation,
                                   NSString *_Nullable __strong *_Nullable failurePhase) {
    uint64_t originalLabel = 0;
    int enterStatus = jbclient_root_set_mac_label(1, UINT64_MAX, &originalLabel);
    if (enterStatus != 0) {
        RLXPostJailbreakSetFailurePhase(failurePhase, @"unsandbox_enter");
        return enterStatus;
    }

    int operationStatus = operation();
    int restoreStatus = jbclient_root_set_mac_label(1, originalLabel, NULL);
    if (restoreStatus != 0 && operationStatus == 0) {
        RLXPostJailbreakSetFailurePhase(failurePhase, @"unsandbox_restore");
    }

    if (operationStatus != 0) {
        return operationStatus;
    }
    return restoreStatus;
}

int RLXPostJailbreakRunAsEffectiveRoot(RLXPostJailbreakOperation operation,
                                       NSString *_Nullable __strong *_Nullable failurePhase) {
    uid_t originalUser = geteuid();
    gid_t originalGroup = getegid();
    if (originalUser == 0 && originalGroup == 0) {
        return operation();
    }

    if (originalUser != 0 && seteuid(0) != 0) {
        RLXPostJailbreakSetFailurePhase(failurePhase, @"root_enter_user");
        return errno ?: EPERM;
    }
    if (originalGroup != 0 && setegid(0) != 0) {
        int status = errno ?: EPERM;
        RLXPostJailbreakSetFailurePhase(failurePhase, @"root_enter_group");
        if (originalUser != 0) {
            (void)seteuid(originalUser);
        }
        return status;
    }

    int operationStatus = operation();
    int groupRestoreStatus = 0;
    int userRestoreStatus = 0;
    if (originalGroup != 0 && setegid(originalGroup) != 0) {
        groupRestoreStatus = errno ?: EPERM;
    }
    if (originalUser != 0 && seteuid(originalUser) != 0) {
        userRestoreStatus = errno ?: EPERM;
    }

    if (operationStatus != 0) {
        return operationStatus;
    }
    if (groupRestoreStatus != 0) {
        RLXPostJailbreakSetFailurePhase(failurePhase, @"root_restore_group");
        return groupRestoreStatus;
    }
    if (userRestoreStatus != 0) {
        RLXPostJailbreakSetFailurePhase(failurePhase, @"root_restore_user");
        return userRestoreStatus;
    }
    return 0;
}

int RLXPostJailbreakRunPrivileged(RLXPostJailbreakOperation operation,
                                  NSString *_Nullable __strong *_Nullable failurePhase) {
    return RLXPostJailbreakRunAsEffectiveRoot(
        ^int {
            return RLXPostJailbreakRunUnsandboxed(operation, failurePhase);
        },
        failurePhase);
}

int RLXPostJailbreakResumeSpawned(pid_t pid) {
    if (kill(pid, SIGCONT) == 0) {
        return 0;
    }
    int status = errno ?: EIO;
    (void)kill(pid, SIGKILL);
    (void)cmd_wait_for_exit(pid);
    return status;
}

BOOL RLXPostJailbreakPasswordToolsInstalled(void) {
    const char *const paths[] = {
        "/etc/master.passwd",
        "/usr/bin/dash",
        "/usr/bin/sed",
        "/usr/bin/uialert",
        "/usr/sbin/pw",
    };
    for (size_t index = 0; index < sizeof(paths) / sizeof(paths[0]); index++) {
        const char *path = JBROOT_PATH(paths[index]);
        if (!path || access(path, F_OK) != 0) {
            return NO;
        }
    }
    return YES;
}

NSString *_Nullable RLXPostJailbreakInstalledIDownloadLabel(NSString *_Nullable *_Nullable daemonPathOut) {
    NSString *path = JBROOT_PATH(RLXIDownloadDaemonPath);
    NSDictionary *daemon = path ? [NSDictionary dictionaryWithContentsOfFile:path] : nil;
    NSString *label = [daemon[@"Label"] isKindOfClass:NSString.class] ? daemon[@"Label"] : nil;
    if (label.length == 0) {
        return nil;
    }
    if (daemonPathOut) {
        *daemonPathOut = path;
    }
    return label;
}
