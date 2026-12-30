//
//  RLXUserspaceRebootTask.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXUserspaceRebootTask.h"

#import <RelaxinPostJailbreak/RLXBootLogoWriter.h>

#import "Diagnostic/RLXEngineDiagnostic.h"
#import "Engine/RLXEngine.h"
#import "Engine/RLXEngineError.h"
#import "Engine/RLXEngineRunContext.h"
#import "Log/RLXEngineLog.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <libjailbreak/jbroot.h>
#include <libjailbreak/util.h>

static const char *const RLXUserspaceRebootLogCategory = "UserspaceReboot";

enum {
    RLXUserspaceRebootWaitDescriptor = 3,
};

typedef struct {
    pid_t pid;
    int handoffDescriptor;
} rlx_userspace_reboot_handoff;

extern char **environ;
extern int exec_cmd_roothide_spawn(pid_t *pid,
                                   const char *path,
                                   const posix_spawn_file_actions_t *fileActions,
                                   const posix_spawnattr_t *attributes,
                                   char *const arguments[],
                                   char *const environment[]);

static NSError *rlx_userspace_reboot_error(NSString *phase, int status, NSString *reason) {
    NSString *message = [NSString stringWithFormat:@"failed phase=%@ status=%d reason=%@", phase, status, reason];
    rlx_engine_log(RLX_ENGINE_LOG_ERROR, RLXUserspaceRebootLogCategory, message.UTF8String);
    RLXEngineDiagnostic *diagnostic = [RLXEngineDiagnostic diagnostic];
    [diagnostic appendPhase:phase];
    [diagnostic appendStatus:status];
    return [RLXEngineError errorWithCode:RLXEngineErrorCodeUserspaceRebootFailed
                             description:@"The userspace reboot could not be started."
                           failureReason:reason
                      recoverySuggestion:@"Reboot the device before retrying the jailbreak."
                              diagnostic:diagnostic];
}

static void rlx_discard_spawned_process(pid_t pid) {
    if (pid <= 0) {
        return;
    }
    if (kill(pid, SIGKILL) != 0 && errno != ESRCH) {
        return;
    }
    while (waitpid(pid, NULL, 0) == -1 && errno == EINTR) {
    }
}

static int rlx_begin_userspace_reboot_handoff(const char *jbctlPath, rlx_userspace_reboot_handoff *handoff) {
    if (!jbctlPath || !handoff) {
        return EINVAL;
    }
    *handoff = (rlx_userspace_reboot_handoff){.pid = -1, .handoffDescriptor = -1};

    int descriptors[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, descriptors) != 0) {
        return errno ?: EIO;
    }

    int parentDescriptor = fcntl(descriptors[0], F_DUPFD_CLOEXEC, RLXUserspaceRebootWaitDescriptor + 1);
    int childDescriptor = fcntl(descriptors[1], F_DUPFD_CLOEXEC, RLXUserspaceRebootWaitDescriptor + 1);
    int noSigpipe = 1;
    int status = 0;
    if (parentDescriptor < 0 || childDescriptor < 0) {
        status = errno ?: EIO;
    } else if (setsockopt(parentDescriptor, SOL_SOCKET, SO_NOSIGPIPE, &noSigpipe, sizeof(noSigpipe)) != 0
               || setsockopt(childDescriptor, SOL_SOCKET, SO_NOSIGPIPE, &noSigpipe, sizeof(noSigpipe)) != 0) {
        status = errno ?: EIO;
    }
    close(descriptors[0]);
    close(descriptors[1]);
    if (status != 0) {
        if (parentDescriptor >= 0) {
            close(parentDescriptor);
        }
        if (childDescriptor >= 0) {
            close(childDescriptor);
        }
        return status;
    }

    posix_spawn_file_actions_t fileActions;
    status = posix_spawn_file_actions_init(&fileActions);
    if (status != 0) {
        close(parentDescriptor);
        close(childDescriptor);
        return status;
    }
    status = posix_spawn_file_actions_adddup2(&fileActions, childDescriptor, RLXUserspaceRebootWaitDescriptor);
    if (status == 0) {
        status = posix_spawn_file_actions_addclose(&fileActions, childDescriptor);
    }
    if (status == 0) {
        status = posix_spawn_file_actions_addclose(&fileActions, parentDescriptor);
    }
    if (status != 0) {
        posix_spawn_file_actions_destroy(&fileActions);
        close(parentDescriptor);
        close(childDescriptor);
        return status;
    }

    /* jbctl waits until the parent has closed its kernel access. */
    pid_t pid = -1;
    char *const arguments[] = {
        (char *)jbctlPath,
        (char *)"reboot_userspace",
        (char *)"--waitfor",
        (char *)"3",
        NULL,
    };
    status = exec_cmd_roothide_spawn(&pid, jbctlPath, &fileActions, NULL, arguments, environ);
    posix_spawn_file_actions_destroy(&fileActions);
    close(childDescriptor);

    if (status != 0) {
        close(parentDescriptor);
        rlx_discard_spawned_process(pid);
        return status;
    }

    handoff->pid = pid;
    handoff->handoffDescriptor = parentDescriptor;
    return 0;
}

static void rlx_cancel_userspace_reboot_handoff(rlx_userspace_reboot_handoff *handoff, int *carrierStatus) {
    if (!handoff) {
        return;
    }
    if (handoff->handoffDescriptor >= 0) {
        close(handoff->handoffDescriptor);
        handoff->handoffDescriptor = -1;
    }
    if (handoff->pid > 0) {
        int status = 0;
        while (waitpid(handoff->pid, &status, 0) == -1 && errno == EINTR) {
        }
        if (carrierStatus) {
            *carrierStatus = status;
        }
        handoff->pid = -1;
    }
}

static int rlx_await_userspace_reboot_handoff(rlx_userspace_reboot_handoff *handoff) {
    if (!handoff || handoff->pid <= 0 || handoff->handoffDescriptor < 0) {
        return EINVAL;
    }

    uint8_t ready = 0;
    ssize_t count;
    do {
        count = read(handoff->handoffDescriptor, &ready, sizeof(ready));
    } while (count < 0 && errno == EINTR);
    return count == (ssize_t)sizeof(ready) ? 0 : (count == 0 ? EIO : (errno ?: EIO));
}

static int rlx_release_userspace_reboot_handoff(rlx_userspace_reboot_handoff *handoff) {
    if (!handoff || handoff->pid <= 0 || handoff->handoffDescriptor < 0) {
        return EINVAL;
    }

    const uint8_t release = 1;
    ssize_t count;
    do {
        count = write(handoff->handoffDescriptor, &release, sizeof(release));
    } while (count < 0 && errno == EINTR);
    int status = count == (ssize_t)sizeof(release) ? 0 : (count < 0 ? (errno ?: EIO) : EIO);
    close(handoff->handoffDescriptor);
    handoff->handoffDescriptor = -1;
    if (status == 0) {
        handoff->pid = -1;
    }
    return status;
}

@implementation RLXUserspaceRebootTask

- (instancetype)initWithContext:(RLXEngineRunContext *)context {
    return [super initWithStage:RLXEngineStageUserspaceReboot context:context];
}

- (nullable NSError *)execute {
    BOOL darkAppearance = self.context.manifest[RLXEngineManifestBootLogoDarkAppearanceKey].boolValue;
    NSError *bootLogoError = [RLXBootLogoWriter
        writeBootLogoForDarkAppearance:darkAppearance
                        resourceBundle:self.context.runtimeEnvironment.resourceBundle];
    if (bootLogoError) {
        NSString *phase = bootLogoError.userInfo[RLXBootLogoWriterFailurePhaseErrorKey] ?: @"update";
        return rlx_userspace_reboot_error([@"boot_logo_" stringByAppendingString:phase],
                                          (int)(bootLogoError.code ?: EIO),
                                          bootLogoError.localizedDescription);
    }

    const char *jbctlPath = JBROOT_PATH("/basebin/jbctl");
    if (!jbctlPath) {
        return rlx_userspace_reboot_error(@"reboot_path", ENOENT, @"The live jbroot path is unavailable.");
    }

    rlx_engine_log(RLX_ENGINE_LOG_INFO, RLXUserspaceRebootLogCategory, "phase=reboot_spawn begin");
    rlx_userspace_reboot_handoff handoff;
    int status = rlx_begin_userspace_reboot_handoff(jbctlPath, &handoff);
    if (status != 0) {
        return rlx_userspace_reboot_error(@"reboot_spawn",
                                          status,
                                          [NSString
                                              stringWithFormat:@"jbctl could not be spawned with status %d.", status]);
    }

    rlx_engine_log(RLX_ENGINE_LOG_INFO,
                   RLXUserspaceRebootLogCategory,
                   "phase=reboot_ready begin; waiting for the reboot carrier");
    status = rlx_await_userspace_reboot_handoff(&handoff);
    if (status != 0) {
        int carrierStatus = 0;
        rlx_cancel_userspace_reboot_handoff(&handoff, &carrierStatus);
        NSString *reason = WIFEXITED(carrierStatus)
            ? [NSString stringWithFormat:@"jbctl exited with status %d before confirming readiness.",
                                         WEXITSTATUS(carrierStatus)]
            : @"jbctl could not confirm readiness.";
        return rlx_userspace_reboot_error(@"reboot_ready", status, reason);
    }

    rlx_engine_log(RLX_ENGINE_LOG_INFO,
                   RLXUserspaceRebootLogCategory,
                   "phase=kernel_access_finalize begin; reboot carrier ready; release pending");
    /*
     * The carrier cannot request a reboot until the parent closes out
     * its kernel access. Closing the socket without a release byte makes
     * jbctl exit on every failure path.
     */
    if (![self.context finalizeKernelAccessReturningStatus:&status]) {
        rlx_cancel_userspace_reboot_handoff(&handoff, NULL);
        return rlx_userspace_reboot_error(
            @"kernel_access_finalize",
            ENXIO,
            @"The run no longer owns the kernel access required for the " "userspace reboot handoff.");
    }
    if (status != 0 && status != EALREADY) {
        rlx_cancel_userspace_reboot_handoff(&handoff, NULL);
        return rlx_userspace_reboot_error(
            @"kernel_access_finalize",
            status,
            @"The engine could not close its kernel access after " "launchd accepted the handoff.");
    }
    [self.context discardKernelAccess];
    NSString *finalizeMessage = [NSString
        stringWithFormat:@"phase=kernel_access_finalize status=%d; access retired", status];
    rlx_engine_log(RLX_ENGINE_LOG_INFO, RLXUserspaceRebootLogCategory, finalizeMessage.UTF8String);

    pid_t pid = handoff.pid;
    int releaseStatus = rlx_release_userspace_reboot_handoff(&handoff);
    if (releaseStatus != 0) {
        rlx_cancel_userspace_reboot_handoff(&handoff, NULL);
        return rlx_userspace_reboot_error(@"reboot_release",
                                          releaseStatus,
                                          [NSString
                                              stringWithFormat:@"The waiting jbctl process could not be released: %s.",
                                                               strerror(releaseStatus)]);
    }

    NSString *message = [NSString stringWithFormat:@"phase=reboot_release status=0 pid=%d; request submitted", pid];
    rlx_engine_log(RLX_ENGINE_LOG_INFO, RLXUserspaceRebootLogCategory, message.UTF8String);
    return nil;
}

@end
