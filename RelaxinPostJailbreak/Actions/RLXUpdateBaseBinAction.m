//
//  RLXUpdateBaseBinAction.m
//  RelaxinPostJailbreak
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXPostJailbreakActions.h"

#import "RLXPostJailbreakActionRunner.h"

#include <errno.h>
#include <signal.h>

#include <libjailbreak/jbroot.h>
#include <libjailbreak/util.h>

int RLXPostJailbreakUpdateBaseBin(NSBundle *resourceBundle, NSString *_Nullable __strong *_Nullable failurePhase) {
    NSString *archivePath = [resourceBundle pathForResource:@"basebin" ofType:@"tar"];
    if (!archivePath) {
        RLXPostJailbreakSetFailurePhase(failurePhase, @"basebin_update_archive");
        return ENOENT;
    }

    return RLXPostJailbreakRunAsEffectiveRoot(
        ^int {
            return RLXPostJailbreakRunUnsandboxed(
                ^int {
                    const char *jbctlPath = JBROOT_PATH("/basebin/jbctl");
                    if (!jbctlPath) {
                        RLXPostJailbreakSetFailurePhase(failurePhase, @"basebin_update_helper_path");
                        return ENOENT;
                    }

                    pid_t pid = -1;
                    errno = 0;
                    int spawnStatus = exec_cmd_suspended(&pid,
                                                         jbctlPath,
                                                         "update",
                                                         "basebin",
                                                         archivePath.fileSystemRepresentation,
                                                         NULL);
                    if (spawnStatus != 0) {
                        RLXPostJailbreakSetFailurePhase(failurePhase, @"basebin_update_spawn");
                        return spawnStatus;
                    }
                    if (kill(pid, SIGCONT) != 0) {
                        int resumeStatus = errno ?: EIO;
                        RLXPostJailbreakSetFailurePhase(failurePhase, @"basebin_update_resume");
                        (void)kill(pid, SIGKILL);
                        (void)cmd_wait_for_exit(pid);
                        return resumeStatus;
                    }
                    return 0;
                },
                failurePhase);
        },
        failurePhase);
}
