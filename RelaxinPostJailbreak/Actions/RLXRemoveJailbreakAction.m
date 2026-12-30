//
//  RLXRemoveJailbreakAction.m
//  RelaxinPostJailbreak
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXPostJailbreakActions.h"

#import "RLXPostJailbreakActionRunner.h"

#include <errno.h>

#include <libjailbreak/jbroot.h>
#include <libjailbreak/util.h>

int RLXPostJailbreakRemove(NSString *_Nullable __strong *_Nullable failurePhase) {
    const char *jbctlPath = JBROOT_PATH("/basebin/jbctl");
    if (!jbctlPath) {
        RLXPostJailbreakSetFailurePhase(failurePhase, @"removal_helper_path");
        return ENOENT;
    }

    __block pid_t helperPID = -1;
    return RLXPostJailbreakRunAsEffectiveRoot(
        ^int {
            return RLXPostJailbreakRunUnsandboxed(
                ^int {
                    int spawnStatus = exec_cmd_nowait(&helperPID, jbctlPath, "internal", "remove_jailbreak", NULL);
                    if (spawnStatus != 0) {
                        RLXPostJailbreakSetFailurePhase(failurePhase, @"removal_helper_spawn");
                        return spawnStatus;
                    }

                    int waitStatus = cmd_wait_for_exit(helperPID);
                    if (waitStatus != 0) {
                        RLXPostJailbreakSetFailurePhase(failurePhase, @"removal_helper_exit");
                    }
                    return waitStatus;
                },
                failurePhase);
        },
        failurePhase);
}
