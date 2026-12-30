//
//  RLXRefreshAppsAction.m
//  RelaxinPostJailbreak
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXPostJailbreakActions.h"

#import "RLXPostJailbreakActionRunner.h"

#include <errno.h>

#include <libjailbreak/jbroot.h>
#include <libjailbreak/util.h>

int RLXPostJailbreakRefreshApps(NSString *_Nullable __strong *_Nullable failurePhase) {
    return RLXPostJailbreakRunAsEffectiveRoot(
        ^int {
            return RLXPostJailbreakRunUnsandboxed(
                ^int {
                    const char *icliPath = JBROOT_PATH("/basebin/icli");
                    if (!icliPath) {
                        RLXPostJailbreakSetFailurePhase(failurePhase, @"icli_path");
                        return ENOENT;
                    }

                    errno = 0;
                    int status = exec_cmd(icliPath, "sb", "uicache", NULL);
                    if (status != 0) {
                        RLXPostJailbreakSetFailurePhase(failurePhase, @"uicache");
                    }
                    return status;
                },
                failurePhase);
        },
        failurePhase);
}
