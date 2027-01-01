//
//  RLXRestartUserspaceAction.m
//  RelaxinPostJailbreak
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXPostJailbreakActions.h"

#import "BootLogo/RLXBootLogoWriter.h"
#import "Execution/RLXPostJailbreakExecutionInternal.h"
#import "Log/RLXPostJailbreakLog.h"

#include <errno.h>

#include <libjailbreak/jbroot.h>
#include <libjailbreak/util.h>

int RLXPostJailbreakRestartUserspace(NSBundle *resourceBundle,
                                     BOOL darkAppearance,
                                     NSString *_Nullable __strong *_Nullable failurePhase) {
    return RLXPostJailbreakRunPrivileged(
        ^int {
            NSError *bootLogoError = [RLXBootLogoWriter writeBootLogoForDarkAppearance:darkAppearance
                                                                        resourceBundle:resourceBundle];
            if (bootLogoError) {
                NSString *phase = bootLogoError.userInfo[RLXBootLogoWriterFailurePhaseErrorKey] ?: @"update";
                NSString *message = [NSString
                    stringWithFormat:@"phase=boot_logo_%@ continuing userspace reboot", phase];
                rlx_post_jailbreak_log(RLX_POST_JAILBREAK_LOG_WARNING, "RestartUserspace", message.UTF8String);
            }

            const char *jbctlPath = JBROOT_PATH("/basebin/jbctl");
            if (!jbctlPath) {
                RLXPostJailbreakSetFailurePhase(failurePhase, @"userspace_reboot_path");
                return ENOENT;
            }

            pid_t pid = -1;
            int spawnStatus = exec_cmd_suspended(&pid, jbctlPath, "reboot_userspace", NULL);
            if (spawnStatus != 0) {
                RLXPostJailbreakSetFailurePhase(failurePhase, @"userspace_reboot_spawn");
                return spawnStatus;
            }
            int resumeStatus = RLXPostJailbreakResumeSpawned(pid);
            if (resumeStatus != 0) {
                RLXPostJailbreakSetFailurePhase(failurePhase, @"userspace_reboot_resume");
            }
            return resumeStatus;
        },
        failurePhase);
}
