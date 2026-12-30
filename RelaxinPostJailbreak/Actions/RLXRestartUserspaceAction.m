//
//  RLXRestartUserspaceAction.m
//  RelaxinPostJailbreak
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXPostJailbreakActions.h"

#import "BootLogo/RLXBootLogoWriter.h"
#import "Controller/RLXPostJailbreakLog.h"
#import "RLXPostJailbreakActionRunner.h"

#include <errno.h>
#include <signal.h>
#include <unistd.h>

#include <libjailbreak/jbroot.h>
#include <libjailbreak/util.h>

NSError *_Nullable RLXPostJailbreakRestartUserspace(NSBundle *resourceBundle, BOOL darkAppearance) {
    __block NSString *failurePhase = nil;
    int status = RLXPostJailbreakRunAsEffectiveRoot(
        ^int {
            return RLXPostJailbreakRunUnsandboxed(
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
                        RLXPostJailbreakSetFailurePhase(&failurePhase, @"userspace_reboot_path");
                        return ENOENT;
                    }

                    pid_t pid = -1;
                    errno = 0;
                    int spawnStatus = RLXPostJailbreakSpawnStatus(
                        exec_cmd_suspended(&pid, jbctlPath, "reboot_userspace", NULL));
                    if (spawnStatus != 0) {
                        RLXPostJailbreakSetFailurePhase(&failurePhase, @"userspace_reboot_spawn");
                        return spawnStatus;
                    }
                    if (kill(pid, SIGCONT) != 0) {
                        int resumeStatus = errno ?: EIO;
                        RLXPostJailbreakSetFailurePhase(&failurePhase, @"userspace_reboot_resume");
                        (void)kill(pid, SIGKILL);
                        (void)cmd_wait_for_exit(pid);
                        return resumeStatus;
                    }
                    return 0;
                },
                &failurePhase);
        },
        &failurePhase);
    return status == 0 ? nil
                       : RLXPostJailbreakActionExecutionError(RLXPostJailbreakActionRestartUserspace,
                                                              resourceBundle,
                                                              failurePhase ?: @"unknown",
                                                              status,
                                                              nil);
}
