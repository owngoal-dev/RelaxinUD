//
//  RLXSystemHookActivationTask.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXSystemHookActivationTask.h"

#import "Diagnostic/RLXEngineDiagnostic.h"
#import "Engine/RLXEngine.h"
#import "Engine/RLXEngineError.h"
#import "Engine/RLXEngineRunContext.h"
#import "KernelAccess/RLXKernelAccess.h"
#import "Log/RLXEngineLog.h"

#include <errno.h>
#include <stdlib.h>
#include <unistd.h>

#include <libjailbreak/info.h>
#include <libjailbreak/jbclient_xpc.h>
#include <libjailbreak/roothider/common.h>
#include <libjailbreak/util.h>

static const char *const RLXSystemHookActivationLogCategory = "SystemHookActivation";

static NSError *rlx_systemhook_activation_error(NSString *phase, int status) {
    NSString *message = [NSString stringWithFormat:@"failed phase=%@ status=%s", phase, jbstatus_string(status)];
    rlx_engine_log(RLX_ENGINE_LOG_ERROR, RLXSystemHookActivationLogCategory, message.UTF8String);
    RLXEngineDiagnostic *diagnostic = [RLXEngineDiagnostic diagnostic];
    [diagnostic appendPhase:phase];
    [diagnostic appendStatus:status];
    return [RLXEngineError errorWithCode:RLXEngineErrorCodeSystemHookActivationFailed
                             description:@"The SystemHook execution environment could not be " "activated."
                           failureReason:[NSString stringWithFormat:@"%@ failed: %s.", phase, jbstatus_string(status)]
                      recoverySuggestion:@"Reboot the device before retrying the jailbreak."
                              diagnostic:diagnostic];
}

@implementation RLXSystemHookActivationTask

- (instancetype)initWithContext:(RLXEngineRunContext *)context {
    return [super initWithStage:RLXEngineStageSystemHookActivation context:context];
}

- (nullable NSError *)execute {
    const char *systemHookPath = JBROOT_PATH("/basebin/systemhook.dylib");
    rlx_engine_log(RLX_ENGINE_LOG_INFO, RLXSystemHookActivationLogCategory, "activating SystemHook with stock dyld");

    if (access(systemHookPath, R_OK) != 0) {
        int status = errno ?: ENOENT;
        NSString *message = [NSString
            stringWithFormat:@"SystemHook is unavailable path=%s status=%s", systemHookPath, jbstatus_string(status)];
        rlx_engine_log(RLX_ENGINE_LOG_ERROR, RLXSystemHookActivationLogCategory, message.UTF8String);
        return rlx_systemhook_activation_error(@"locate_systemhook", status);
    }

    NSString *systemHookMessage = [NSString stringWithFormat:@"SystemHook payload ready path=%s", systemHookPath];
    rlx_engine_log(RLX_ENGINE_LOG_INFO, RLXSystemHookActivationLogCategory, systemHookMessage.UTF8String);

    // This flag controls whether locally spawned children are sent to
    // jailbreakd for the preparation policy published by PID 1.
    exec_set_patch(true);
    rlx_engine_log(RLX_ENGINE_LOG_INFO,
                   RLXSystemHookActivationLogCategory,
                   "enabled stock-dyld child preparation via CS_GET_TASK_ALLOW");

    if (__builtin_available(iOS 18.4, *)) {
        setenv("DYLD_SHARED_REGION", "use", 0);
    }
    setenv("DYLD_IN_CACHE", "0", 1);
    setenv("DISABLE_TWEAKS", "1", 1);
    setenv("DYLD_INSERT_LIBRARIES", systemHookPath, 1);
    rlx_engine_log(RLX_ENGINE_LOG_INFO,
                   RLXSystemHookActivationLogCategory,
                   "configured SystemHook injection environment; restarting iconservicesagent");

    int status = exec_cmd_trusted(JBROOT_PATH("/usr/bin/killall"), "-9", "iconservicesagent", NULL);
    NSString *restartMessage = [NSString
        stringWithFormat:@"iconservicesagent restart request completed status=%s", jbstatus_string(status)];
    rlx_engine_log(status == 0 ? RLX_ENGINE_LOG_INFO : RLX_ENGINE_LOG_WARNING,
                   RLXSystemHookActivationLogCategory,
                   restartMessage.UTF8String);

    rlx_engine_log(RLX_ENGINE_LOG_INFO,
                   RLXSystemHookActivationLogCategory,
                   "SystemHook activation completed policy=stock-dyld");
    return nil;
}

@end
