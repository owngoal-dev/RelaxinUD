//
//  RLXJailbreakdCheckinTask.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXJailbreakdCheckinTask.h"

#import "Diagnostic/RLXEngineDiagnostic.h"
#import "Engine/RLXEngine.h"
#import "Engine/RLXEngineError.h"
#import "Engine/RLXEngineRunContext.h"
#import "Log/RLXEngineLog.h"

#include <errno.h>
#include <unistd.h>

#include <libjailbreak/jbclient_xpc.h>
#include <libjailbreak/status.h>

static const char *const RLXJailbreakdCheckinLogCategory = "JailbreakdCheckin";
// todo: test these consts.
static const NSUInteger RLXJailbreakdCheckinAttemptCount = 100;
static const useconds_t RLXJailbreakdCheckinPollInterval = 100000;

static NSError *rlx_jailbreakd_checkin_error(int status, NSUInteger attempts) {
    RLXEngineDiagnostic *diagnostic = [RLXEngineDiagnostic diagnostic];
    [diagnostic appendPhase:@"checkin"];
    [diagnostic appendStatus:status];
    [diagnostic appendKey:@"attempts" integerValue:(NSInteger)attempts];
    [diagnostic appendKey:@"poll_interval_us" integerValue:RLXJailbreakdCheckinPollInterval];
    NSString *message = [NSString stringWithFormat:@"jailbreakd did not check in after %lu attempts (last status=%s)",
                                                   (unsigned long)attempts,
                                                   jbstatus_string(status)];
    rlx_engine_log(RLX_ENGINE_LOG_ERROR, RLXJailbreakdCheckinLogCategory, message.UTF8String);
    return [RLXEngineError errorWithCode:RLXEngineErrorCodeJailbreakdCheckinFailed
                             description:@"jailbreakd did not complete its launchd check-in."
                           failureReason:@"The launchd hook did not observe jailbreakd taking " "over its server port."
                      recoverySuggestion:@"Inspect the jailbreakd startup log before retrying."
                              diagnostic:diagnostic];
}

@implementation RLXJailbreakdCheckinTask

- (instancetype)initWithContext:(RLXEngineRunContext *)context {
    return [super initWithStage:RLXEngineStageJailbreakdCheckin context:context];
}

- (nullable NSError *)execute {
    rlx_engine_log(RLX_ENGINE_LOG_INFO, RLXJailbreakdCheckinLogCategory, "waiting for jailbreakd check-in");

    int lastStatus = 0;
    for (NSUInteger attempt = 1; attempt <= RLXJailbreakdCheckinAttemptCount; ++attempt) {
        bool checkedIn = false;
        int status = jbclient_jailbreakd_checkin_status(&checkedIn);
        if (attempt == 1 || status != lastStatus) {
            NSString *message = [NSString stringWithFormat:@"jailbreakd check-in pending attempt=%lu status=%s",
                                                           (unsigned long)attempt,
                                                           jbstatus_string(status)];
            rlx_engine_log(RLX_ENGINE_LOG_INFO, RLXJailbreakdCheckinLogCategory, message.UTF8String);
        }
        lastStatus = status;
        if (lastStatus == 0 && checkedIn) {
            NSString *message = [NSString
                stringWithFormat:@"jailbreakd check-in completed attempt=%lu", (unsigned long)attempt];
            rlx_engine_log(RLX_ENGINE_LOG_INFO, RLXJailbreakdCheckinLogCategory, message.UTF8String);
            return nil;
        }

        if (attempt < RLXJailbreakdCheckinAttemptCount) {
            usleep(RLXJailbreakdCheckinPollInterval);
        }
    }

    return rlx_jailbreakd_checkin_error(lastStatus == 0 ? ETIMEDOUT : lastStatus, RLXJailbreakdCheckinAttemptCount);
}

@end
