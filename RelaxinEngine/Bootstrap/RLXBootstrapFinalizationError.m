//
//  RLXBootstrapFinalizationError.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXBootstrapFinalizationError.h"

#import "Diagnostic/RLXEngineDiagnostic.h"
#import "Engine/RLXEngine.h"
#import "Engine/RLXEngineError.h"
#import "Log/RLXEngineLog.h"

#include <libjailbreak/status.h>

const char *const RLXBootstrapFinalizationLogCategory = "BootstrapFinalization";

NSError *rlx_finalization_error(NSString *phase,
                                int status,
                                NSString *_Nullable detail,
                                NSError *_Nullable underlying) {
    RLXEngineDiagnostic *diagnostic = [RLXEngineDiagnostic diagnostic];
    [diagnostic appendPhase:phase];
    [diagnostic appendStatus:status];
    if (detail.length) {
        [diagnostic appendRenderedDiagnostic:detail];
    }
    NSString *message = [NSString stringWithFormat:@"failed phase=%@ status=%s%@",
                                                   phase,
                                                   jbstatus_string(status),
                                                   detail.length ? [NSString stringWithFormat:@" %@", detail] : @""];
    rlx_engine_log(RLX_ENGINE_LOG_ERROR, RLXBootstrapFinalizationLogCategory, message.UTF8String);

    return [RLXEngineError errorWithCode:RLXEngineErrorCodeBootstrapFinalizationFailed
                             description:@"The bootstrap could not be finalized."
                           failureReason:[NSString stringWithFormat:@"%@ failed: %s.", phase, jbstatus_string(status)]
                      recoverySuggestion:@"Inspect the bootstrap finalization log before retrying."
                              diagnostic:diagnostic
                         underlyingError:underlying];
}
