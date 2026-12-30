//
//  RLXBootstrapRemovalTask.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXBootstrapRemovalTask.h"

#import "Bootstrap/RLXBootstrapRemover.h"
#import "Diagnostic/RLXEngineDiagnostic.h"
#import "Engine/RLXEngine.h"
#import "Engine/RLXEngineError.h"

@implementation RLXBootstrapRemovalTask

- (instancetype)initWithContext:(RLXEngineRunContext *)context {
    return [super initWithStage:RLXEngineStageBootstrapRemoval context:context];
}

- (nullable NSError *)execute {
    BOOL restoreFailed = NO;
    NSError *error = [RLXBootstrapRemover removeBootstrapReportingRestoreFailure:&restoreFailed];
    if (!restoreFailed) {
        return error;
    }

    RLXEngineDiagnostic *diagnostic = [RLXEngineDiagnostic diagnosticWithStage:@"bootstrap_removal"];
    [diagnostic appendPhase:@"signed_carrier_restore"];
    [diagnostic appendStatus:(int)error.code];
    [diagnostic appendKernelStateMayBeDirty:YES];
    NSString *capturedDiagnostics = error.userInfo[RLXEngineDiagnosticKey];
    if (capturedDiagnostics.length > 0) {
        [diagnostic appendRenderedDiagnostic:capturedDiagnostics];
    }
    return [RLXEngineError errorWithCode:RLXEngineErrorCodeBootstrapRemovalFailed
                             description:@"The signed trust cache carrier could not be restored."
                           failureReason:error.localizedDescription
                      recoverySuggestion:@"Fully reboot the device before another jailbreak run."
                              diagnostic:diagnostic
                         underlyingError:error];
}

@end
