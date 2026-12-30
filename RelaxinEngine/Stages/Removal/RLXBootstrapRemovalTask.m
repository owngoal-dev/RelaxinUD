//
//  RLXBootstrapRemovalTask.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXBootstrapRemovalTask.h"

#import <RelaxinPostJailbreak/RLXPostJailbreakExecution.h>

#import "Bootstrap/RLXBootstrapRemover.h"
#import "Diagnostic/RLXEngineDiagnostic.h"
#import "Engine/RLXEngineEnvironment.h"
#import "Engine/RLXEngineError.h"

static NSError *rlx_trollstore_removal_error(int status) {
    RLXEngineDiagnostic *diagnostic = [RLXEngineDiagnostic diagnosticWithStage:@"bootstrap_removal"];
    [diagnostic appendPhase:@"root_persona_helper"];
    [diagnostic appendStatus:status];
    return [RLXEngineError
             errorWithCode:RLXEngineErrorCodeBootstrapRemovalFailed
               description:@"The TrollStore removal helper failed."
             failureReason:[NSString stringWithFormat:@"The root-persona helper exited with status %d.", status]
        recoverySuggestion:@"Reboot the device and try removing the jailbreak again."
                diagnostic:diagnostic];
}

@implementation RLXBootstrapRemovalTask

- (instancetype)initWithContext:(RLXEngineRunContext *)context {
    return [super initWithStage:RLXEngineStageBootstrapRemoval context:context];
}

- (nullable NSError *)execute {
    if (RLXInstalledThroughTrollStore()) {
        int status = RLXPostJailbreakSpawnTrollStoreHelper("delete-bootstrap");
        return status == 0 ? nil : rlx_trollstore_removal_error(status);
    }

    BOOL restoreFailed = NO;
    NSError *error = [RLXBootstrapRemover removeBootstrapReportingRestoreFailure:&restoreFailed];
    if (!restoreFailed) {
        return error;
    }

    RLXEngineDiagnostic *diagnostic = [RLXEngineDiagnostic diagnosticWithStage:@"bootstrap_removal"];
    [diagnostic appendPhase:@"signed_carrier_restore"];
    [diagnostic appendStatus:(int)error.code];
    [diagnostic appendKernelStateMayBeDirty:YES];
    return [RLXEngineError errorWithCode:RLXEngineErrorCodeBootstrapRemovalFailed
                             description:@"The signed trust cache carrier could not be restored."
                           failureReason:error.localizedDescription
                      recoverySuggestion:@"Fully reboot the device before another jailbreak run."
                              diagnostic:diagnostic
                         underlyingError:error];
}

@end
