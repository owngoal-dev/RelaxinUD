//
//  RLXKernelAccessAcquisitionTask.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXKernelAccessAcquisitionTask.h"

#import "Diagnostic/RLXEngineDiagnostic.h"
#import "Engine/RLXEngine.h"
#import "Engine/RLXEngineError.h"
#import "Engine/RLXEngineRunContext.h"
#import "KernelAccess/Access/RLXKernelAccessFailure.h"
#import "KernelAccess/Access/RLXKernelAccessInternal.h"
#import "KernelAccess/Analysis/RLXKernelOffsetTable.h"
#import "KernelAccess/RLXKernelAccess.h"
#import "Log/RLXEngineLog.h"
#import "RLXKernelAccessFailureError.h"

#include <libjailbreak/info.h>

@implementation RLXKernelAccessAcquisitionTask

- (instancetype)initWithContext:(RLXEngineRunContext *)context {
    return [super initWithStage:RLXEngineStageKernelAccessAcquisition context:context];
}

- (nullable NSError *)execute {
    NSString *kernelcachePath = self.context.kernelcachePath;
    RLXKernelOffsetProfile *offsetProfile = self.context.kernelOffsetProfile;
    if (!kernelcachePath && !offsetProfile) {
        RLXEngineDiagnostic *diagnostic = [RLXEngineDiagnostic diagnosticWithStage:@"acquire_kernel_access"];
        [diagnostic appendKey:@"kernelcache" boolValue:NO];
        [diagnostic appendKey:@"offset_table" boolValue:NO];
        return [RLXEngineError errorWithCode:RLXEngineErrorCodeInvalidAction
                                 description:@"Kernel access requires a kernelcache or a bundled offset profile."
                               failureReason:nil
                          recoverySuggestion:@"Run kernelcache acquisition before building kernel access."
                                  diagnostic:diagnostic];
    }

    RLXKernelAccess *kernelAccess = [[RLXKernelAccess alloc]
        initWithKernelcachePath:kernelcachePath
                  offsetProfile:offsetProfile
                 resourceBundle:self.context.runtimeEnvironment.resourceBundle
               dataDirectoryURL:self.context.runtimeEnvironment.dataDirectoryURL];
    self.context.kernelAccess = kernelAccess;
    int status = [kernelAccess build];
    if (status != 0 || !kernelAccess.active) {
        if (kernelAccess.buildFailure) {
            return rlx_engine_error_from_kernel_access_failure(kernelAccess.buildFailure);
        }
        RLXEngineDiagnostic *diagnostic = [RLXEngineDiagnostic diagnosticWithStage:@"acquire_kernel_access"];
        [diagnostic appendKey:@"kernelcache" value:kernelcachePath fallback:@"unused"];
        [diagnostic appendKey:@"offset_table" boolValue:offsetProfile != nil];
        [diagnostic appendStatus:status];
        [diagnostic appendKey:@"access" boolValue:kernelAccess.active];
        [diagnostic appendKernelStateMayBeDirty:YES];
        return [RLXEngineError errorWithCode:RLXEngineErrorCodeKernelAccessUnavailable
                                 description:@"Kernel access could not be built."
                               failureReason:@"Kernel access did not become active."
                          recoverySuggestion:@"Reboot the device before trying again."
                                  diagnostic:diagnostic];
    }

    NSString *kernelBaseMessage = [NSString stringWithFormat:@"kbase=0x%llx", kernel_base()];
    rlx_engine_log(RLX_ENGINE_LOG_INFO, "RLXEngine", kernelBaseMessage.UTF8String);
    rlx_engine_log(RLX_ENGINE_LOG_INFO, "RLXEngine", "kernel access ready");
    return nil;
}

@end
