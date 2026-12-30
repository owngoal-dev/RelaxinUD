//
//  RLXEngineTask.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXEngineTask.h"

@implementation RLXEngineTask

- (instancetype)initWithStage:(RLXEngineStage)stage context:(RLXEngineRunContext *)context {
    self = [super init];
    if (self) {
        _stage = stage;
        switch (stage) {
            case RLXEngineStageTargetConfirmation:
                _name = @"target confirmation";
                break;
            case RLXEngineStageKernelCacheAcquisition:
                _name = @"kernelcache acquisition";
                break;
            case RLXEngineStageKernelCacheLayoutAnalysis:
                _name = @"kernelcache layout analysis";
                break;
            case RLXEngineStageKernelAccessAcquisition:
                _name = @"kernel access acquisition";
                break;
            case RLXEngineStagePrivilegeEscalation:
                _name = @"privilege escalation";
                break;
            case RLXEngineStageBootstrapPreparation:
                _name = @"bootstrap preparation";
                break;
            case RLXEngineStageBaseBinTrust:
                _name = @"BaseBin trust";
                break;
            case RLXEngineStageLaunchdHandoff:
                _name = @"launchd handoff";
                break;
            case RLXEngineStageJailbreakdCheckin:
                _name = @"jailbreakd check-in";
                break;
            case RLXEngineStageSystemHookActivation:
                _name = @"SystemHook activation";
                break;
            case RLXEngineStageBootstrapFinalization:
                _name = @"bootstrap finalization";
                break;
            case RLXEngineStageUserspaceReboot:
                _name = @"userspace reboot";
                break;
            case RLXEngineStageBootstrapRemoval:
                _name = @"bootstrap removal";
                break;
        }
        _context = context;
    }
    return self;
}

- (nullable NSError *)execute {
    [self doesNotRecognizeSelector:_cmd];
    return nil;
}

@end
