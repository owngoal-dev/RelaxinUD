//
//  RLXEngine.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXEngine.h"

#import "RLXEngineRunContext.h"
#import "RLXEngineStageRegistry.h"
#import "RLXEngineTaskQueue.h"

NSErrorDomain const RLXEngineErrorDomain = @"com.aapl.relaxin.engine";
RLXEngineErrorUserInfoKey const RLXEngineDiagnosticKey = @"RLXEngineDiagnostic";
RLXEngineManifestKey const RLXEngineManifestTargetDeviceIdentifierKey = @"targetDeviceIdentifier";
RLXEngineManifestKey const RLXEngineManifestTargetCPUFamilyKey = @"targetCPUFamily";
RLXEngineManifestKey const RLXEngineManifestTargetOSVersionKey = @"targetOSVersion";
RLXEngineManifestKey const RLXEngineManifestTargetOSBuildKey = @"targetOSBuild";
RLXEngineManifestKey const RLXEngineManifestTweakInjectionEnabledKey = @"tweakInjectionEnabled";
RLXEngineManifestKey const RLXEngineManifestAppJITEnabledKey = @"appJITEnabled";
RLXEngineManifestKey const RLXEngineManifestIDownloadEnabledKey = @"idownloadEnabled";
RLXEngineManifestKey const RLXEngineManifestJetsamMultiplierKey = @"jetsamMultiplier";
RLXEngineManifestKey const RLXEngineManifestRemoveJailbreakEnabledKey = @"removeJailbreakEnabled";
RLXEngineManifestKey const RLXEngineManifestSkipInitialPromptsKey = @"skipInitialPrompts";
RLXEngineManifestKey const RLXEngineManifestDefaultPasswordKey = @"defaultPassword";
RLXEngineManifestKey const RLXEngineManifestBootLogoDarkAppearanceKey = @"bootLogoDarkAppearance";

@implementation RLXEngine {
    RLXEngineTaskQueue *_taskQueue;
}

- (instancetype)initWithRuntimeEnvironment:(RLXRuntimeEnvironment *)runtimeEnvironment {
    self = [super init];
    if (self) {
        _runtimeEnvironment = runtimeEnvironment;
        _postJailbreakController = [[RLXPostJailbreakController alloc]
            initWithResourceBundle:runtimeEnvironment.resourceBundle];
        _taskQueue = [[RLXEngineTaskQueue alloc] init];
    }
    return self;
}

- (void)runWithManifest:(NSDictionary<RLXEngineManifestKey, NSString *> *)manifest
          updateHandler:(RLXEngineTaskUpdateHandler)updateHandler
             completion:(RLXEngineCompletionHandler)completion {
    RLXEngineRunContext *context = [[RLXEngineRunContext alloc] initWithManifest:manifest
                                                              runtimeEnvironment:self.runtimeEnvironment];
    NSArray<RLXEngineTask *> *tasks = [RLXEngineStageRegistry tasksForContext:context];

    [_taskQueue enqueueTasks:tasks updateHandler:updateHandler completion:completion];
}

@end
