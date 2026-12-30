//
//  RLXEngine.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXEngine.h"

#import "RLXEngineEnvironment.h"
#import "RLXEngineRunContext.h"
#import "RLXEngineStageRegistry.h"
#import "RLXEngineTaskQueue.h"

#import "Bootstrap/RLXBootstrapRemover.h"

#include <errno.h>

NSErrorDomain const RLXEngineErrorDomain = @"com.aapl.relaxin.engine";
RLXEngineErrorUserInfoKey const RLXEngineFailureStageKey = @"RLXEngineFailureStage";
RLXEngineErrorUserInfoKey const RLXEngineFailureTaskPositionKey = @"RLXEngineFailureTaskPosition";
RLXEngineErrorUserInfoKey const RLXEngineFailureTaskCountKey = @"RLXEngineFailureTaskCount";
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

int RLXRunTrollStoreBootstrapRemovalHelper(void) {
    if (!RLXInstalledThroughTrollStore())
        return ENOTSUP;
    return [RLXBootstrapRemover runTrollStoreRemovalHelper];
}

@implementation RLXEngine {
    RLXEngineTaskQueue *_taskQueue;
}

- (instancetype)init {
    return [self initWithRuntimeEnvironment:RLXRuntimeEnvironment.defaultEnvironment];
}

- (instancetype)initWithRuntimeEnvironment:(RLXRuntimeEnvironment *)runtimeEnvironment {
    return [self initWithRuntimeEnvironment:runtimeEnvironment additionalBootstrapPackageResourceNames:@[]];
}

- (instancetype)initWithRuntimeEnvironment:(RLXRuntimeEnvironment *)runtimeEnvironment
    additionalBootstrapPackageResourceNames:(NSArray<NSString *> *)packageResourceNames {
    self = [super init];
    if (self) {
        _runtimeEnvironment = runtimeEnvironment;
        _additionalBootstrapPackageResourceNames = [packageResourceNames copy];
        _postJailbreakController = [[RLXPostJailbreakController alloc]
            initWithResourceBundle:runtimeEnvironment.resourceBundle];
        _taskQueue = [[RLXEngineTaskQueue alloc] init];
    }
    return self;
}

- (BOOL)detectJailbroken {
    return [self.postJailbreakController isAvailable];
}

- (void)runWithManifest:(NSDictionary<RLXEngineManifestKey, NSString *> *)manifest
          updateHandler:(RLXEngineTaskUpdateHandler)updateHandler
             completion:(RLXEngineCompletionHandler)completion {
    RLXEngineRunContext *context = [[RLXEngineRunContext alloc]
                               initWithManifest:manifest
                             runtimeEnvironment:self.runtimeEnvironment
        additionalBootstrapPackageResourceNames:self.additionalBootstrapPackageResourceNames];
    NSArray<RLXEngineTask *> *tasks = [RLXEngineStageRegistry tasksForContext:context];

    [_taskQueue enqueueTasks:tasks updateHandler:updateHandler completion:completion];
}

@end
