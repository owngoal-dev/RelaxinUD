//
//  RLXEngine.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXEngine.h"

#import "Log/RLXEngineLog.h"
#import "RLXEngineRunContext.h"
#import "RLXEngineStageRegistry.h"
#import "RLXEngineTaskQueue.h"

#include <errno.h>
#include <stdint.h>

#include <libjailbreak/status.h>

extern int reboot3(uint64_t flags, ...);

static const uint64_t RLXFullDeviceReboot = 0x8000000000000000ULL;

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

- (void)restartDeviceWithCompletion:(RLXEngineCompletionHandler)completion {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            errno = 0;
            NSError *error = nil;
            if (reboot3(RLXFullDeviceReboot, 0) != 0) {
                int status = errno ?: EIO;
                NSString *description = [NSString stringWithFormat:@"%s", jbstatus_string(status)];
                NSString *logMessage = [NSString stringWithFormat:@"device restart failed status=%@", description];
                rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXEngine", logMessage.UTF8String);
                error = [NSError errorWithDomain:NSPOSIXErrorDomain code:jbstatus_errno(status)
                                        userInfo:@{NSLocalizedDescriptionKey : description}];
            } else {
                rlx_engine_log(RLX_ENGINE_LOG_INFO, "RLXEngine", "device restart requested");
            }
            if (completion) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    completion(error);
                });
            }
        }
    });
}

@end
