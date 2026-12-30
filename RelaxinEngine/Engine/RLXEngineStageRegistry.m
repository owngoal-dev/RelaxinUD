//
//  RLXEngineStageRegistry.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXEngineStageRegistry.h"

#import "RLXEngineEnvironment.h"
#import "RLXEngineRunContext.h"
#import "RLXEngineTask.h"

#import "Stages/Bootstrap/RLXBaseBinTrustTask.h"
#import "Stages/Bootstrap/RLXBootstrapFinalizationTask.h"
#import "Stages/Bootstrap/RLXBootstrapPreparationTask.h"
#import "Stages/Kernel/RLXKernelAccessAcquisitionTask.h"
#import "Stages/Kernel/RLXPrivilegeEscalationTask.h"
#import "Stages/Preflight/RLXKernelCacheAcquisitionTask.h"
#import "Stages/Preflight/RLXKernelCacheLayoutAnalysisTask.h"
#import "Stages/Preflight/RLXTargetConfirmationTask.h"
#import "Stages/Removal/RLXBootstrapRemovalTask.h"
#import "Stages/Runtime/RLXJailbreakdCheckinTask.h"
#import "Stages/Runtime/RLXLaunchdHandoffTask.h"
#import "Stages/Runtime/RLXSystemHookActivationTask.h"
#import "Stages/Runtime/RLXUserspaceRebootTask.h"

typedef struct {
    RLXEngineStage stage;
    RLXEngineStageBranch branches;
} RLXEngineStageEntry;

/*
 * Execution order, and the only place it is written down.
 *
 * This is deliberately not the declaration order of RLXEngineStage.
 */
static const RLXEngineStageEntry kStageTable[] = {
    {RLXEngineStageTargetConfirmation, RLXEngineStageBranchAll},
    {RLXEngineStageKernelCacheAcquisition, RLXEngineStageBranchAll},
    {RLXEngineStageKernelCacheLayoutAnalysis, RLXEngineStageBranchAll},
    {RLXEngineStageKernelAccessAcquisition, RLXEngineStageBranchAll},
    {RLXEngineStagePrivilegeEscalation, RLXEngineStageBranchAll},

    {RLXEngineStageBootstrapRemoval, RLXEngineStageBranchRemoval},

    {RLXEngineStageBootstrapPreparation, RLXEngineStageBranchJailbreak},
    {RLXEngineStageBaseBinTrust, RLXEngineStageBranchJailbreak},
    {RLXEngineStageLaunchdHandoff, RLXEngineStageBranchJailbreak},
    {RLXEngineStageJailbreakdCheckin, RLXEngineStageBranchJailbreak},
    {RLXEngineStageSystemHookActivation, RLXEngineStageBranchJailbreak},
    {RLXEngineStageBootstrapFinalization, RLXEngineStageBranchJailbreak},
    {RLXEngineStageUserspaceReboot, RLXEngineStageBranchJailbreak},
};

static const size_t kStageCount = sizeof(kStageTable) / sizeof(kStageTable[0]);

/*
 * Objective-C class values cannot appear in a static initializer, so this
 * resolves the task class beside the ordered stage table.
 */
static Class rlx_task_class_for_stage(RLXEngineStage stage) {
    switch (stage) {
        case RLXEngineStageTargetConfirmation:
            return RLXTargetConfirmationTask.class;
        case RLXEngineStageKernelCacheAcquisition:
            return RLXKernelCacheAcquisitionTask.class;
        case RLXEngineStageKernelCacheLayoutAnalysis:
            return RLXKernelCacheLayoutAnalysisTask.class;
        case RLXEngineStageKernelAccessAcquisition:
            return RLXKernelAccessAcquisitionTask.class;
        case RLXEngineStagePrivilegeEscalation:
            return RLXPrivilegeEscalationTask.class;
        case RLXEngineStageBootstrapPreparation:
            return RLXBootstrapPreparationTask.class;
        case RLXEngineStageBaseBinTrust:
            return RLXBaseBinTrustTask.class;
        case RLXEngineStageLaunchdHandoff:
            return RLXLaunchdHandoffTask.class;
        case RLXEngineStageJailbreakdCheckin:
            return RLXJailbreakdCheckinTask.class;
        case RLXEngineStageSystemHookActivation:
            return RLXSystemHookActivationTask.class;
        case RLXEngineStageBootstrapFinalization:
            return RLXBootstrapFinalizationTask.class;
        case RLXEngineStageUserspaceReboot:
            return RLXUserspaceRebootTask.class;
        case RLXEngineStageBootstrapRemoval:
            return RLXBootstrapRemovalTask.class;
    }
    return Nil;
}

@implementation RLXEngineStageRegistry

+ (NSArray<NSNumber *> *)stagesForRemoval:(BOOL)removeJailbreak {
    RLXEngineStageBranch branch = removeJailbreak ? RLXEngineStageBranchRemoval : RLXEngineStageBranchJailbreak;
    NSMutableArray<NSNumber *> *stages = [NSMutableArray array];
    for (size_t index = 0; index < kStageCount; index++) {
        if (kStageTable[index].branches & branch) {
            [stages addObject:@(kStageTable[index].stage)];
        }
    }
    return stages;
}

+ (NSArray<RLXEngineTask *> *)tasksForContext:(RLXEngineRunContext *)context {
    BOOL removeJailbreak = context.manifest[RLXEngineManifestRemoveJailbreakEnabledKey].boolValue;
    NSArray<NSNumber *> *stages = removeJailbreak && RLXInstalledThroughTrollStore()
        ? @[ @(RLXEngineStageBootstrapRemoval) ]
        : [self stagesForRemoval:removeJailbreak];
    NSMutableArray<RLXEngineTask *> *tasks = [NSMutableArray array];
    for (NSNumber *boxedStage in stages) {
        RLXEngineStage stage = (RLXEngineStage)boxedStage.integerValue;
        [tasks addObject:[[rlx_task_class_for_stage(stage) alloc] initWithContext:context]];
    }
    return tasks;
}

@end
