//
//  RLXEngineStageRegistry.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXEngineStageRegistry.h"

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

/// Which run branches a stage belongs to.
typedef NS_OPTIONS(NSUInteger, RLXEngineStageBranch) {
    RLXEngineStageBranchJailbreak = 1 << 0,
    RLXEngineStageBranchRemoval = 1 << 1,
    RLXEngineStageBranchAll = RLXEngineStageBranchJailbreak | RLXEngineStageBranchRemoval,
};

typedef struct {
    RLXEngineStage stage;
    __unsafe_unretained NSString *name;
    __unsafe_unretained Class taskClass;
    RLXEngineStageBranch branches;
} RLXEngineStageEntry;

@implementation RLXEngineStageRegistry

+ (NSArray<RLXEngineTask *> *)tasksForContext:(RLXEngineRunContext *)context {
    /*
     * Execution order, and the only place it is written down. This is
     * deliberately not the declaration order of RLXEngineStage.
     *
     * A new stage takes a value in RLXEngineStage, a task that overrides
     * `-execute`, and one line here.
     */
    const RLXEngineStageEntry stages[] = {
        {RLXEngineStageTargetConfirmation,
         @"target confirmation",
         RLXTargetConfirmationTask.class,
         RLXEngineStageBranchAll},
        {RLXEngineStageKernelCacheAcquisition,
         @"kernelcache acquisition",
         RLXKernelCacheAcquisitionTask.class,
         RLXEngineStageBranchAll},
        {RLXEngineStageKernelCacheLayoutAnalysis,
         @"kernelcache layout analysis",
         RLXKernelCacheLayoutAnalysisTask.class,
         RLXEngineStageBranchAll},
        {RLXEngineStageKernelAccessAcquisition,
         @"kernel access acquisition",
         RLXKernelAccessAcquisitionTask.class,
         RLXEngineStageBranchAll},
        {RLXEngineStagePrivilegeEscalation,
         @"privilege escalation",
         RLXPrivilegeEscalationTask.class,
         RLXEngineStageBranchAll},
        {RLXEngineStageBootstrapRemoval,
         @"bootstrap removal",
         RLXBootstrapRemovalTask.class,
         RLXEngineStageBranchRemoval},
        {RLXEngineStageBootstrapPreparation,
         @"bootstrap preparation",
         RLXBootstrapPreparationTask.class,
         RLXEngineStageBranchJailbreak},
        {RLXEngineStageBaseBinTrust, @"BaseBin trust", RLXBaseBinTrustTask.class, RLXEngineStageBranchJailbreak},
        {RLXEngineStageLaunchdHandoff, @"launchd handoff", RLXLaunchdHandoffTask.class, RLXEngineStageBranchJailbreak},
        {RLXEngineStageJailbreakdCheckin,
         @"jailbreakd check-in",
         RLXJailbreakdCheckinTask.class,
         RLXEngineStageBranchJailbreak},
        {RLXEngineStageSystemHookActivation,
         @"SystemHook activation",
         RLXSystemHookActivationTask.class,
         RLXEngineStageBranchJailbreak},
        {RLXEngineStageBootstrapFinalization,
         @"bootstrap finalization",
         RLXBootstrapFinalizationTask.class,
         RLXEngineStageBranchJailbreak},
        {RLXEngineStageUserspaceReboot,
         @"userspace reboot",
         RLXUserspaceRebootTask.class,
         RLXEngineStageBranchJailbreak},
    };

    BOOL removeJailbreak = context.manifest[RLXEngineManifestRemoveJailbreakEnabledKey].boolValue;
    RLXEngineStageBranch branch = removeJailbreak ? RLXEngineStageBranchRemoval : RLXEngineStageBranchJailbreak;
    NSMutableArray<RLXEngineTask *> *tasks = [NSMutableArray array];
    for (size_t index = 0; index < sizeof(stages) / sizeof(stages[0]); index++) {
        const RLXEngineStageEntry *entry = &stages[index];
        if (entry->branches & branch) {
            [tasks addObject:[[entry->taskClass alloc] initWithStage:entry->stage name:entry->name context:context]];
        }
    }
    return tasks;
}

@end
