//
//  RLXBootstrapFinalizationTask.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXBootstrapFinalizationTask.h"

#import "Bootstrap/RLXBootstrapFinalizer.h"
#import "Engine/RLXCommand.h"
#import "Engine/RLXEngineRunContext.h"
#import "Log/RLXEngineLog.h"

#include <errno.h>

#include <libjailbreak/jbroot.h>
#include <libjailbreak/util.h>

static const char *const RLXIDownloadPolicyLogCategory = "IDownloadPolicy";
static NSString *const RLXIDownloadDaemonPath = @"/basebin/LaunchDaemons/com.aapl.relaxin.idownloadd.plist";

static NSString *_Nullable rlx_installed_idownload_label(void) {
    NSString *path = JBROOT_PATH(RLXIDownloadDaemonPath);
    NSDictionary *daemon = path ? [NSDictionary dictionaryWithContentsOfFile:path] : nil;
    NSString *label = [daemon[@"Label"] isKindOfClass:NSString.class] ? daemon[@"Label"] : nil;
    return label.length > 0 ? label : nil;
}

static int rlx_apply_idownload_policy(BOOL enabled, NSString **labelOut, NSString **outputOut) {
    NSString *label = rlx_installed_idownload_label();
    if (!label) {
        return ENOENT;
    }

    if (labelOut) {
        *labelOut = label;
    }
    return rlx_run_icli(@[ @"svc", enabled ? @"enable" : @"disable", label ], outputOut);
}

@implementation RLXBootstrapFinalizationTask

- (instancetype)initWithContext:(RLXEngineRunContext *)context {
    return [super initWithStage:RLXEngineStageBootstrapFinalization context:context];
}

- (nullable NSError *)execute {
    NSDictionary<RLXEngineManifestKey, NSString *> *manifest = self.context.manifest;
    BOOL skipsInitialPrompts = manifest[RLXEngineManifestSkipInitialPromptsKey].boolValue;
    RLXBootstrapFinalizer *finalizer = [[RLXBootstrapFinalizer alloc]
                initWithResourceBundle:self.context.runtimeEnvironment.resourceBundle
                 temporaryDirectoryURL:self.context.runtimeEnvironment.temporaryDirectoryURL
        additionalPackageResourceNames:self.context.additionalBootstrapPackageResourceNames
                   skipsInitialPrompts:skipsInitialPrompts
                       defaultPassword:manifest[RLXEngineManifestDefaultPasswordKey]];
    NSError *error = [finalizer finalizeBootstrap];

    if (!error) {
        BOOL enabled = self.context.manifest[RLXEngineManifestIDownloadEnabledKey].boolValue;
        NSString *label = nil;
        NSString *output = nil;
        int status = rlx_apply_idownload_policy(enabled, &label, &output);
        NSString *message = [NSString
            stringWithFormat:@"Applied the iDownload %@ policy to %@: %s%@",
                             enabled ? @"enabled" : @"disabled",
                             label ?: @"the missing service",
                             jbstatus_string(status),
                             status == 0 ? @"" : [@"\n" stringByAppendingString:output ?: @""]];
        rlx_engine_log(status == 0 ? RLX_ENGINE_LOG_INFO : RLX_ENGINE_LOG_WARNING,
                       RLXIDownloadPolicyLogCategory,
                       message.UTF8String);
        rlx_engine_log(RLX_ENGINE_LOG_INFO, "RLXEngine", "bootstrap finalization complete");
    }
    return error;
}

@end
