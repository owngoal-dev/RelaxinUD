//
//  RLXBootstrapFinalizationTask.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXBootstrapFinalizationTask.h"

#import "Bootstrap/RLXBootstrapFinalizer.h"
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

static int rlx_apply_idownload_policy(BOOL enabled, NSString **labelOut) {
    NSString *label = rlx_installed_idownload_label();
    if (!label) {
        return ENOENT;
    }

    if (labelOut) {
        *labelOut = label;
    }
    NSString *serviceTarget = [@"system/" stringByAppendingString:label];
    const char *launchctlPath = JBROOT_PATH("/usr/bin/launchctl");
    if (!launchctlPath) {
        return ENOENT;
    }
    return exec_cmd_trusted(launchctlPath, enabled ? "enable" : "disable", serviceTarget.UTF8String, NULL);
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
        int status = rlx_apply_idownload_policy(enabled, &label);
        NSString *message = [NSString stringWithFormat:@"Applied the iDownload %@ policy to %@: %s",
                                                       enabled ? @"enabled" : @"disabled",
                                                       label ?: @"the missing service",
                                                       jbstatus_string(status)];
        rlx_engine_log(status == 0 ? RLX_ENGINE_LOG_INFO : RLX_ENGINE_LOG_WARNING,
                       RLXIDownloadPolicyLogCategory,
                       message.UTF8String);
        rlx_engine_log(RLX_ENGINE_LOG_INFO, "RLXEngine", "bootstrap finalization complete");
    }
    return error;
}

@end
