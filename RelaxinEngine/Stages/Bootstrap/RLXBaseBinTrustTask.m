//
//  RLXBaseBinTrustTask.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXBaseBinTrustTask.h"

#import "Diagnostic/RLXEngineDiagnostic.h"
#import "Engine/RLXEngine.h"
#import "Engine/RLXEngineError.h"
#import "Engine/RLXEngineRunContext.h"
#import "KernelAccess/RLXKernelAccess.h"
#import "Log/RLXEngineLog.h"

#include <errno.h>

#include <libjailbreak/info.h>
#include <libjailbreak/roothider/common.h>
#include <libjailbreak/status.h>
#include <libjailbreak/trustcache_diag.h>

static const char *const RLXBaseBinTrustLogCategory = "BaseBinTrust";

static NSError *rlx_basebin_trust_error(NSString *phase, int status, NSString *detail) {
    NSString *logMessage = [NSString
        stringWithFormat:@"failed phase=%@ status=%s\n%@", phase, jbstatus_string(status), detail];
    rlx_engine_log(RLX_ENGINE_LOG_ERROR, RLXBaseBinTrustLogCategory, logMessage.UTF8String);
    RLXEngineDiagnostic *diagnostic = [RLXEngineDiagnostic diagnostic];
    [diagnostic appendPhase:phase];
    [diagnostic appendStatus:status];
    [diagnostic appendRenderedDiagnostic:detail];
    return [RLXEngineError errorWithCode:RLXEngineErrorCodeBaseBinTrustFailed
                             description:@"BaseBin could not be published to the trust cache."
                           failureReason:[NSString stringWithFormat:@"%@ failed: %s.", phase, jbstatus_string(status)]
                      recoverySuggestion:@"Reboot the device before retrying the jailbreak."
                              diagnostic:diagnostic];
}

static NSString *rlx_basebin_trust_context_summary(NSString *baseBinPath) {
    bool usesSptm = system_info_uses_sptm();
    uint64_t anchor = usesSptm ? ksymbol_txm(txm_trustcache_root) : ksymbol(ppl_trust_cache_rt);
    return [NSString
        stringWithFormat:
            @"basebin=%@\nprotection=%s\nkernel_el=%llu\npage_size=0x%llx\nt1sz=%llu\ntc_anchor=0x%llx\n"
            @"tc_layout=size:0x%x,next:0x%x,prev:0x%x,type:0x%x,mod_size:0x%x,file:0x%x",
            baseBinPath,
            usesSptm ? "sptm" : "ppl",
            (unsigned long long)kconstant(kernel_el),
            (unsigned long long)vm_real_kernel_page_size,
            (unsigned long long)kconstant(T1SZ_BOOT),
            (unsigned long long)anchor,
            ksizeof(trustcache),
            koffsetof(trustcache, nextptr),
            koffsetof(trustcache, prevptr),
            koffsetof(trustcache, type),
            koffsetof(trustcache, size),
            koffsetof(trustcache, fileptr)];
}

static NSString *rlx_basebin_trust_captured_diagnostics(void) {
    char buffer[TRUSTCACHE_DIAG_CAPACITY];
    size_t length = trustcache_diag_copy(buffer, sizeof(buffer));
    if (length == 0) {
        return @"";
    }
    return [NSString stringWithUTF8String:buffer] ?: @"";
}

@implementation RLXBaseBinTrustTask

- (instancetype)initWithContext:(RLXEngineRunContext *)context {
    return [super initWithStage:RLXEngineStageBaseBinTrust context:context];
}

- (nullable NSError *)execute {
    NSString *beginMessage = [NSString
        stringWithFormat:@"begin kernel_access_active=%@ " "bootstrap_identity_active=%@ kernel_el=%llu",
                         self.context.kernelAccess.isActive ? @"true" : @"false",
                         self.context.kernelAccess.isBootstrapIdentityActive ? @"true" : @"false",
                         kconstant(kernel_el)];
    rlx_engine_log(RLX_ENGINE_LOG_VERBOSE, RLXBaseBinTrustLogCategory, beginMessage.UTF8String);

    if (!self.context.kernelAccess.isActive || !self.context.kernelAccess.isBootstrapIdentityActive) {
        return rlx_basebin_trust_error(@"precondition",
                                       ENXIO,
                                       [NSString
                                           stringWithFormat:@"kernel_access_active=%@\n" "bootstrap_identity_active=%@",
                                                            self.context.kernelAccess.isActive ? @"true" : @"false",
                                                            self.context.kernelAccess.isBootstrapIdentityActive
                                                                ? @"true"
                                                                : @"false"]);
    }
    if (!gSystemInfo.jailbreakInfo.rootPath || !gSystemInfo.jailbreakInfo.rootPath[0]
        || !gSystemInfo.jailbreakInfo.jbrand) {
        return rlx_basebin_trust_error(@"precondition",
                                       EINVAL,
                                       [NSString stringWithFormat:@"root_path=%s\njbrand=0x%llx",
                                                                  gSystemInfo.jailbreakInfo.rootPath ?: "(null)",
                                                                  gSystemInfo.jailbreakInfo.jbrand]);
    }

    NSString *rootPath = @(gSystemInfo.jailbreakInfo.rootPath);
    NSString *baseBinPath = [rootPath stringByAppendingPathComponent:@"basebin"];
    BOOL isDirectory = NO;
    if (![NSFileManager.defaultManager fileExistsAtPath:baseBinPath isDirectory:&isDirectory] || !isDirectory) {
        return rlx_basebin_trust_error(@"locate_basebin",
                                       ENOENT,
                                       [NSString stringWithFormat:@"basebin=%@", baseBinPath]);
    }
    NSString *locatedMessage = [NSString
        stringWithFormat:@"located BaseBin\n%@", rlx_basebin_trust_context_summary(baseBinPath)];
    rlx_engine_log(RLX_ENGINE_LOG_VERBOSE, RLXBaseBinTrustLogCategory, locatedMessage.UTF8String);

    rlx_engine_log(RLX_ENGINE_LOG_INFO,
                   RLXBaseBinTrustLogCategory,
                   "randomizing BaseBin CDHashes and bootstrapping trust");
    int randomizeStatus = randomizeAndBootstrapBasebinTrustcache(baseBinPath.fileSystemRepresentation);
    NSString *capturedDiagnostics = rlx_basebin_trust_captured_diagnostics();
    if (randomizeStatus != 0) {
        NSString *contextSummary = rlx_basebin_trust_context_summary(baseBinPath);
        NSString *detail = capturedDiagnostics.length > 0
            ? [NSString stringWithFormat:@"%@\n%@", contextSummary, capturedDiagnostics]
            : contextSummary;
        return rlx_basebin_trust_error(@"randomize_and_bootstrap", randomizeStatus, detail);
    }
    if (capturedDiagnostics.length > 0) {
        rlx_engine_log(RLX_ENGINE_LOG_VERBOSE, RLXBaseBinTrustLogCategory, capturedDiagnostics.UTF8String);
    }
    rlx_engine_log(RLX_ENGINE_LOG_INFO,
                   RLXBaseBinTrustLogCategory,
                   "BaseBin CDHashes randomized and trust cache published");

    if (__builtin_available(iOS 19.0, *)) {
        rlx_engine_log(RLX_ENGINE_LOG_INFO,
                       RLXBaseBinTrustLogCategory,
                       "BaseBin trust cache verified for jbctl, opainject, launchdhook, and hookd");
    } else {
        rlx_engine_log(RLX_ENGINE_LOG_INFO,
                       RLXBaseBinTrustLogCategory,
                       "BaseBin trust cache verified for jbctl, opainject, and launchdhook");
    }
    return nil;
}

@end
