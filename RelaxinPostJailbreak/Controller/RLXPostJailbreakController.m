//
//  RLXPostJailbreakController.m
//  RelaxinPostJailbreak
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXPostJailbreakController.h"

#import "Actions/RLXPostJailbreakActionRunner.h"
#import "Actions/RLXPostJailbreakActions.h"
#import "RLXPostJailbreakLog.h"

#include <dlfcn.h>
#include <errno.h>
#include <unistd.h>

#include <libjailbreak/codesign.h>
#include <libjailbreak/jbclient_xpc.h>
#include <libjailbreak/jbroot.h>
#include <libjailbreak/roothider/common.h>
#include <libjailbreak/util.h>

NSErrorDomain const RLXPostJailbreakErrorDomain = @"com.aapl.relaxin.post-jailbreak";
NSErrorUserInfoKey const RLXPostJailbreakDiagnosticKey = @"RLXPostJailbreakDiagnostic";
RLXPostJailbreakActionArgumentKey const RLXPostJailbreakActionArgumentBootLogoDarkAppearanceKey
    = @"bootLogoDarkAppearance";

typedef char *(*RLXSystemHookGetJailbreakRoot)(void);

static NSString *const RLXIDownloadDaemonPath = @"/basebin/LaunchDaemons/com.aapl.relaxin.idownloadd.plist";

static BOOL rlx_process_has_active_roothide_runtime(void) {
    void *systemHook = dlopen("systemhook.dylib", RTLD_NOLOAD);
    if (!systemHook) {
        return NO;
    }

    RLXSystemHookGetJailbreakRoot getJailbreakRoot = (RLXSystemHookGetJailbreakRoot)dlsym(systemHook, "get_jbroot");
    const char *rootPath = getJailbreakRoot ? getJailbreakRoot() : NULL;
    BOOL checkedIn = rootPath && rootPath[0] != '\0';
    dlclose(systemHook);
    if (!checkedIn) {
        return NO;
    }

    uint32_t csflags = 0;
    return csops(getpid(), CS_OPS_STATUS, &csflags, sizeof(csflags)) == 0 && (csflags & CS_PLATFORM_BINARY) != 0;
}

static NSString *_Nullable rlx_normalized_basebin_version(NSString *_Nullable version) {
    version = [version stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    return version.length > 0 ? version : nil;
}

static NSString *_Nullable rlx_installed_basebin_version(void) {
    NSString *path = JBROOT_PATH(@"/basebin/.version");
    if (!path)
        return nil;
    NSString *version = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    return rlx_normalized_basebin_version(version);
}

static NSString *_Nullable rlx_installed_idownload_label(NSString *_Nullable *_Nullable daemonPathOut) {
    NSString *path = JBROOT_PATH(RLXIDownloadDaemonPath);
    NSDictionary *daemon = path ? [NSDictionary dictionaryWithContentsOfFile:path] : nil;
    NSString *label = [daemon[@"Label"] isKindOfClass:NSString.class] ? daemon[@"Label"] : nil;
    if (label.length == 0) {
        return nil;
    }
    if (daemonPathOut) {
        *daemonPathOut = path;
    }
    return label;
}

static void rlx_log_idownload_state(NSString *operation, NSString *_Nullable label, int status) {
    NSString *message = [NSString
        stringWithFormat:@"operation=%@ label=%@ status=%s", operation, label ?: @"(missing)", jbstatus_string(status)];
    rlx_post_jailbreak_log(status == 0 ? RLX_POST_JAILBREAK_LOG_INFO : RLX_POST_JAILBREAK_LOG_WARNING,
                           "RLXPostJailbreakIDownload",
                           message.UTF8String);
}

static NSString *_Nullable rlx_bundled_basebin_version(NSBundle *resourceBundle, int *statusOut) {
    NSString *archivePath = [resourceBundle pathForResource:@"basebin" ofType:@"tar"];
    if (!archivePath) {
        *statusOut = ENOENT;
        return nil;
    }

    char buffer[64];
    size_t size = 0;
    int status = libarchive_read_entry(archivePath.fileSystemRepresentation,
                                       "basebin/.version",
                                       buffer,
                                       sizeof(buffer) - 1,
                                       &size);
    *statusOut = status;
    if (status != 0)
        return nil;

    buffer[size] = '\0';
    NSString *version = [[NSString alloc] initWithBytes:buffer length:size encoding:NSUTF8StringEncoding];
    return rlx_normalized_basebin_version(version);
}

static NSError *_Nullable rlx_execute_post_jailbreak_action(
    RLXPostJailbreakAction action,
    NSBundle *resourceBundle,
    NSDictionary<RLXPostJailbreakActionArgumentKey, NSString *> *_Nullable arguments) {
    NSString *failurePhase = nil;
    int status = 0;

    switch (action) {
        case RLXPostJailbreakActionRestartSpringBoard:
            status = RLXPostJailbreakRestartSpringBoard(&failurePhase);
            break;
        case RLXPostJailbreakActionRestartUserspace:
            return RLXPostJailbreakRestartUserspace(resourceBundle,
                                                    arguments[RLXPostJailbreakActionArgumentBootLogoDarkAppearanceKey]
                                                        .boolValue);
        case RLXPostJailbreakActionRefreshJailbreakApps:
            status = RLXPostJailbreakRefreshApps(&failurePhase);
            break;
        case RLXPostJailbreakActionResetMobilePassword:
            status = RLXPostJailbreakResetMobilePassword(resourceBundle, &failurePhase);
            break;
        case RLXPostJailbreakActionRemoveJailbreak:
            return RLXPostJailbreakRemove(resourceBundle, &failurePhase);
        case RLXPostJailbreakActionRestartDevice:
            status = RLXPostJailbreakRestartDevice(&failurePhase);
            break;
        case RLXPostJailbreakActionUpdateBaseBin:
            status = RLXPostJailbreakUpdateBaseBin(resourceBundle, &failurePhase);
            break;
    }

    return status == 0
        ? nil
        : RLXPostJailbreakActionExecutionError(action, resourceBundle, failurePhase ?: @"unknown", status, nil);
}

@implementation RLXPostJailbreakController

- (instancetype)initWithResourceBundle:(NSBundle *)resourceBundle {
    self = [super init];
    if (self) {
        _resourceBundle = resourceBundle;
    }
    return self;
}

- (BOOL)isAvailable {
    int checkinStatus = jbclient_process_checkin(NULL, NULL, NULL, NULL, NULL);
    BOOL rootHideJailbroken = jbclient_roothide_jailbroken();

    uint32_t csflags = 0;
    errno = 0;
    int csopsStatus = csops(getpid(), CS_OPS_STATUS, &csflags, sizeof(csflags));
    int csopsError = csopsStatus == 0 ? 0 : (errno ?: EACCES);
    BOOL isPlatform = csopsStatus == 0 && (csflags & CS_PLATFORM_BINARY) != 0;
    BOOL available = rootHideJailbroken && isPlatform;

    NSString *message = [NSString
        stringWithFormat:@"checkin=%d roothide=%d csops=%d csflags=0x%x platform=%d " "available=%d csops_errno=%d",
                         checkinStatus,
                         rootHideJailbroken,
                         csopsStatus,
                         csflags,
                         isPlatform,
                         available,
                         csopsError];
    rlx_post_jailbreak_log(RLX_POST_JAILBREAK_LOG_INFO, "RLXPostJailbreakRuntime", message.UTF8String);
    return available;
}

- (BOOL)hasActiveRootHideRuntime {
    return rlx_process_has_active_roothide_runtime();
}

- (BOOL)installedBaseBinMatchesBundledVersion {
    NSString *failurePhase = nil;
    int rootStatus = RLXPostJailbreakLoadRoot(&failurePhase);
    NSString *installedVersion = rootStatus == 0 ? rlx_installed_basebin_version() : nil;
    int archiveStatus = 0;
    NSString *bundledVersion = rlx_bundled_basebin_version(self.resourceBundle, &archiveStatus);
    BOOL matches = installedVersion && bundledVersion && [installedVersion isEqualToString:bundledVersion];

    NSString *message = [NSString
        stringWithFormat:@"installed=%@ bundled=%@ matches=%d root_status=%s archive_status=%d",
                         installedVersion ?: @"(missing)",
                         bundledVersion ?: @"(missing)",
                         matches,
                         jbstatus_string(rootStatus),
                         archiveStatus];
    rlx_post_jailbreak_log(matches ? RLX_POST_JAILBREAK_LOG_INFO : RLX_POST_JAILBREAK_LOG_WARNING,
                           "RLXPostJailbreakBaseBin",
                           message.UTF8String);
    return matches;
}

- (BOOL)tweakInjectionEnabled {
    NSString *failurePhase = nil;
    if (RLXPostJailbreakLoadRoot(&failurePhase) != 0) {
        return NO;
    }
    return ![NSFileManager.defaultManager fileExistsAtPath:JBROOT_PATH(@"/basebin/.safe_mode")];
}

- (void)setTweakInjectionEnabled:(BOOL)enabled {
    NSString *failurePhase = nil;
    if (RLXPostJailbreakLoadRoot(&failurePhase) != 0) {
        return;
    }

    NSString *safeModePath = JBROOT_PATH(@"/basebin/.safe_mode");
    if (!safeModePath) {
        return;
    }
    (void)RLXPostJailbreakRunAsEffectiveRoot(
        ^int {
            return RLXPostJailbreakRunUnsandboxed(
                ^int {
                    if (enabled) {
                        [NSFileManager.defaultManager removeItemAtPath:safeModePath error:nil];
                    } else {
                        [[NSData data] writeToFile:safeModePath atomically:YES];
                    }
                    setBasebinDependency(enabled);
                    return 0;
                },
                NULL);
        },
        NULL);
}

- (BOOL)appJITEnabled {
    return jbclient_jbsettings_get_bool("markAppsAsDebugged");
}

- (void)setAppJITEnabled:(BOOL)enabled {
    (void)jbclient_platform_jbsettings_set_bool("markAppsAsDebugged", enabled);
}

- (BOOL)iDownloadEnabled {
    NSString *failurePhase = nil;
    if (RLXPostJailbreakLoadRoot(&failurePhase) != 0) {
        return NO;
    }

    __block BOOL enabled = NO;
    __block NSString *label = nil;
    int status = RLXPostJailbreakRunAsEffectiveRoot(
        ^int {
            return RLXPostJailbreakRunUnsandboxed(
                ^int {
                    label = rlx_installed_idownload_label(NULL);
                    if (!label) {
                        return ENOENT;
                    }
                    NSDictionary *disabledServices = [NSDictionary
                        dictionaryWithContentsOfFile:@"/var/db/com.apple.xpc.launchd/disabled.plist"];
                    NSNumber *disabled = disabledServices[label];
                    enabled = disabled != nil && !disabled.boolValue;
                    return 0;
                },
                NULL);
        },
        &failurePhase);
    rlx_log_idownload_state(@"read", label, status);
    return status == 0 && enabled;
}

- (void)setIDownloadEnabled:(BOOL)enabled {
    NSString *failurePhase = nil;
    if (RLXPostJailbreakLoadRoot(&failurePhase) != 0) {
        return;
    }

    __block NSString *label = nil;
    int status = RLXPostJailbreakRunAsEffectiveRoot(
        ^int {
            return RLXPostJailbreakRunUnsandboxed(
                ^int {
                    NSString *daemonPath = nil;
                    label = rlx_installed_idownload_label(&daemonPath);
                    const char *launchctlPath = JBROOT_PATH("/usr/bin/launchctl");
                    if (!label || !daemonPath || !launchctlPath) {
                        return ENOENT;
                    }
                    NSString *serviceTarget = [@"system/" stringByAppendingString:label];

                    if (enabled) {
                        int enableStatus = exec_cmd_trusted(launchctlPath, "enable", serviceTarget.UTF8String, NULL);
                        return enableStatus == 0
                            ? exec_cmd(launchctlPath, "load", daemonPath.fileSystemRepresentation, NULL)
                            : enableStatus;
                    }

                    int unloadStatus = exec_cmd(launchctlPath, "unload", daemonPath.fileSystemRepresentation, NULL);
                    int disableStatus = exec_cmd_trusted(launchctlPath, "disable", serviceTarget.UTF8String, NULL);
                    return unloadStatus != 0 ? unloadStatus : disableStatus;
                },
                NULL);
        },
        &failurePhase);
    rlx_log_idownload_state(enabled ? @"enable_load" : @"unload_disable", label, status);
}

- (void)performAction:(RLXPostJailbreakAction)action
        outputHandler:(RLXPostJailbreakOutputHandler)outputHandler
           completion:(RLXPostJailbreakCompletionHandler)completion {
    [self performAction:action arguments:nil outputHandler:outputHandler completion:completion];
}

- (void)performAction:(RLXPostJailbreakAction)action
            arguments:(NSDictionary<RLXPostJailbreakActionArgumentKey, NSString *> *)arguments
        outputHandler:(RLXPostJailbreakOutputHandler)outputHandler
           completion:(RLXPostJailbreakCompletionHandler)completion {
    if (!RLXPostJailbreakActionName(action)) {
        NSError *error = RLXPostJailbreakInvalidActionError(self.resourceBundle);
        RLXPostJailbreakLogActionResult(action, error);
        RLXPostJailbreakCompleteAction(error, completion);
        return;
    }

    dispatch_async(RLXPostJailbreakActionQueue(), ^{
        @autoreleasepool {
            NSError *error = nil;
            if (![self isAvailable]) {
                error = RLXPostJailbreakUnavailableActionError(
                    action,
                    self.resourceBundle,
                    @"The App is not running inside an active RootHide jailbreak.");
            } else {
                NSString *failurePhase = nil;
                int rootStatus = RLXPostJailbreakLoadRoot(&failurePhase);
                if (rootStatus != 0) {
                    error = RLXPostJailbreakActionExecutionError(action,
                                                                 self.resourceBundle,
                                                                 failurePhase ?: @"jailbreak_root",
                                                                 rootStatus,
                                                                 nil);
                } else {
                    RLXPostJailbreakPublishActionOutput(RLXPostJailbreakActionLocalizedName(action,
                                                                                            self.resourceBundle),
                                                        outputHandler);
                    error = rlx_execute_post_jailbreak_action(action, self.resourceBundle, arguments);
                }
            }
            RLXPostJailbreakLogActionResult(action, error);
            RLXPostJailbreakCompleteAction(error, completion);
        }
    });
}

@end
