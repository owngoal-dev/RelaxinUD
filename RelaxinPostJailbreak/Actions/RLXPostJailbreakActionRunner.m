//
//  RLXPostJailbreakActionRunner.m
//  RelaxinPostJailbreak
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXPostJailbreakActionRunner.h"

#import "Log/RLXPostJailbreakLog.h"

#include <errno.h>

#include <libjailbreak/status.h>

NSString *const RLXPostJailbreakPasswordToolsPhase = @"password_tools";

NSString *_Nullable RLXPostJailbreakActionName(RLXPostJailbreakAction action) {
    switch (action) {
        case RLXPostJailbreakActionRestartSpringBoard:
            return @"Restart SpringBoard";
        case RLXPostJailbreakActionRestartUserspace:
            return @"Restart Userspace";
        case RLXPostJailbreakActionRefreshJailbreakApps:
            return @"Refresh Jailbreak Apps";
        case RLXPostJailbreakActionResetMobilePassword:
            return @"Reset Mobile Password";
        case RLXPostJailbreakActionRemoveJailbreak:
            return @"Remove Jailbreak";
        case RLXPostJailbreakActionRestartDevice:
            return @"Restart Device";
        case RLXPostJailbreakActionUpdateBaseBin:
            return @"Update BaseBin";
    }
    return nil;
}

NSString *_Nullable RLXPostJailbreakActionLocalizedName(RLXPostJailbreakAction action, NSBundle *resourceBundle) {
    NSString *name = RLXPostJailbreakActionName(action);
    return name ? [resourceBundle localizedStringForKey:name value:name table:nil] : nil;
}

static NSString *_Nullable RLXPostJailbreakActionIdentifier(RLXPostJailbreakAction action) {
    switch (action) {
        case RLXPostJailbreakActionRestartSpringBoard:
            return @"restart_springboard";
        case RLXPostJailbreakActionRestartUserspace:
            return @"restart_userspace";
        case RLXPostJailbreakActionRefreshJailbreakApps:
            return @"refresh_jailbreak_apps";
        case RLXPostJailbreakActionResetMobilePassword:
            return @"reset_mobile_password";
        case RLXPostJailbreakActionRemoveJailbreak:
            return @"remove_jailbreak";
        case RLXPostJailbreakActionRestartDevice:
            return @"restart_device";
        case RLXPostJailbreakActionUpdateBaseBin:
            return @"update_basebin";
    }
    return nil;
}

static NSString *rlx_post_jailbreak_localized_message(NSString *key, NSBundle *resourceBundle) {
    return [resourceBundle localizedStringForKey:key value:key table:nil];
}

static NSString *rlx_post_jailbreak_failure_message_key(RLXPostJailbreakAction action, NSString *phase) {
    if ([phase isEqualToString:RLXPostJailbreakPasswordToolsPhase]) {
        return @"To set a password, first install base, dash, sed, system-cmds and uikittools in Irisin.";
    }
    switch (action) {
        case RLXPostJailbreakActionRestartSpringBoard:
            return @"Restart SpringBoard failed.";
        case RLXPostJailbreakActionRestartUserspace:
            return @"Restart Userspace failed.";
        case RLXPostJailbreakActionRefreshJailbreakApps:
            return @"Refresh Jailbreak Apps failed.";
        case RLXPostJailbreakActionResetMobilePassword:
            return @"Reset Mobile Password failed.";
        case RLXPostJailbreakActionRemoveJailbreak:
            return @"Remove Jailbreak failed.";
        case RLXPostJailbreakActionRestartDevice:
            return @"Restart Device failed.";
        case RLXPostJailbreakActionUpdateBaseBin:
            return @"Update BaseBin failed.";
    }
    return @"The requested post-jailbreak action failed.";
}

static NSString *rlx_post_jailbreak_diagnostic(RLXPostJailbreakAction action, NSString *phase, int status) {
    NSString *identifier = RLXPostJailbreakActionIdentifier(action) ?: @"unknown";
    return [NSString stringWithFormat:@"action=%@\nphase=%@\nstatus=%s", identifier, phase, jbstatus_string(status)];
}

NSError *RLXPostJailbreakInvalidActionError(NSBundle *resourceBundle) {
    return [NSError errorWithDomain:RLXPostJailbreakErrorDomain code:EINVAL userInfo:@{
        NSLocalizedDescriptionKey :
            rlx_post_jailbreak_localized_message(@"The requested post-jailbreak action is invalid.", resourceBundle),
        RLXPostJailbreakDiagnosticKey :
            [NSString stringWithFormat:@"action=unknown\nphase=action_validation\nstatus=%s", jbstatus_string(EINVAL)],
    }];
}

NSError *RLXPostJailbreakUnavailableActionError(RLXPostJailbreakAction action,
                                                NSBundle *resourceBundle,
                                                NSString *reason) {
    return [NSError errorWithDomain:RLXPostJailbreakErrorDomain code:ENXIO userInfo:@{
        NSLocalizedDescriptionKey :
            rlx_post_jailbreak_localized_message(@"The requested post-jailbreak action is unavailable.",
                                                 resourceBundle),
        NSLocalizedFailureReasonErrorKey : reason,
        NSLocalizedRecoverySuggestionErrorKey :
            rlx_post_jailbreak_localized_message(@"Activate the RootHide jailbreak runtime and try again.",
                                                 resourceBundle),
        RLXPostJailbreakDiagnosticKey : rlx_post_jailbreak_diagnostic(action, @"runtime_preflight", ENXIO),
    }];
}

NSError *RLXPostJailbreakActionExecutionError(RLXPostJailbreakAction action,
                                              NSBundle *resourceBundle,
                                              NSString *phase,
                                              int status) {
    return [NSError errorWithDomain:RLXPostJailbreakErrorDomain code:jbstatus_errno(status) userInfo:@{
        NSLocalizedDescriptionKey :
            rlx_post_jailbreak_localized_message(rlx_post_jailbreak_failure_message_key(action, phase), resourceBundle),
        NSLocalizedFailureReasonErrorKey :
            [NSString stringWithFormat:@"The operation failed during %@: %s.", phase, jbstatus_string(status)],
        NSLocalizedRecoverySuggestionErrorKey :
            rlx_post_jailbreak_localized_message(@"Verify the jailbreak runtime is active, then try again.",
                                                 resourceBundle),
        RLXPostJailbreakDiagnosticKey : rlx_post_jailbreak_diagnostic(action, phase, status),
    }];
}

void RLXPostJailbreakCompleteAction(NSError *_Nullable error, RLXPostJailbreakCompletionHandler completion) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (completion) {
            completion(error);
        }
    });
}

void RLXPostJailbreakLogActionResult(RLXPostJailbreakAction action, NSError *_Nullable error) {
    NSString *identifier = RLXPostJailbreakActionIdentifier(action) ?: @"unknown";
    if (error) {
        NSString *diagnostic = error.userInfo[RLXPostJailbreakDiagnosticKey] ?: @"";
        NSString *message = [NSString stringWithFormat:@"action=%@ failed error=%@%@%@",
                                                       identifier,
                                                       error.localizedDescription,
                                                       diagnostic.length ? @"\n" : @"",
                                                       diagnostic];
        rlx_post_jailbreak_log(RLX_POST_JAILBREAK_LOG_ERROR, "RLXPostJailbreakAction", message.UTF8String);
        return;
    }

    NSString *message = [NSString stringWithFormat:@"action=%@ dispatched", identifier];
    rlx_post_jailbreak_log(RLX_POST_JAILBREAK_LOG_INFO, "RLXPostJailbreakAction", message.UTF8String);
}

void RLXPostJailbreakPublishActionOutput(NSString *message, RLXPostJailbreakOutputHandler outputHandler) {
    if (!outputHandler) {
        return;
    }
    if (NSThread.isMainThread) {
        outputHandler(message);
        return;
    }
    dispatch_sync(dispatch_get_main_queue(), ^{
        outputHandler(message);
    });
}
