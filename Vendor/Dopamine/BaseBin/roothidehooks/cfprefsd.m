#include "common.h"

#import <Foundation/Foundation.h>
#include <roothide.h>
#import <substrate.h>

// The iOS 27.0 SDK marks xpc_connection_get_pid() unavailable on iOS,
// but the symbol still exists at runtime. Alias it under a different C name
// to bypass the SDK availability check.
pid_t xpc_connection_get_pid_alias(xpc_connection_t connection) __asm("_xpc_connection_get_pid");
#define xpc_connection_get_pid xpc_connection_get_pid_alias

#define PROC_PIDPATHINFO_MAXSIZE        (4*MAXPATHLEN)

pid_t __thread gCurrentClientPID = 0;

BOOL preference_plist_needs_redirection(NSString *plistPath) {
    static NSRegularExpression *preferencePathRegex;
    static NSSet *additionalSystemPlistNames;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        preferencePathRegex = [NSRegularExpression
            regularExpressionWithPattern:@"^(/private)?/var/(\\w+)/Library/Preferences/"
                                 options:0
                                   error:nil];
        additionalSystemPlistNames = [NSSet setWithArray:@[
            @".GlobalPreferences.plist",
            @".GlobalPreferences_m.plist",
            @"bluetoothaudiod.plist",
            @"NetworkInterfaces.plist",
            @"OSThermalStatus.plist",
            @"preferences.plist",
            @"osanalyticshelper.plist",
            @"UserEventAgent.plist",
            @"wifid.plist",
            @"dprivacyd.plist",
            @"silhouette.plist",
            @"nfcd.plist",
            @"kNPProgressTrackerDomain.plist",
            @"siriknowledged.plist",
            @"UITextInputContextIdentifiers.plist",
            @"mobile_storage_proxy.plist",
            @"splashboardd.plist",
            @"mobile_installation_proxy.plist",
            @"languageassetd.plist",
            @"ptpcamerad.plist",
            @"com.google.gmp.measurement.monitor.plist",
            @"com.google.gmp.measurement.plist",
            @"ReportSystemMemory.plist",
            @"TokenBucketRateLimiter.plist",
            @"PerfPowerServices.plist",
        ]];
    });
    NSTextCheckingResult *pathMatch = [preferencePathRegex firstMatchInString:plistPath options:0
                                                                        range:NSMakeRange(0, plistPath.length)];
    if (!pathMatch)
        return NO;

    NSString *plistName = plistPath.lastPathComponent;

    NSString *identifier = [plistName hasSuffix:@".plist"] ? plistName.stringByDeletingPathExtension : plistName;
    if (is_apple_internal_identifier(identifier.UTF8String))
        return YES;

    if ([plistName hasPrefix:@"com.apple."] || [plistName hasPrefix:@"group.com.apple."] ||
        [plistName hasPrefix:@"systemgroup.com.apple."])
        return NO;

    return ![additionalSystemPlistNames containsObject:plistName];
}

BOOL (*orig_CFPrefsGetPathForTriplet)(CFStringRef, CFStringRef, BOOL, CFStringRef, UInt8 *);

BOOL new_CFPrefsGetPathForTriplet(CFStringRef identifier,
                                  CFStringRef user,
                                  BOOL byHost,
                                  CFStringRef container,
                                  UInt8 *buffer) {
    BOOL originalResult = orig_CFPrefsGetPathForTriplet(identifier, user, byHost, container, buffer);

    if (originalResult && buffer) {
        NSString *originalPath = [NSString stringWithUTF8String:(char *)buffer];
        BOOL needsRedirection = preference_plist_needs_redirection(originalPath);

        if (needsRedirection) {
            if (gCurrentClientPID > 0 && jbclient_blacklist_check_pid(gCurrentClientPID) == true) {
                needsRedirection = NO;
            }
        }

        if (needsRedirection) {
            const char *redirectedPath = jbroot(originalPath.UTF8String);
            // The buffer size is 1024 in CFXPreferences_fileProtectionClassForIdentifier_user_host_container___block_invoke.
            if (strlen(redirectedPath) < 1024) {
                strcpy((char *)buffer, redirectedPath);
            } else {
                return NO;
            }
        }
    }

    return originalResult;
}

void *(*orig__CFPrefsDaemon_handleMessage_fromPeer_replyHandler__)(id self,
                                                                   xpc_object_t message,
                                                                   xpc_connection_t connection,
                                                                   void *replyHandler);
void *(*LEGACY_orig__CFPrefsDaemon_handleMessage_fromPeer_replyHandler__)(id self,
                                                                          SEL selector,
                                                                          xpc_object_t message,
                                                                          xpc_connection_t connection,
                                                                          void *replyHandler);

void *DISPATCH_orig__CFPrefsDaemon_handleMessage_fromPeer_replyHandler__(id self,
                                                                         xpc_object_t message,
                                                                         xpc_connection_t connection,
                                                                         void *replyHandler) {
    if (@available(iOS 17.0, tvOS 17.0, visionOS 1.0, *)) {
        return orig__CFPrefsDaemon_handleMessage_fromPeer_replyHandler__(self, message, connection, replyHandler);
    } else {
        return LEGACY_orig__CFPrefsDaemon_handleMessage_fromPeer_replyHandler__(self,
                                                                                nil,
                                                                                message,
                                                                                connection,
                                                                                replyHandler);
    }
}

void *new__CFPrefsDaemon_handleMessage_fromPeer_replyHandler__(id self,
                                                               xpc_object_t message,
                                                               xpc_connection_t connection,
                                                               void *replyHandler) {
    pid_t clientPID = xpc_connection_get_pid(connection);

    gCurrentClientPID = clientPID;

    return DISPATCH_orig__CFPrefsDaemon_handleMessage_fromPeer_replyHandler__(self, message, connection, replyHandler);
}

void *LEGACY_new__CFPrefsDaemon_handleMessage_fromPeer_replyHandler__(id self,
                                                                      SEL selector,
                                                                      xpc_object_t message,
                                                                      xpc_connection_t connection,
                                                                      void *replyHandler) {
    return new__CFPrefsDaemon_handleMessage_fromPeer_replyHandler__(self, message, connection, replyHandler);
}

void cfprefsd_init(void) {
    MSImageRef coreFoundationImage = MSGetImageByName(
        "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation");

    void *cfPrefsGetPathForTripletPointer = MSFindSymbol(coreFoundationImage, "__CFPrefsGetPathForTriplet");
    if (cfPrefsGetPathForTripletPointer) {
        MSHookFunction(cfPrefsGetPathForTripletPointer,
                       (void *)&new_CFPrefsGetPathForTriplet,
                       (void **)&orig_CFPrefsGetPathForTriplet);
    }

    // clang-format off
    void *cfPrefsDaemonHandleMessagePointer =
        MSFindSymbol(coreFoundationImage, "-[CFPrefsDaemon handleMessage:fromPeer:replyHandler:]");
    // clang-format on
    if (cfPrefsDaemonHandleMessagePointer) {
        if (@available(iOS 17.0, tvOS 17.0, visionOS 1.0, *)) {
            MSHookFunction(cfPrefsDaemonHandleMessagePointer,
                           (void *)new__CFPrefsDaemon_handleMessage_fromPeer_replyHandler__,
                           (void **)&orig__CFPrefsDaemon_handleMessage_fromPeer_replyHandler__);
        } else {
            MSHookFunction(cfPrefsDaemonHandleMessagePointer,
                           (void *)LEGACY_new__CFPrefsDaemon_handleMessage_fromPeer_replyHandler__,
                           (void **)&LEGACY_orig__CFPrefsDaemon_handleMessage_fromPeer_replyHandler__);
        }
    }

    RHLogDebug(@"cfprefsd hooks initialized");
}
