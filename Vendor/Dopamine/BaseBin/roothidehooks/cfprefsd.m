#include "common.h"

#import <Foundation/Foundation.h>
#include <roothide.h>
#import <substrate.h>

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

void cfprefsd_init(void) {
    MSImageRef coreFoundationImage = MSGetImageByName(
        "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation");

    void *cfPrefsGetPathForTripletPointer = MSFindSymbol(coreFoundationImage, "__CFPrefsGetPathForTriplet");
    if (cfPrefsGetPathForTripletPointer) {
        MSHookFunction(cfPrefsGetPathForTripletPointer,
                       (void *)&new_CFPrefsGetPathForTriplet,
                       (void **)&orig_CFPrefsGetPathForTriplet);
    }

    RHLogDebug(@"cfprefsd hooks initialized");
}
