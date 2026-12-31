//
//  RLXPackageDatabase.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXPackageDatabase.h"
#import "RLXBootstrapFinalizationError.h"
#import "RLXDebianVersion.h"

#import "Engine/RLXEngineError.h"

#include <errno.h>

@implementation RLXPackageDatabase

+ (nullable NSError *)recordFirmwareVersionInRoot:(NSString *)root {
    NSDictionary *system = [NSDictionary
        dictionaryWithContentsOfFile:@"/System/Library/CoreServices/SystemVersion.plist"];
    NSString *version = system[@"ProductVersion"];
    NSString *path = [root stringByAppendingPathComponent:@"/Library/dpkg/status"];
    NSError *underlying = nil;
    NSString *status = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:&underlying];
    if (!version || !status) {
        int code = version ? rlx_status_for_error(underlying) : ENOENT;
        return rlx_finalization_error(@"read_firmware_version", code, path, underlying);
    }

    NSMutableString *updated = [NSMutableString string];
    for (NSString *record in [status componentsSeparatedByString:@"\n\n"]) {
        NSString *text = [record stringByTrimmingCharactersInSet:NSCharacterSet.newlineCharacterSet];
        if ([text hasPrefix:@"Package: firmware\n"]) {
            if ([[text componentsSeparatedByString:@"\n"]
                    containsObject:[@"Version: " stringByAppendingString:version]]) {
                return nil;
            }
        } else if (text.length > 0) {
            [updated appendFormat:@"%@\n\n", text];
        }
    }
    [updated appendString:[@[
                 @"Package: firmware",
                 @"Essential: yes",
                 @"Status: install ok installed",
                 @"Priority: required",
                 @"Section: System",
                 @"Architecture: all",
                 [@"Version: " stringByAppendingString:version],
                 @"Description: iOS itself",
                 @"\n",
             ] componentsJoinedByString:@"\n"]];
    if (![updated writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&underlying]) {
        return rlx_finalization_error(@"record_firmware_version", rlx_status_for_error(underlying), path, underlying);
    }
    return nil;
}

+ (BOOL)shouldInstallPackage:(NSString *)identifier bundledVersion:(NSString *)bundledVersion inRoot:(NSString *)root {
    NSString *statusPath = [root stringByAppendingPathComponent:@"/var/lib/dpkg/status"];
    NSString *status = [NSString stringWithContentsOfFile:statusPath encoding:NSUTF8StringEncoding error:nil];
    NSString *packageHeader = [NSString stringWithFormat:@"Package: %@\n", identifier];
    for (NSString *packageInfo in [status componentsSeparatedByString:@"\n\n"]) {
        if (![packageInfo hasPrefix:packageHeader]) {
            continue;
        }
        NSString *installedVersion = nil;
        BOOL isInstalled = NO;
        for (NSString *line in [packageInfo componentsSeparatedByString:@"\n"]) {
            if ([line hasPrefix:@"Version: "]) {
                installedVersion = [line substringFromIndex:9];
            } else if ([line hasPrefix:@"Status: "]) {
                isInstalled = [line hasSuffix:@" ok installed"];
            }
        }
        if (!isInstalled || !installedVersion) {
            return YES;
        }
        int comparison = 0;
        return !rlx_compare_debian_versions(installedVersion.UTF8String, bundledVersion.UTF8String, &comparison)
            || comparison < 0;
    }
    return YES;
}

@end
