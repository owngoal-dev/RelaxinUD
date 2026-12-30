//
//  RLXTargetConfirmationTask.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXTargetConfirmationTask.h"

#import "Diagnostic/RLXEngineDiagnostic.h"
#import "Engine/RLXEngine.h"
#import "Engine/RLXEngineError.h"
#import "Engine/RLXEngineRunContext.h"
#import "Log/RLXEngineLog.h"

#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>

@interface RLXTargetConfirmationTask ()

- (nullable NSString *)stringForSysctlName:(const char *)name;
- (NSString *)currentOSVersion;
- (NSDictionary<RLXEngineManifestKey, NSString *> *)currentTarget;
- (nullable NSDictionary<RLXEngineManifestKey, NSString *> *)
    confirmedTargetForManifest:(NSDictionary<RLXEngineManifestKey, NSString *> *)manifest
                         error:(NSError *_Nullable *_Nullable)error;

@end

@implementation RLXTargetConfirmationTask

- (instancetype)initWithContext:(RLXEngineRunContext *)context {
    return [super initWithStage:RLXEngineStageTargetConfirmation context:context];
}

- (nullable NSError *)execute {
    NSError *error = nil;
    NSDictionary<RLXEngineManifestKey, NSString *> *target = [self confirmedTargetForManifest:self.context.manifest
                                                                                        error:&error];
    if (!target) {
        return error;
    }

    self.context.confirmedTarget = target;
    NSString *message = [NSString stringWithFormat:@"target confirmed device=%@ cpu_family=%@ ios=%@ build=%@",
                                                   target[RLXEngineManifestTargetDeviceIdentifierKey],
                                                   target[RLXEngineManifestTargetCPUFamilyKey],
                                                   target[RLXEngineManifestTargetOSVersionKey],
                                                   target[RLXEngineManifestTargetOSBuildKey]];
    rlx_engine_log(RLX_ENGINE_LOG_INFO, "RLXEngine", message.UTF8String);
    return nil;
}

- (nullable NSString *)stringForSysctlName:(const char *)name {
    size_t size = 0;
    if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size == 0) {
        return nil;
    }

    char *buffer = calloc(size, sizeof(char));
    if (!buffer) {
        return nil;
    }
    if (sysctlbyname(name, buffer, &size, NULL, 0) != 0) {
        free(buffer);
        return nil;
    }

    NSString *value = [[NSString alloc] initWithBytes:buffer length:strnlen(buffer, size)
                                             encoding:NSUTF8StringEncoding];
    free(buffer);
    return value;
}

- (NSString *)currentOSVersion {
    NSString *version = [self stringForSysctlName:"kern.osproductversion"];
    if (version.length > 0) {
        return version;
    }

    NSOperatingSystemVersion components = NSProcessInfo.processInfo.operatingSystemVersion;
    if (components.patchVersion > 0) {
        return [NSString stringWithFormat:@"%ld.%ld.%ld",
                                          (long)components.majorVersion,
                                          (long)components.minorVersion,
                                          (long)components.patchVersion];
    }
    return [NSString stringWithFormat:@"%ld.%ld", (long)components.majorVersion, (long)components.minorVersion];
}

- (NSDictionary<RLXEngineManifestKey, NSString *> *)currentTarget {
    struct utsname systemInfo = {0};
    uname(&systemInfo);

    uint32_t cpuFamily = 0;
    size_t cpuFamilySize = sizeof(cpuFamily);
    BOOL hasCPUFamily = sysctlbyname("hw.cpufamily", &cpuFamily, &cpuFamilySize, NULL, 0) == 0
        && cpuFamilySize == sizeof(cpuFamily);

    return @{
        RLXEngineManifestTargetDeviceIdentifierKey : [NSString stringWithUTF8String:systemInfo.machine] ?: @"",
        RLXEngineManifestTargetCPUFamilyKey : hasCPUFamily ? [NSString stringWithFormat:@"0x%08X", cpuFamily] : @"",
        RLXEngineManifestTargetOSVersionKey : [self currentOSVersion],
        RLXEngineManifestTargetOSBuildKey : [self stringForSysctlName:"kern.osversion"] ?: @"",
    };
}

- (nullable NSDictionary<RLXEngineManifestKey, NSString *> *)
    confirmedTargetForManifest:(NSDictionary<RLXEngineManifestKey, NSString *> *)manifest
                         error:(NSError *_Nullable *_Nullable)error {
    NSArray<RLXEngineManifestKey> *requiredKeys = @[
        RLXEngineManifestTargetDeviceIdentifierKey,
        RLXEngineManifestTargetCPUFamilyKey,
        RLXEngineManifestTargetOSVersionKey,
        RLXEngineManifestTargetOSBuildKey,
    ];
    NSDictionary<RLXEngineManifestKey, NSString *> *observed = [self currentTarget];
    NSMutableArray<NSString *> *problems = [NSMutableArray array];

    for (RLXEngineManifestKey key in requiredKeys) {
        NSString *expectedValue = manifest[key];
        NSString *observedValue = observed[key];
        if (![expectedValue isKindOfClass:NSString.class] || expectedValue.length == 0) {
            [problems addObject:[NSString stringWithFormat:@"%@ is missing", key]];
        } else if (![expectedValue isEqualToString:observedValue]) {
            [problems
                addObject:[NSString stringWithFormat:@"%@ expected=%@ observed=%@", key, expectedValue, observedValue]];
        }
    }

    if (problems.count == 0) {
        return observed;
    }

    if (error) {
        RLXEngineDiagnostic *diagnostic = [RLXEngineDiagnostic diagnosticWithStage:@"confirm_target"];
        [diagnostic appendKey:@"device" value:observed[RLXEngineManifestTargetDeviceIdentifierKey]];
        [diagnostic appendKey:@"cpu_family" value:observed[RLXEngineManifestTargetCPUFamilyKey]];
        [diagnostic appendKey:@"ios" value:observed[RLXEngineManifestTargetOSVersionKey]];
        [diagnostic appendKey:@"build" value:observed[RLXEngineManifestTargetOSBuildKey]];
        [diagnostic appendKey:@"problems" value:[problems componentsJoinedByString:@"; "]];

        *error = [RLXEngineError
                 errorWithCode:RLXEngineErrorCodeInvalidTarget
                   description:@"The runtime target could not be confirmed."
                 failureReason:[problems componentsJoinedByString:@"; "]
            recoverySuggestion:@"Verify the device, CPU family, iOS version, and build before trying again."
                    diagnostic:diagnostic];
    }
    return nil;
}

@end
