//
//  RLXKernelCacheAcquisitionTask.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXKernelCacheAcquisitionTask.h"

#import <IOKit/IOKitLib.h>
#import <errno.h>
#import <stdio.h>

#import <libgrabkernel2/libgrabkernel2.h>

#import "Diagnostic/RLXEngineDiagnostic.h"
#import "Engine/RLXEngine.h"
#import "Engine/RLXEngineError.h"
#import "Engine/RLXEngineRunContext.h"
#import "KernelAccess/Analysis/RLXFirmwareImageFile.h"
#import "KernelAccess/Analysis/RLXKernelOffsetTable.h"
#import "Log/RLXEngineLog.h"
#import "RLXSysctl.h"

static NSString *const RLXKernelcacheName = @"kernelcache";

@interface RLXKernelCacheAcquisitionTask ()

- (nullable NSString *)systemKernelcachePath;
- (nullable NSString *)osNameForDeviceIdentifier:(NSString *)deviceIdentifier;
- (nullable NSString *)downloadedKernelcacheForTarget:(NSDictionary<RLXEngineManifestKey, NSString *> *)target
                                          offsetTable:(RLXKernelOffsetTable *)offsetTable
                                                error:(NSError *_Nullable *_Nullable)error;

@end

@implementation RLXKernelCacheAcquisitionTask

- (nullable NSError *)execute {
    NSDictionary<RLXEngineManifestKey, NSString *> *target = self.context.confirmedTarget;
    if (!target) {
        RLXEngineDiagnostic *diagnostic = [RLXEngineDiagnostic diagnosticWithStage:@"obtain_kernelcache"];
        [diagnostic appendKey:@"confirmed_target" boolValue:NO];
        return [RLXEngineError errorWithCode:RLXEngineErrorCodeInvalidAction
                                 description:@"The kernelcache task has no confirmed target."
                               failureReason:nil
                          recoverySuggestion:@"Run target confirmation before obtaining the kernelcache."
                                  diagnostic:diagnostic];
    }

    RLXRuntimeEnvironment *runtimeEnvironment = self.context.runtimeEnvironment;
    NSBundle *resourceBundle = runtimeEnvironment.resourceBundle;
    RLXKernelOffsetTable *offsetTable = [[RLXKernelOffsetTable alloc] initWithResourceBundle:resourceBundle];

    NSString *kernelcachePath = [self systemKernelcachePath];
    if (!kernelcachePath) {
        kernelcachePath = rlx_find_firmware_image(resourceBundle.bundlePath,
                                                  RLXKernelcacheName,
                                                  RLXKernelcacheName,
                                                  NULL);
    }
    if (!kernelcachePath) {
        kernelcachePath = rlx_find_firmware_image(runtimeEnvironment.dataDirectoryURL.path,
                                                  RLXKernelcacheName,
                                                  RLXKernelcacheName,
                                                  NULL);
    }

    /*
     * Prefer every usable kernelcache already on the device. Only after those
     * sources miss, use a shipped profile to avoid the otherwise necessary
     * network transfer. The profile contains the offsets that would have been
     * read from the kernelcache for exactly this device and build, so nothing
     * downstream needs the downloaded file itself.
     */
    if (!kernelcachePath) {
        NSString *deviceIdentifier = target[RLXEngineManifestTargetDeviceIdentifierKey];
        NSString *osBuild = target[RLXEngineManifestTargetOSBuildKey];
        RLXKernelOffsetProfile *profile = [offsetTable profileForDeviceIdentifier:deviceIdentifier osBuild:osBuild];
        if (profile) {
            self.context.kernelOffsetProfile = profile;
            NSString *message = [NSString
                stringWithFormat:@"kernelcache offsets from table device=%@ build=%@ xnu=%@ kernelcache=%@",
                                 profile.deviceIdentifier,
                                 profile.osBuild,
                                 profile.xnuBuild,
                                 profile.kernelcacheDigest];
            rlx_engine_log(RLX_ENGINE_LOG_INFO, "RLXEngine", message.UTF8String);
            return nil;
        }
    }

    NSError *error = nil;
    if (!kernelcachePath) {
        kernelcachePath = [self downloadedKernelcacheForTarget:target offsetTable:offsetTable error:&error];
    }
    if (!kernelcachePath) {
        return error;
    }

    self.context.kernelcachePath = kernelcachePath;
    NSString *message = [NSString stringWithFormat:@"kernelcache ready path=%@", kernelcachePath];
    rlx_engine_log(RLX_ENGINE_LOG_INFO, "RLXEngine", message.UTF8String);
    return nil;
}

- (nullable NSString *)systemKernelcachePath {
    io_registry_entry_t chosen = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/chosen");
    if (chosen != IO_OBJECT_NULL) {
        CFTypeRef value = IORegistryEntryCreateCFProperty(chosen, CFSTR("boot-manifest-hash"), kCFAllocatorDefault, 0);
        IOObjectRelease(chosen);

        NSData *hash = CFBridgingRelease(value);
        if ([hash isKindOfClass:NSData.class] && hash.length > 0) {
            NSMutableString *hashString = [NSMutableString stringWithCapacity:hash.length * 2];
            const uint8_t *bytes = hash.bytes;
            for (NSUInteger index = 0; index < hash.length; index++) {
                [hashString appendFormat:@"%02X", bytes[index]];
            }

            NSString *prebootPath = [NSString
                stringWithFormat:@"/private/preboot/%@/System/Library/Caches/" "com.apple.kernelcaches/kernelcache",
                                 hashString];
            if (rlx_firmware_image_status(prebootPath) == 0) {
                return prebootPath;
            }
        }
    }

    NSString *systemPath = @"/System/Library/Caches/com.apple.kernelcaches/kernelcache";
    return rlx_firmware_image_status(systemPath) == 0 ? systemPath : nil;
}

- (nullable NSString *)osNameForDeviceIdentifier:(NSString *)deviceIdentifier {
    if ([deviceIdentifier hasPrefix:@"iPhone"]) {
        return @"iOS";
    }
    if ([deviceIdentifier hasPrefix:@"iPad"]) {
        return @"iPadOS";
    }
    return nil;
}

- (nullable NSString *)downloadedKernelcacheForTarget:(NSDictionary<RLXEngineManifestKey, NSString *> *)target
                                          offsetTable:(RLXKernelOffsetTable *)offsetTable
                                                error:(NSError *_Nullable *_Nullable)error {
    NSError *directoryError = nil;
    NSURL *dataDirectoryURL = self.context.runtimeEnvironment.dataDirectoryURL;
    if (![NSFileManager.defaultManager createDirectoryAtURL:dataDirectoryURL withIntermediateDirectories:YES
                                                 attributes:nil
                                                      error:&directoryError]) {
        dataDirectoryURL = nil;
    }
    NSString *deviceIdentifier = target[RLXEngineManifestTargetDeviceIdentifierKey];
    NSString *build = target[RLXEngineManifestTargetOSBuildKey];
    NSString *boardConfiguration = rlx_sysctl_string("hw.target");
    NSString *downloadPath = [dataDirectoryURL URLByAppendingPathComponent:RLXKernelcacheName isDirectory:NO].path;

    NSString *osName = [self osNameForDeviceIdentifier:deviceIdentifier];
    NSString *temporaryPath = downloadPath.length > 0
        ? [downloadPath stringByAppendingFormat:@".partial-%@", NSUUID.UUID.UUIDString]
        : nil;
    NSError *downloadError = nil;
    BOOL downloaded = temporaryPath.length > 0 && osName.length > 0 && build.length > 0 && boardConfiguration.length > 0
        && grab_kernelcache_for_with_error(osName,
                                           build,
                                           deviceIdentifier,
                                           boardConfiguration,
                                           temporaryPath,
                                           &downloadError);
    if (downloaded && rlx_firmware_image_status(temporaryPath) == 0) {
        if (rename(temporaryPath.fileSystemRepresentation, downloadPath.fileSystemRepresentation) == 0) {
            return downloadPath;
        } else {
            downloadError = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
        }
    }
    if (temporaryPath.length > 0) {
        [NSFileManager.defaultManager removeItemAtPath:temporaryPath error:nil];
    }

    if (error) {
        NSError *underlyingError = directoryError ?: downloadError;
        RLXEngineDiagnostic *diagnostic = [RLXEngineDiagnostic diagnosticWithStage:@"obtain_kernelcache"];
        RLXRuntimeEnvironment *runtimeEnvironment = self.context.runtimeEnvironment;
        [diagnostic appendKey:@"bundle" value:runtimeEnvironment.resourceBundle.bundlePath];
        [diagnostic appendKey:@"documents" value:dataDirectoryURL.path fallback:@"unavailable"];
        [diagnostic appendKey:@"device" value:deviceIdentifier fallback:@"unavailable"];
        [diagnostic appendKey:@"build" value:build fallback:@"unavailable"];
        [diagnostic appendKey:@"board" value:boardConfiguration fallback:@"unavailable"];
        [diagnostic appendKey:@"downloaded" boolValue:downloaded];
        /* The download is only reached on a table miss, so record the miss. */
        [diagnostic appendKey:@"offset_table_entries" integerValue:(NSInteger)offsetTable.coverageCount];
        [diagnostic appendKey:@"failure" value:underlyingError.localizedDescription fallback:@"unavailable"];
        *error = [RLXEngineError
             errorWithCode:RLXEngineErrorCodeKernelcacheUnavailable
               description:@"The kernelcache could not be obtained."
             failureReason:underlyingError.localizedFailureReason
                               ?: underlyingError.localizedDescription
                               ?: @"No local kernelcache was found and the download failed."
        recoverySuggestion:@"Check the network connection or include a matching kernelcache in the app bundle or Documents directory."
                diagnostic:diagnostic
           underlyingError:underlyingError];
    }
    return nil;
}

@end
