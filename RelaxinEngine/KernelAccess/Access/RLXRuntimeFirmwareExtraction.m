//
//  RLXRuntimeFirmwareExtraction.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXRuntimeFirmwareExtraction.h"

#import "Log/RLXEngineLog.h"

#include <errno.h>
#include <fcntl.h>
#include <libjailbreak/primitives_external.h>
#include <mach-o/loader.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static NSString *const RLXRuntimeSPTMName = @"sptm.runtime.release";
static NSString *const RLXRuntimeTXMName = @"txm.runtime.release";

@interface RLXRuntimeFirmwareImages ()

- (instancetype)initWithSPTMPath:(NSString *)SPTMPath TXMPath:(NSString *)TXMPath;

@end

@implementation RLXRuntimeFirmwareImages

- (instancetype)initWithSPTMPath:(NSString *)SPTMPath TXMPath:(NSString *)TXMPath {
    self = [super init];
    if (self) {
        _SPTMPath = [SPTMPath copy];
        _TXMPath = [TXMPath copy];
    }
    return self;
}

@end

static BOOL rlx_is_usable_runtime_image(NSString *path, int *statusOut) {
    if (statusOut)
        *statusOut = 0;

    struct stat attributes = {0};
    const char *fileSystemPath = path.fileSystemRepresentation;
    if (stat(fileSystemPath, &attributes) != 0) {
        if (statusOut)
            *statusOut = errno ?: EIO;
        return NO;
    }
    if (!S_ISREG(attributes.st_mode) || attributes.st_size == 0) {
        if (statusOut)
            *statusOut = EPROTO;
        return NO;
    }

    int descriptor = open(fileSystemPath, O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) {
        if (statusOut)
            *statusOut = errno ?: EIO;
        return NO;
    }
    uint8_t byte = 0;
    errno = 0;
    ssize_t bytesRead = read(descriptor, &byte, sizeof(byte));
    BOOL readable = bytesRead == sizeof(byte);
    int status = readable ? 0 : (bytesRead < 0 ? (errno ?: EIO) : EIO);
    close(descriptor);
    if (statusOut)
        *statusOut = status;
    return readable;
}

static NSString *rlx_existing_runtime_image_path(NSURL *directoryURL,
                                                 NSString *preferredName,
                                                 NSString *prefix,
                                                 int *preferredStatusOut) {
    NSString *preferredPath = [directoryURL.path stringByAppendingPathComponent:preferredName];
    int preferredStatus = 0;
    if (rlx_is_usable_runtime_image(preferredPath, &preferredStatus)) {
        if (preferredStatusOut)
            *preferredStatusOut = 0;
        return preferredPath;
    }
    if (preferredStatusOut)
        *preferredStatusOut = preferredStatus;

    NSArray<NSString *> *entries = [[NSFileManager.defaultManager contentsOfDirectoryAtPath:directoryURL.path error:nil]
        sortedArrayUsingSelector:@selector(compare:)];
    for (NSString *entry in entries) {
        if ([entry isEqualToString:preferredName] || ![entry hasPrefix:prefix] || [entry hasSuffix:@".identity.plist"]
            || [entry containsString:@".partial-"] || [entry containsString:@".next"])
            continue;

        NSString *candidate = [directoryURL.path stringByAppendingPathComponent:entry];
        if (rlx_is_usable_runtime_image(candidate, NULL))
            return candidate;
    }
    return nil;
}

static int rlx_runtime_read(uint64_t address, void *output, size_t size) {
    if (!address || !output || !size || !gPrimitives.kreadbuf)
        return EINVAL;
    return gPrimitives.kreadbuf(address, output, size);
}

static int rlx_runtime_read_u64(uint64_t address, uint64_t *valueOut) {
    if (!valueOut)
        return EINVAL;
    *valueOut = 0;
    return rlx_runtime_read(address, valueOut, sizeof(*valueOut));
}

static NSData *rlx_runtime_macho(uint64_t liveAddress,
                                 NSString **failureOperation,
                                 int *failureStatus,
                                 uint64_t *staticBaseOut) {
    struct mach_header_64 header = {0};
    int status = rlx_runtime_read(liveAddress, &header, sizeof(header));
    if (status != 0) {
        if (failureOperation)
            *failureOperation = @"read_mach_header";
        if (failureStatus)
            *failureStatus = status;
        return nil;
    }
    if (header.magic != MH_MAGIC_64 || header.ncmds == 0 || header.sizeofcmds == 0
        || header.ncmds > header.sizeofcmds / sizeof(struct load_command)
        || liveAddress > UINT64_MAX - sizeof(header) - header.sizeofcmds) {
        if (failureOperation)
            *failureOperation = @"validate_mach_header";
        if (failureStatus)
            *failureStatus = EPROTO;
        return nil;
    }

    NSMutableData *commandData = [NSMutableData dataWithLength:header.sizeofcmds];
    status = rlx_runtime_read(liveAddress + sizeof(header), commandData.mutableBytes, header.sizeofcmds);
    if (status != 0) {
        if (failureOperation)
            *failureOperation = @"read_load_commands";
        if (failureStatus)
            *failureStatus = status;
        return nil;
    }

    const uint8_t *cursor = commandData.bytes;
    const uint8_t *end = cursor + commandData.length;
    uint64_t staticBase = 0;
    uint64_t fileSize = 0;
    for (uint32_t index = 0; index < header.ncmds; index++) {
        if ((size_t)(end - cursor) < sizeof(struct load_command)) {
            status = EPROTO;
            break;
        }
        const struct load_command *command = (const struct load_command *)cursor;
        if (command->cmdsize < sizeof(*command) || command->cmdsize > (size_t)(end - cursor)) {
            status = EPROTO;
            break;
        }
        if (command->cmd == LC_SEGMENT_64) {
            if (command->cmdsize < sizeof(struct segment_command_64)) {
                status = EPROTO;
                break;
            }
            const struct segment_command_64 *segment = (const struct segment_command_64 *)command;
            if (segment->fileoff == 0 && strncmp(segment->segname, "__TEXT", sizeof(segment->segname)) == 0)
                staticBase = segment->vmaddr;
            if (segment->filesize > UINT64_MAX - segment->fileoff) {
                status = EOVERFLOW;
                break;
            }
            uint64_t segmentEnd = segment->fileoff + segment->filesize;
            if (segmentEnd > fileSize)
                fileSize = segmentEnd;
        }
        cursor += command->cmdsize;
    }
    if (status == 0 && (cursor != end || !staticBase || liveAddress < staticBase || !fileSize || fileSize > SIZE_MAX))
        status = EPROTO;
    if (status != 0) {
        if (failureOperation)
            *failureOperation = @"validate_load_commands";
        if (failureStatus)
            *failureStatus = status;
        return nil;
    }

    NSMutableData *image = [NSMutableData dataWithLength:(NSUInteger)fileSize];
    uint64_t slide = liveAddress - staticBase;
    cursor = commandData.bytes;
    for (uint32_t index = 0; index < header.ncmds; index++) {
        const struct load_command *command = (const struct load_command *)cursor;
        if (command->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *segment = (const struct segment_command_64 *)command;
            if (segment->filesize) {
                if (segment->vmaddr > UINT64_MAX - slide) {
                    status = EOVERFLOW;
                    break;
                }
                status = rlx_runtime_read(segment->vmaddr + slide,
                                          (uint8_t *)image.mutableBytes + segment->fileoff,
                                          (size_t)segment->filesize);
                if (status != 0)
                    break;
            }
        }
        cursor += command->cmdsize;
    }
    if (status != 0) {
        if (failureOperation)
            *failureOperation = @"read_mach_segments";
        if (failureStatus)
            *failureStatus = status;
        return nil;
    }

    if (staticBaseOut)
        *staticBaseOut = staticBase;
    return image;
}

static NSString *rlx_store_runtime_image(NSData *image,
                                         NSString *name,
                                         NSURL *dataDirectoryURL,
                                         int dataDirectoryStatus,
                                         NSString **storageOut,
                                         NSString **failureOperation,
                                         int *failureStatus) {
    NSURL *documentsURL = [dataDirectoryURL URLByAppendingPathComponent:name isDirectory:NO];
    if (rlx_is_usable_runtime_image(documentsURL.path, NULL)) {
        if (storageOut)
            *storageOut = @"documents_existing";
        return documentsURL.path;
    }

    NSError *documentsError = nil;
    if (dataDirectoryStatus == 0 && [image writeToURL:documentsURL options:NSDataWritingAtomic error:&documentsError]) {
        if (storageOut)
            *storageOut = @"documents_written";
        return documentsURL.path;
    }
    if (rlx_is_usable_runtime_image(documentsURL.path, NULL)) {
        if (storageOut)
            *storageOut = @"documents_existing";
        return documentsURL.path;
    }

    int documentsStatus = dataDirectoryStatus ?: (int)(documentsError.code ?: EIO);
    if (failureOperation)
        *failureOperation = [NSString
            stringWithFormat:@"write_%@_documents_image", [name hasPrefix:@"sptm."] ? @"sptm" : @"txm"];
    if (failureStatus)
        *failureStatus = documentsStatus;
    return nil;
}

RLXRuntimeFirmwareImages *rlx_extract_runtime_firmware_images(uint64_t SPTMArgumentsStaticAddress,
                                                              uint64_t kernelSlide,
                                                              NSURL *dataDirectoryURL,
                                                              NSString **failureOperation,
                                                              int *failureStatus) {
    if (failureOperation)
        *failureOperation = nil;
    if (failureStatus)
        *failureStatus = 0;

    int existingSPTMStatus = 0;
    int existingTXMStatus = 0;
    NSString *SPTMPath = rlx_existing_runtime_image_path(dataDirectoryURL,
                                                         RLXRuntimeSPTMName,
                                                         @"sptm",
                                                         &existingSPTMStatus);
    NSString *TXMPath = rlx_existing_runtime_image_path(dataDirectoryURL,
                                                        RLXRuntimeTXMName,
                                                        @"txm",
                                                        &existingTXMStatus);
    BOOL needsSPTM = SPTMPath.length == 0;
    BOOL needsTXM = TXMPath.length == 0;
    if (needsSPTM && existingSPTMStatus != ENOENT) {
        NSString *preferredPath = [dataDirectoryURL.path stringByAppendingPathComponent:RLXRuntimeSPTMName];
        NSString *message = [NSString
            stringWithFormat:
                @"runtime firmware existing image rejected name=%@ status=%d " "path=%@ action=reconstruct",
                RLXRuntimeSPTMName,
                existingSPTMStatus,
                preferredPath];
        rlx_engine_log(RLX_ENGINE_LOG_WARNING, "RLXKernelAccess", message.UTF8String);
    }
    if (needsTXM && existingTXMStatus != ENOENT) {
        NSString *preferredPath = [dataDirectoryURL.path stringByAppendingPathComponent:RLXRuntimeTXMName];
        NSString *message = [NSString
            stringWithFormat:
                @"runtime firmware existing image rejected name=%@ status=%d " "path=%@ action=reconstruct",
                RLXRuntimeTXMName,
                existingTXMStatus,
                preferredPath];
        rlx_engine_log(RLX_ENGINE_LOG_WARNING, "RLXKernelAccess", message.UTF8String);
    }
    if (!needsSPTM && !needsTXM) {
        NSString *message = [NSString
            stringWithFormat:
                @"runtime firmware ready sptm_source=documents_existing " "sptm_path=%@ txm_source=documents_existing txm_path=%@",
                SPTMPath,
                TXMPath];
        rlx_engine_log(RLX_ENGINE_LOG_INFO, "RLXKernelAccess", message.UTF8String);
        return [[RLXRuntimeFirmwareImages alloc] initWithSPTMPath:SPTMPath TXMPath:TXMPath];
    }

    if (!SPTMArgumentsStaticAddress || SPTMArgumentsStaticAddress > UINT64_MAX - kernelSlide) {
        if (failureOperation)
            *failureOperation = @"locate_sptm_arguments";
        if (failureStatus)
            *failureStatus = EINVAL;
        return nil;
    }

    uint64_t SPTMArguments = 0;
    uint64_t debugHeader = 0;
    uint64_t SPTMLoadAddress = 0;
    uint64_t TXMLoadAddress = 0;
    int status = rlx_runtime_read_u64(SPTMArgumentsStaticAddress + kernelSlide, &SPTMArguments);
    if (status == 0 && SPTMArguments) {
        status = SPTMArguments <= UINT64_MAX - 0x60 ? rlx_runtime_read_u64(SPTMArguments + 0x60, &debugHeader)
                                                    : EOVERFLOW;
    }
    if (status == 0 && debugHeader) {
        uint64_t lastImageOffset = needsTXM ? 0x20 : 0x10;
        if (debugHeader > UINT64_MAX - lastImageOffset) {
            status = EOVERFLOW;
        } else {
            if (needsSPTM)
                status = rlx_runtime_read_u64(debugHeader + 0x10, &SPTMLoadAddress);
            if (status == 0 && needsTXM)
                status = rlx_runtime_read_u64(debugHeader + 0x20, &TXMLoadAddress);
        }
    }
    if (status != 0 || !SPTMArguments || !debugHeader || (needsSPTM && !SPTMLoadAddress)
        || (needsTXM && !TXMLoadAddress)) {
        if (failureOperation)
            *failureOperation = @"read_sptm_debug_header";
        if (failureStatus)
            *failureStatus = status ?: EPROTO;
        return nil;
    }

    uint64_t staticSPTMBase = 0;
    uint64_t staticTXMBase = 0;
    NSData *SPTMImage = needsSPTM ? rlx_runtime_macho(SPTMLoadAddress, failureOperation, failureStatus, &staticSPTMBase)
                                  : nil;
    if (needsSPTM && !SPTMImage) {
        if (failureOperation && *failureOperation)
            *failureOperation = [@"sptm_" stringByAppendingString:*failureOperation];
        return nil;
    }
    NSData *TXMImage = needsTXM ? rlx_runtime_macho(TXMLoadAddress, failureOperation, failureStatus, &staticTXMBase)
                                : nil;
    if (needsTXM && !TXMImage) {
        if (failureOperation && *failureOperation)
            *failureOperation = [@"txm_" stringByAppendingString:*failureOperation];
        return nil;
    }

    NSError *directoryError = nil;
    BOOL dataDirectoryReady = [NSFileManager.defaultManager createDirectoryAtURL:dataDirectoryURL
                                                     withIntermediateDirectories:YES
                                                                      attributes:nil
                                                                           error:&directoryError];
    int dataDirectoryStatus = dataDirectoryReady ? 0 : (int)(directoryError.code ?: EIO);
    NSString *SPTMStorage = @"documents_existing";
    NSString *TXMStorage = @"documents_existing";
    if (needsSPTM) {
        SPTMPath = rlx_store_runtime_image(SPTMImage,
                                           RLXRuntimeSPTMName,
                                           dataDirectoryURL,
                                           dataDirectoryStatus,
                                           &SPTMStorage,
                                           failureOperation,
                                           failureStatus);
        if (!SPTMPath)
            return nil;
    }
    if (needsTXM) {
        TXMPath = rlx_store_runtime_image(TXMImage,
                                          RLXRuntimeTXMName,
                                          dataDirectoryURL,
                                          dataDirectoryStatus,
                                          &TXMStorage,
                                          failureOperation,
                                          failureStatus);
        if (!TXMPath)
            return nil;
    }

    NSString *message = [NSString
        stringWithFormat:
            @"runtime firmware ready sptm_source=%@ sptm_live=0x%llx sptm_static=0x%llx sptm_size=%llu " "sptm_path=%@ txm_source=%@ txm_live=0x%llx txm_static=0x%llx txm_size=%llu txm_path=%@",
            SPTMStorage,
            (unsigned long long)SPTMLoadAddress,
            (unsigned long long)staticSPTMBase,
            (unsigned long long)SPTMImage.length,
            SPTMPath,
            TXMStorage,
            (unsigned long long)TXMLoadAddress,
            (unsigned long long)staticTXMBase,
            (unsigned long long)TXMImage.length,
            TXMPath];
    rlx_engine_log(RLX_ENGINE_LOG_INFO, "RLXKernelAccess", message.UTF8String);
    return [[RLXRuntimeFirmwareImages alloc] initWithSPTMPath:SPTMPath TXMPath:TXMPath];
}
