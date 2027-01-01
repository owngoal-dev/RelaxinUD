//
//  RLXFirmwareImageFile.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXFirmwareImageFile.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>

int rlx_firmware_image_status(NSString *path) {
    struct stat attributes = {0};
    const char *fileSystemPath = path.fileSystemRepresentation;
    if (stat(fileSystemPath, &attributes) != 0) {
        return errno ?: EIO;
    }
    if (!S_ISREG(attributes.st_mode) || attributes.st_size == 0) {
        return EPROTO;
    }

    int descriptor = open(fileSystemPath, O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) {
        return errno ?: EIO;
    }
    uint8_t byte = 0;
    errno = 0;
    ssize_t bytesRead = read(descriptor, &byte, sizeof(byte));
    int status = bytesRead == sizeof(byte) ? 0 : (bytesRead < 0 ? (errno ?: EIO) : EIO);
    close(descriptor);
    return status;
}

NSString *rlx_find_firmware_image(NSString *directory, NSString *name, NSString *prefix, int *nameStatus) {
    NSString *preferredPath = [directory stringByAppendingPathComponent:name];
    int status = rlx_firmware_image_status(preferredPath);
    if (nameStatus) {
        *nameStatus = status;
    }
    if (status == 0) {
        return preferredPath;
    }

    NSArray<NSString *> *entries = [[NSFileManager.defaultManager contentsOfDirectoryAtPath:directory error:nil]
        sortedArrayUsingSelector:@selector(compare:)];
    for (NSString *entry in entries) {
        if ([entry isEqualToString:name] || ![entry hasPrefix:prefix] || [entry hasSuffix:@".identity.plist"] ||
            [entry containsString:@".partial-"] || [entry containsString:@".next"]) {
            continue;
        }

        NSString *candidate = [directory stringByAppendingPathComponent:entry];
        if (rlx_firmware_image_status(candidate) == 0) {
            return candidate;
        }
    }
    return nil;
}
