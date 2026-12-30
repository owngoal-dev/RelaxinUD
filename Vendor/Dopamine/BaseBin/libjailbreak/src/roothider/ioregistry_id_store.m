#import "ioregistry_id_store.h"

#include <errno.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>

#include "../info.h"
#include "../jbroot.h"

static NSString *rhid_store_directory(void) {
    return JBROOT_PATH(@"/var/lib/relaxin/ioregistry-id");
}

BOOL rhid_ioregistry_supported_kernel(void) {
    if (@available(iOS 17.0, tvOS 17.0, visionOS 1.0, *))
        return NO;
    return gSystemInfo.kernelSymbol.gIORegistryLastID != 0;
}

NSString *rhid_ioregistry_boot_uuid(void) {
    char value[64] = {0};
    size_t length = sizeof(value);
    if (sysctlbyname("kern.bootsessionuuid", value, &length, NULL, 0) != 0 || length == 0)
        return nil;
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:@(value)];
    return uuid.UUIDString.uppercaseString;
}

NSString *rhid_ioregistry_store_path(NSString *filename) {
    NSString *directory = rhid_store_directory();
    return directory ? [directory stringByAppendingPathComponent:filename] : nil;
}

int rhid_ioregistry_ensure_store_directory(void) {
    NSString *directory = rhid_store_directory();
    if (!directory)
        return ENOENT;
    const char *path = directory.fileSystemRepresentation;
    struct stat info;
    if (lstat(path, &info) != 0) {
        if (errno != ENOENT)
            return errno;
        NSError *error = nil;
        if (![NSFileManager.defaultManager createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:@{
                NSFilePosixPermissions : @0700
            }
                                                           error:&error])
            return (int)(error.code ?: EIO);
        if (lstat(path, &info) != 0)
            return errno;
    }
    return S_ISDIR(info.st_mode) && info.st_uid == 0 && (info.st_mode & 0777) == 0700 ? 0 : EPERM;
}

static BOOL rhid_uint64(id value, uint64_t *result) {
    if (![value isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)value) == CFBooleanGetTypeID())
        return NO;
    if ([value longLongValue] < 0)
        return NO;
    *result = [value unsignedLongLongValue];
    return YES;
}

static BOOL rhid_nonempty_string(id value) {
    return [value isKindOfClass:NSString.class] && [value length] != 0;
}

int rhid_ioregistry_validate_snapshot(NSDictionary *snapshot, NSString *bootUUID) {
    if (![snapshot isKindOfClass:NSDictionary.class] || snapshot.count != 4
        || !rhid_nonempty_string(snapshot[@"bootSessionUUID"])
        || ![snapshot[@"bootSessionUUID"] isEqualToString:bootUUID] || !rhid_nonempty_string(snapshot[@"plane"])
        || ![snapshot[@"plane"] isEqualToString:@"IOService"])
        return EINVAL;
    uint64_t watermark = 0;
    if (!rhid_uint64(snapshot[@"watermark"], &watermark) || watermark <= UINT32_MAX)
        return EINVAL;
    NSArray *entries = snapshot[@"entries"];
    if (![entries isKindOfClass:NSArray.class] || entries.count == 0)
        return EINVAL;
    uint64_t previousID = 0;
    for (id rawEntry in entries) {
        if (![rawEntry isKindOfClass:NSDictionary.class])
            return EINVAL;
        NSDictionary *entry = rawEntry;
        uint64_t oldID = 0;
        uint64_t parentCount = 0;
        if (!rhid_uint64(entry[@"oldID"], &oldID) || oldID <= previousID || oldID > watermark
            || !rhid_nonempty_string(entry[@"fullPath"]) || !rhid_nonempty_string(entry[@"concreteClass"])
            || !rhid_uint64(entry[@"parentCount"], &parentCount))
            return EINVAL;
        if (parentCount == 1) {
            if (entry.count != 6 || !rhid_nonempty_string(entry[@"directParentClass"])
                || !rhid_nonempty_string(entry[@"directParentPath"]))
                return EINVAL;
        } else if (entry.count != 4 || entry[@"directParentClass"] || entry[@"directParentPath"]) {
            return EINVAL;
        }
        previousID = oldID;
    }
    return 0;
}

static int rhid_regular_private_file(NSString *path) {
    struct stat info;
    if (lstat(path.fileSystemRepresentation, &info) != 0)
        return errno;
    return S_ISREG(info.st_mode) && info.st_uid == 0 && (info.st_mode & 0777) == 0600 ? 0 : EPERM;
}

NSDictionary *rhid_ioregistry_load_snapshot(NSString *bootUUID, int *statusOut) {
    if (statusOut)
        *statusOut = EINVAL;
    int directoryStatus = rhid_ioregistry_ensure_store_directory();
    if (directoryStatus != 0) {
        if (statusOut)
            *statusOut = directoryStatus;
        return nil;
    }
    NSString *path = rhid_ioregistry_store_path([NSString stringWithFormat:@"snapshot-%@.plist", bootUUID]);
    if (!path)
        return nil;
    int status = rhid_regular_private_file(path);
    if (status != 0) {
        if (statusOut)
            *statusOut = status;
        return nil;
    }
    NSData *data = [NSData dataWithContentsOfFile:path];
    id plist = data ? [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:NULL
                                                                  error:NULL]
                    : nil;
    status = rhid_ioregistry_validate_snapshot(plist, bootUUID);
    if (statusOut)
        *statusOut = status;
    return status == 0 ? plist : nil;
}

int rhid_ioregistry_publish_snapshot(NSDictionary *snapshot, NSString *bootUUID) {
    int status = rhid_ioregistry_validate_snapshot(snapshot, bootUUID);
    if (status != 0)
        return status;
    status = rhid_ioregistry_ensure_store_directory();
    if (status != 0)
        return status;
    NSString *path = rhid_ioregistry_store_path([NSString stringWithFormat:@"snapshot-%@.plist", bootUUID]);
    if (!path)
        return ENOENT;
    struct stat existing;
    if (lstat(path.fileSystemRepresentation, &existing) == 0)
        return EEXIST;
    if (errno != ENOENT)
        return errno;
    NSData *data = [NSPropertyListSerialization dataWithPropertyList:snapshot format:NSPropertyListBinaryFormat_v1_0
                                                             options:0
                                                               error:NULL];
    if (!data || ![data writeToFile:path atomically:YES])
        return EIO;
    if (chmod(path.fileSystemRepresentation, 0600) != 0)
        return errno;
    return 0;
}

static NSString *rhid_entry_path(io_registry_entry_t entry) {
    io_string_t path = {0};
    return IORegistryEntryGetPath(entry, kIOServicePlane, path) == KERN_SUCCESS && path[0]
        ? [NSString stringWithUTF8String:path]
        : nil;
}

static NSString *rhid_entry_class(io_registry_entry_t entry) {
    io_name_t name = {0};
    return IOObjectGetClass(entry, name) == KERN_SUCCESS && name[0] ? [NSString stringWithUTF8String:name] : nil;
}

NSDictionary *rhid_ioregistry_record(io_registry_entry_t entry, int *statusOut) {
    if (statusOut)
        *statusOut = 0;
    uint64_t identifier = 0;
    if (IORegistryEntryGetRegistryEntryID(entry, &identifier) != KERN_SUCCESS || identifier == 0) {
        if (statusOut)
            *statusOut = EIO;
        return nil;
    }
    NSString *path = rhid_entry_path(entry);
    NSString *concreteClass = rhid_entry_class(entry);
    if (!path || !concreteClass)
        return nil; // An entry without an IOService path cannot be matched.
    if ([path isEqualToString:@"IOService:/"])
        return nil; // The plane root's parent is the global root, which has no IOService path.

    io_iterator_t parents = IO_OBJECT_NULL;
    if (IORegistryEntryGetParentIterator(entry, kIOServicePlane, &parents) != KERN_SUCCESS) {
        if (statusOut)
            *statusOut = EIO;
        return nil;
    }
    NSUInteger parentCount = 0;
    NSString *parentPath = nil;
    NSString *parentClass = nil;
    io_registry_entry_t parent = IO_OBJECT_NULL;
    while ((parent = IOIteratorNext(parents))) {
        parentCount++;
        if (parentCount == 1) {
            parentPath = rhid_entry_path(parent);
            parentClass = rhid_entry_class(parent);
        }
        IOObjectRelease(parent);
    }
    BOOL valid = IOIteratorIsValid(parents);
    IOObjectRelease(parents);
    if (!valid || (parentCount == 1 && (!parentPath || !parentClass))) {
        if (statusOut)
            *statusOut = EAGAIN;
        return nil;
    }

    NSMutableDictionary *record = [@{
        @"oldID" : @(identifier),
        @"fullPath" : path,
        @"concreteClass" : concreteClass,
        @"parentCount" : @(parentCount)
    } mutableCopy];
    if (parentCount == 1) {
        record[@"directParentPath"] = parentPath;
        record[@"directParentClass"] = parentClass;
    }
    return record;
}
