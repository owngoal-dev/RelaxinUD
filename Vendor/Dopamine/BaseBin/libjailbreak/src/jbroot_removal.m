#import "jbroot_removal.h"

#include <errno.h>
#include <fts.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/acl.h>
#include <sys/stat.h>

static NSString *const JBPrimaryRootDirectory = @"/var/containers/Bundle/Application";
static NSString *const JBSecondaryRootDirectory = @"/var/mobile/Containers/Shared/AppGroup";
static NSString *const JBRootPrefix = @".jbroot-";

static NSString *JBRootRemovalPath(const char *path) {
    return [NSString stringWithUTF8String:path] ?: @"<unrepresentable path>";
}

static NSError *JBRootRemovalError(NSString *operation, NSString *path, int status) {
    return [NSError errorWithDomain:NSPOSIXErrorDomain code:status userInfo:@{
        NSLocalizedDescriptionKey :
            [NSString stringWithFormat:@"%@ failed for %@: %s", operation, path, strerror(status)],
        NSFilePathErrorKey : path,
    }];
}

static BOOL JBIsJailbreakBrand(uint64_t value) {
    uint8_t checksum = (uint8_t)(value >> 8) ^ (uint8_t)(value >> 16) ^ (uint8_t)(value >> 24) ^ (uint8_t)(value >> 32)
        ^ (uint8_t)(value >> 40) ^ (uint8_t)(value >> 48) ^ (uint8_t)(value >> 56);
    return checksum == (uint8_t)value;
}

static BOOL JBIsJailbreakRootPath(NSString *path) {
    NSString *standardizedPath = path.stringByStandardizingPath;
    if (![path isEqualToString:standardizedPath])
        return NO;

    NSString *parent = path.stringByDeletingLastPathComponent;
    if (![parent isEqualToString:JBPrimaryRootDirectory] && ![parent isEqualToString:JBSecondaryRootDirectory])
        return NO;

    NSString *name = path.lastPathComponent;
    if (![name hasPrefix:JBRootPrefix] || name.length != JBRootPrefix.length + 16)
        return NO;

    const char *brand = [name substringFromIndex:JBRootPrefix.length].UTF8String;
    errno = 0;
    char *end = NULL;
    uint64_t value = strtoull(brand, &end, 16);
    return errno == 0 && end && *end == '\0' && JBIsJailbreakBrand(value);
}

static BOOL JBShouldRepairJailbreakRoot(NSError *error) {
    for (NSError *candidate = error; candidate;) {
        if ([candidate.domain isEqualToString:NSCocoaErrorDomain] && candidate.code == NSFileWriteNoPermissionError)
            return YES;
        if ([candidate.domain isEqualToString:NSPOSIXErrorDomain]
            && (candidate.code == EACCES || candidate.code == EPERM || candidate.code == ENOTEMPTY))
            return YES;
        NSError *underlyingError = candidate.userInfo[NSUnderlyingErrorKey];
        if (![underlyingError isKindOfClass:NSError.class] || underlyingError == candidate)
            break;
        candidate = underlyingError;
    }
    return NO;
}

static BOOL JBRepairJailbreakRootNode(const char *path, const struct stat *metadata, acl_t emptyACL, NSError **error) {
    static const uint32_t obstructiveFlags = UF_IMMUTABLE | UF_APPEND | SF_IMMUTABLE | SF_APPEND | SF_NOUNLINK;
    uint32_t repairedFlags = metadata->st_flags & ~obstructiveFlags;
    if (repairedFlags != metadata->st_flags && lchflags(path, repairedFlags) != 0) {
        if (error)
            *error = JBRootRemovalError(@"clear jailbreak root flags", JBRootRemovalPath(path), errno ?: EIO);
        return NO;
    }

    if (!S_ISLNK(metadata->st_mode)) {
        if (acl_set_file(path, ACL_TYPE_EXTENDED, emptyACL) != 0 && errno != ENOTSUP && errno != EOPNOTSUPP) {
            if (error)
                *error = JBRootRemovalError(@"clear jailbreak root ACL", JBRootRemovalPath(path), errno ?: EIO);
            return NO;
        }

        mode_t requiredPermissions = S_IWUSR;
        if (S_ISDIR(metadata->st_mode))
            requiredPermissions |= S_IRUSR | S_IXUSR;
        mode_t repairedMode = (metadata->st_mode & ALLPERMS) | requiredPermissions;
        if (repairedMode != (metadata->st_mode & ALLPERMS) && lchmod(path, repairedMode) != 0) {
            if (error)
                *error = JBRootRemovalError(@"repair jailbreak root permissions",
                                            JBRootRemovalPath(path),
                                            errno ?: EIO);
            return NO;
        }
    }
    return YES;
}

static BOOL JBRepairJailbreakRoot(NSString *path, NSError **error) {
    acl_t emptyACL = acl_init(0);
    if (!emptyACL) {
        if (error)
            *error = JBRootRemovalError(@"allocate empty jailbreak root ACL", path, errno ?: ENOMEM);
        return NO;
    }

    char *paths[] = {(char *)path.fileSystemRepresentation, NULL};
    FTS *stream = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR | FTS_XDEV, NULL);
    if (!stream) {
        int status = errno ?: EIO;
        acl_free(emptyACL);
        if (error)
            *error = JBRootRemovalError(@"open jailbreak root traversal", path, status);
        return NO;
    }

    BOOL repaired = YES;
    FTSENT *entry = NULL;
    while (YES) {
        errno = 0;
        entry = fts_read(stream);
        if (!entry)
            break;
        if (entry->fts_info == FTS_DP)
            continue;
        if (entry->fts_info == FTS_ERR || entry->fts_info == FTS_NS || entry->fts_info == FTS_DC) {
            if (error)
                *error = JBRootRemovalError(@"traverse jailbreak root",
                                            JBRootRemovalPath(entry->fts_path),
                                            entry->fts_errno ?: EIO);
            repaired = NO;
            break;
        }

        struct stat metadata = {0};
        if (lstat(entry->fts_accpath, &metadata) != 0) {
            if (error)
                *error = JBRootRemovalError(@"inspect jailbreak root node",
                                            JBRootRemovalPath(entry->fts_path),
                                            errno ?: EIO);
            repaired = NO;
            break;
        }
        if (!JBRepairJailbreakRootNode(entry->fts_accpath, &metadata, emptyACL, error)) {
            repaired = NO;
            break;
        }
        if (entry->fts_info == FTS_DNR) {
            if (entry->fts_number != 0 || fts_set(stream, entry, FTS_AGAIN) != 0) {
                if (error)
                    *error = JBRootRemovalError(@"revisit repaired jailbreak root directory",
                                                JBRootRemovalPath(entry->fts_path),
                                                entry->fts_errno ?: errno ?: EACCES);
                repaired = NO;
                break;
            }
            entry->fts_number = 1;
        }
    }

    if (repaired && errno != 0) {
        if (error)
            *error = JBRootRemovalError(@"traverse jailbreak root", path, errno);
        repaired = NO;
    }
    if (fts_close(stream) != 0 && repaired) {
        if (error)
            *error = JBRootRemovalError(@"close jailbreak root traversal", path, errno ?: EIO);
        repaired = NO;
    }
    acl_free(emptyACL);
    return repaired;
}

BOOL JBRemoveJailbreakRoot(NSString *path, NSError **error) {
    if (error)
        *error = nil;
    if (!JBIsJailbreakRootPath(path)) {
        if (error)
            *error = JBRootRemovalError(@"validate jailbreak root path", path, EINVAL);
        return NO;
    }

    struct stat metadata = {0};
    if (lstat(path.fileSystemRepresentation, &metadata) != 0) {
        if (error)
            *error = JBRootRemovalError(@"inspect jailbreak root", path, errno ?: EIO);
        return NO;
    }
    if (!S_ISDIR(metadata.st_mode)) {
        if (error)
            *error = JBRootRemovalError(@"validate jailbreak root directory", path, ENOTDIR);
        return NO;
    }

    NSError *removalError = nil;
    if ([NSFileManager.defaultManager removeItemAtPath:path error:&removalError])
        return YES;
    if (!JBShouldRepairJailbreakRoot(removalError)) {
        if (error)
            *error = removalError;
        return NO;
    }

    NSError *repairError = nil;
    if (!JBRepairJailbreakRoot(path, &repairError)) {
        if (error)
            *error = repairError;
        return NO;
    }

    NSError *retryError = nil;
    if (![NSFileManager.defaultManager removeItemAtPath:path error:&retryError]) {
        if (error)
            *error = retryError;
        return NO;
    }
    return YES;
}
