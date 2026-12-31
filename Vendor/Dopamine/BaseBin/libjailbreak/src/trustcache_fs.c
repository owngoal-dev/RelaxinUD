#include "trustcache_fs.h"

#include "log.h"
#include "signatures.h"
#include "trustcache_runtime.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static int walk_machos_in_dir(const char *directoryPath,
                              int (^machoFatWalk)(const char *path, Fat *fat),
                              bool recurse) {
    if (!directoryPath || !machoFatWalk)
        return EINVAL;

    DIR *dir = opendir(directoryPath);
    if (!dir) {
        int status = errno ?: EIO;
        JBLogError("Trust cache directory walk failed phase=open path=%s status=%d", directoryPath, status);
        return status;
    }

    int status = 0;
    while (status == 0) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            status = errno;
            break;
        }

        /* Skip the current- and parent-directory entries */
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;

        /* Build the full path */
        size_t fullPathSize = 0;
        if (__builtin_add_overflow(strlen(directoryPath), strlen(entry->d_name), &fullPathSize)
            || __builtin_add_overflow(fullPathSize, 2, &fullPathSize)) {
            status = EOVERFLOW;
            break;
        }
        char *fullPath = malloc(fullPathSize);
        if (!fullPath) {
            status = ENOMEM;
            break;
        }
        int written = snprintf(fullPath, fullPathSize, "%s/%s", directoryPath, entry->d_name);
        if (written < 0 || (size_t)written >= fullPathSize) {
            free(fullPath);
            status = EOVERFLOW;
            break;
        }

        struct stat st;
        if (lstat(fullPath, &st) != 0) {
            status = errno ?: EIO;
            JBLogError("Trust cache directory walk failed phase=stat path=%s status=%d", fullPath, status);
            free(fullPath);
            break;
        }

        if (S_ISDIR(st.st_mode) && recurse) {
            /* Recurse into sub-directory */
            status = walk_machos_in_dir(fullPath, machoFatWalk, recurse);
        } else if (S_ISREG(st.st_mode)) {
            /* Regular file – check for Mach-O magic */
            Fat *fat = fat_init_from_path(fullPath);
            if (fat) {
                status = machoFatWalk(fullPath, fat);
                fat_free(fat);
            }
        }
        /* Symlinks, devices, sockets, etc. are silently ignored */

        free(fullPath);
    }

    if (closedir(dir) != 0 && status == 0)
        status = errno ?: EIO;
    return status;
}

static int directory_collect_untrusted_cdhashes_by_path(const char *directoryPath,
                                                        bool recursive,
                                                        cdhash_t **cdhashesOut,
                                                        uint32_t *cdhashCountOut) {
    if (!directoryPath || !cdhashesOut || !cdhashCountOut)
        return EINVAL;
    *cdhashesOut = NULL;
    *cdhashCountOut = 0;

    __block cdhash_t *cdhashes = NULL;
    __block uint32_t cdhashCount = 0;

    int status = walk_machos_in_dir(
        directoryPath,
        ^int(const char *path, Fat *fat) {
            cdhash_t *thisCdhashes = NULL;
            uint32_t thisCdhashCount = 0;
            int collectionStatus = fat_collect_untrusted_cdhashes(fat, &thisCdhashes, &thisCdhashCount);
            if (collectionStatus != 0) {
                JBLogError("Trust cache directory collection failed path=%s status=%d", path, collectionStatus);
                free(thisCdhashes);
                return collectionStatus;
            }
            if (thisCdhashCount == 0) {
                free(thisCdhashes);
                return 0;
            }

            uint32_t newCdhashCount = 0;
            size_t allocationSize = 0;
            if (__builtin_add_overflow(cdhashCount, thisCdhashCount, &newCdhashCount)
                || __builtin_mul_overflow((size_t)newCdhashCount, sizeof(cdhash_t), &allocationSize)) {
                free(thisCdhashes);
                return EOVERFLOW;
            }

            cdhash_t *newCdhashes = realloc(cdhashes, allocationSize);
            if (!newCdhashes) {
                free(thisCdhashes);
                return ENOMEM;
            }
            cdhashes = newCdhashes;
            memcpy(&cdhashes[cdhashCount], thisCdhashes, sizeof(cdhash_t) * thisCdhashCount);
            cdhashCount = newCdhashCount;
            free(thisCdhashes);
            return 0;
        },
        recursive);

    if (status != 0) {
        free(cdhashes);
        return status;
    }

    *cdhashesOut = cdhashes;
    *cdhashCountOut = cdhashCount;
    return 0;
}

int trustcache_add_file(const char *filePath) {
    cdhash_t *cdhashes = NULL;
    uint32_t cdhashCount = 0;
    int collectionStatus = file_collect_untrusted_cdhashes_by_path(filePath, &cdhashes, &cdhashCount);
    if (collectionStatus != 0)
        return collectionStatus;

    if (cdhashes && cdhashCount > 0) {
        int status = trustcache_append_cdhashes(cdhashes, cdhashCount);
        if (status != 0)
            JBLogError("Trust cache file publish failed path=%s entries=%u status=%d", filePath, cdhashCount, status);
        free(cdhashes);
        return status;
    }

    return 0;
}

int trustcache_add_directory(const char *directoryPath, bool recursive) {
    cdhash_t *cdhashes = NULL;
    uint32_t cdhashCount = 0;

    int collectionStatus = directory_collect_untrusted_cdhashes_by_path(directoryPath,
                                                                        recursive,
                                                                        &cdhashes,
                                                                        &cdhashCount);
    if (collectionStatus != 0)
        return collectionStatus;

    if (cdhashes && cdhashCount > 0) {
        int status = trustcache_append_cdhashes(cdhashes, cdhashCount);
        if (status != 0)
            JBLogError("Trust cache directory publish failed path=%s entries=%u status=%d",
                       directoryPath,
                       cdhashCount,
                       status);
        free(cdhashes);
        return status;
    }

    return 0;
}
