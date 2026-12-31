#include "../signatures.h"
#include "../log.h"
#include "../roothider.h"
#include "../trustcache_runtime.h"

#include <choma/Fat.h>
#include <choma/Host.h>
#include <choma/MachO.h>
#include <mach-o/dyld.h>

#import <Foundation/Foundation.h>
#include <errno.h>
#include <sys/mount.h>
#include <sys/stat.h>

static MachO *fat_find_preferred_slice_matching(Fat *fat, cpu_type_t preferredType, cpu_subtype_t preferredSubtype) {
    cpu_type_t cpuType;
    cpu_subtype_t cpuSubtype;
    if (host_get_cpu_information(&cpuType, &cpuSubtype) != 0) {
        return NULL;
    }
    cpu_type_t typeMask = fat->slicesCount == 1 && fat->slices[0] && fat->slices[0]->archDescriptor.offset == 0
        ? CPU_ARCH_MASK
        : 0;
    if (preferredType != CPU_TYPE_ANY && (preferredType & ~typeMask) != (cpuType & ~typeMask))
        return NULL;
    preferredSubtype &= ~CPU_SUBTYPE_MASK;
    bool anySubtype = preferredSubtype == (CPU_SUBTYPE_ANY & ~CPU_SUBTYPE_MASK);

    MachO *candidateSlice = NULL;

    if ((cpuSubtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E
        && (anySubtype || preferredSubtype == CPU_SUBTYPE_ARM64E)) {
        // New arm64e ABI
        candidateSlice = fat_find_slice(fat, cpuType, CPU_SUBTYPE_ARM64E | CPU_SUBTYPE_ARM64E_ABI_V2);
        if (!candidateSlice) {
            // Old arm64e ABI
            candidateSlice = fat_find_slice(fat, cpuType, CPU_SUBTYPE_ARM64E);
            if (candidateSlice) {
                // If we found an old arm64e slice, make sure this is a library! If it's a binary, skip!!!
                // For binaries the system will fall back to the arm64 slice, which has the CDHash that we want to add
                if (macho_get_filetype(candidateSlice) == MH_EXECUTE)
                    candidateSlice = NULL;
            }
        }
    }

    if (!candidateSlice) {
        // On iOS 15+ the kernels prefers ARM64_V8 to ARM64_ALL
        if (anySubtype || preferredSubtype == CPU_SUBTYPE_ARM64_V8)
            candidateSlice = fat_find_slice(fat, cpuType, CPU_SUBTYPE_ARM64_V8);
        if (!candidateSlice && (anySubtype || preferredSubtype == CPU_SUBTYPE_ARM64_ALL)) {
            candidateSlice = fat_find_slice(fat, cpuType, CPU_SUBTYPE_ARM64_ALL);
        }
    }

    return candidateSlice;
}

MachO *fat_find_preferred_slice(Fat *fat) {
    return fat_find_preferred_slice_matching(fat, CPU_TYPE_ANY, CPU_SUBTYPE_ANY);
}

MachO *fat_find_slice_for_arch_preferences(Fat *fat, const preferredArchInfo *preferredArch) {
    if (!preferredArch || preferredArch->count == 0 || preferredArch->types[0] == 0)
        return fat_find_preferred_slice(fat);

    for (uint32_t i = 0; i < preferredArch->count; i++) {
        cpu_type_t type = preferredArch->types[i];
        if (type == 0)
            return NULL;
        if (type == CPU_TYPE_ANY)
            return fat_find_preferred_slice(fat);
        MachO *slice = fat_find_preferred_slice_matching(fat, type, preferredArch->subtypes[i]);
        if (slice)
            return slice;
    }
    // An explicit list only permits host fallback when it contains CPU_TYPE_ANY.
    return NULL;
}

NSString *resolve_loader_executable_paths(NSString *loadPath, NSString *loaderPath, NSString *mainExecutablePath) {
    if ([loadPath hasPrefix:@"@loader_path/"] || [loadPath isEqualToString:@"@loader_path"]) {
        return [loadPath stringByReplacingCharactersInRange:NSMakeRange(0, sizeof("@loader_path") - 1)
                                                 withString:loaderPath.stringByDeletingLastPathComponent];
    }
    if ([loadPath hasPrefix:@"@executable_path/"] || [loadPath isEqualToString:@"@executable_path"]) {
        return [loadPath stringByReplacingCharactersInRange:NSMakeRange(0, sizeof("@executable_path") - 1)
                                                 withString:mainExecutablePath.stringByDeletingLastPathComponent];
    }
    return nil;
};

NSString *resolve_rpaths(NSString *subpath,
                         NSString *mainExecutablePath,
                         NSArray *rpathStack,
                         NSMutableDictionary<NSString *, NSArray<NSString *> *> *rpathsByLoader) {
    @autoreleasepool {

        NSString *rpathResolvedPath = nil;
        for (NSString *loaderPath in rpathStack.reverseObjectEnumerator) {
            NSArray<NSString *> *rpaths = rpathsByLoader[loaderPath];
            if (!rpaths) {
                NSMutableArray<NSString *> *parsedRpaths = [NSMutableArray array];
                Fat *fat = fat_init_from_path(loaderPath.fileSystemRepresentation);
                if (fat) {
                    MachO *machO = fat_find_preferred_slice(fat);
                    if (machO) {
                        macho_enumerate_rpaths(machO, ^(const char *rpathCString, bool *stop) {
                            NSString *rpath = @(rpathCString);
                            if (rpath)
                                [parsedRpaths addObject:rpath];
                        });
                        rpathsByLoader[loaderPath] = parsedRpaths;
                    }
                    fat_free(fat);
                }
                rpaths = parsedRpaths;
            }

            for (NSString *rpath in rpaths) {
                NSString *possiblePath = [rpath stringByAppendingPathComponent:subpath];
                possiblePath = resolve_loader_executable_paths(possiblePath, loaderPath, mainExecutablePath)
                    ?: possiblePath;
                if (![possiblePath hasPrefix:@"/"]) // dyld only supports relative path in rpath on macOS
                    continue;
                if (_dyld_shared_cache_contains_path(possiblePath.fileSystemRepresentation) ||
                    [[NSFileManager defaultManager] fileExistsAtPath:possiblePath]) {
                    rpathResolvedPath = possiblePath;
                    break;
                }
            }
            if (rpathResolvedPath)
                break;
        }

        return rpathResolvedPath;

    } //autoreleasepool
}

NSString *resolve_load_path(NSString *loadPath,
                            NSString *loaderPath,
                            NSString *mainExecutablePath,
                            NSString *workingDirectory,
                            NSArray *rpathStack,
                            NSMutableDictionary<NSString *, NSArray<NSString *> *> *rpathsByLoader) {
    if (!loadPath)
        return nil;

    if ([loadPath hasPrefix:@"@rpath/"]) {
        return resolve_rpaths([loadPath substringFromIndex:sizeof("@rpath/") - 1],
                              mainExecutablePath,
                              rpathStack,
                              rpathsByLoader);
    }

    NSString *expandedPath = resolve_loader_executable_paths(loadPath, loaderPath, mainExecutablePath);
    if (expandedPath)
        return expandedPath;

    if ([loadPath hasPrefix:@"@"]) { // dyld does not support this path
        return nil;
    }

    if (![loadPath hasPrefix:@"/"]) {
        NSString *resolvedPath = resolve_rpaths(loadPath, mainExecutablePath, rpathStack, rpathsByLoader);
        return resolvedPath ?: (workingDirectory ? [workingDirectory stringByAppendingPathComponent:loadPath] : nil);
    }

    return loadPath;
}

static void recurse_handler(NSString *loadPath,
                            NSString *loaderPath,
                            NSString *mainExecutablePath,
                            NSString *workingDirectory,
                            NSMutableArray *fileCaches,
                            NSMutableArray *rpathStack,
                            NSMutableDictionary<NSString *, NSArray<NSString *> *> *rpathsByLoader,
                            preferredArchInfo *preferredArch,
                            cdhash_t **cdhashesOut,
                            uint32_t *cdhashCountOut) {
    @autoreleasepool {

        bool (^containsCDHash)(cdhash_t) = ^bool(cdhash_t cdhash) {
            for (int index = 0; index < (*cdhashCountOut); index++) {
                if (!memcmp((*cdhashesOut)[index], cdhash, sizeof(cdhash_t))) {
                    return true;
                }
            }
            return false;
        };
        void (^addCDHash)(cdhash_t) = ^(cdhash_t cdhash) {
            (*cdhashCountOut)++;
            (*cdhashesOut) = realloc((*cdhashesOut), (*cdhashCountOut) * sizeof(cdhash_t));
            memcpy((*cdhashesOut)[(*cdhashCountOut) - 1], cdhash, sizeof(cdhash_t));
        };

        NSString *resolvedLoadPath = resolve_load_path(loadPath,
                                                       loaderPath,
                                                       mainExecutablePath,
                                                       workingDirectory,
                                                       rpathStack,
                                                       rpathsByLoader);
        if (!resolvedLoadPath)
            return;

        if (_dyld_shared_cache_contains_path(resolvedLoadPath.fileSystemRepresentation)) {
            return;
        }

        char realFilePath[PATH_MAX] = {0};
        int fileDescriptor = open(resolvedLoadPath.fileSystemRepresentation, O_RDONLY);
        if (fileDescriptor < 0)
            return;
        if (fcntl(fileDescriptor, F_GETPATH, realFilePath) != 0) {
            JBLogError("Failed to get file path for file descriptor %d", fileDescriptor);
            close(fileDescriptor);
            return;
        }
        close(fileDescriptor);

        if (string_has_prefix(realFilePath, "/private/preboot/Cryptexes/")) {
            return;
        }

        if (isRemovableBundlePath(realFilePath) && !hasTrollstoreLiteMarker(realFilePath)) {
            // Ignore ad hoc-signed apps not installed through TrollStore Lite.
            return;
        }

        struct statfs fileSystemInfo;
        int statStatus = statfs(realFilePath, &fileSystemInfo);
        if (statStatus == 0) {
            if (strcmp(fileSystemInfo.f_mntonname, "/") == 0 || strcmp(fileSystemInfo.f_mntonname, "/Developer") == 0) {
                return;
            }
        }

        NSString *realLoadPath = @(realFilePath);

        if ([fileCaches containsObject:realLoadPath]) {
            return; // Already parsed.
        }
        // Add realLoadPath to fileCaches.
        [fileCaches addObject:realLoadPath];

        ensure_jbroot_symlink(realLoadPath.fileSystemRepresentation);

        Fat *fat = fat_init_from_path(realLoadPath.fileSystemRepresentation);
        if (!fat) {
            JBLogError("Failed to parse fat binary at path: %s", realLoadPath.fileSystemRepresentation);
            return;
        }

        MachO *machO = fat_find_slice_for_arch_preferences(fat,
                                                           [loadPath isEqualToString:mainExecutablePath] ? preferredArch
                                                                                                         : NULL);
        if (!machO) {
            JBLogError("Failed to find preferred slice for file: %s", realLoadPath.fileSystemRepresentation);
            fat_free(fat);
            return;
        }

        // Calculate the CDHash and add it to the array.
        bool cdHashWasKnown = true;
        bool isAdHocSigned = false;
        cdhash_t cdHash = {0};
        if (macho_calculate_adhoc_cdhash(machO, cdHash)) {
            isAdHocSigned = true;
            cdHashWasKnown = containsCDHash(cdHash);
            if (!cdHashWasKnown) {
                // Re-signing or RootHide preparation changes the CodeDirectory hash.
                // A live hit skips this slice's preparation, but its dependencies still need scanning.
                bool found = false;
                int queryStatus = trustcache_query_cdhash(cdHash, &found);
                if (queryStatus != 0) {
                    JBLogError(
                        "Trust cache dependency query failed path=%s status=%d action=prepare-and-append-conservatively",
                        realLoadPath.fileSystemRepresentation,
                        queryStatus);
                }
                if (!found) {
                    int randomizationStatus = ensure_randomized_cdhash_for_slice(realLoadPath.fileSystemRepresentation,
                                                                                 machO->archDescriptor.offset,
                                                                                 cdHash);
                    if (randomizationStatus == 0) {
                        if (!containsCDHash(cdHash)) {
                            addCDHash(cdHash);
                        }
                    } else {
                        JBLogError("ensure_randomized_cdhash_for_slice(%llx) failed: %s -> (%d)",
                                   machO->archDescriptor.offset,
                                   realLoadPath.fileSystemRepresentation,
                                   randomizationStatus);
                    }
                }
            }
        }

        if (cdHashWasKnown || // If the CDHash was already known, dependency parsing can be skipped.
            !isAdHocSigned) { // If it was not ad hoc signed, it can also be skipped safely.
            fat_free(fat);
            return;
        }

        // Recurse through all dependencies.
        macho_enumerate_dependencies(
            machO,
            ^(const char *pathCString, uint32_t command, struct dylib *dylib, bool *stop) {
                NSMutableArray *nextChain = rpathStack.mutableCopy;
                [nextChain
                    addObject:realLoadPath]; // Add the current Mach-O to the rpath stack while loading dependencies.

                recurse_handler(@(pathCString),
                                realLoadPath,
                                mainExecutablePath,
                                workingDirectory,
                                fileCaches,
                                nextChain,
                                rpathsByLoader,
                                preferredArch,
                                cdhashesOut,
                                cdhashCountOut);
            });

        fat_free(fat);

    } // autoreleasepool
}

void recurse_collect_untrusted_cdhashes(const char *path,
                                        const char *callerImagePath,
                                        const char *callerExecutablePath,
                                        const char *workingDirectory,
                                        preferredArchInfo *preferredArch,
                                        cdhash_t **cdhashesOut,
                                        uint32_t *cdhashCountOut) {
    if (!callerExecutablePath) {
        callerExecutablePath = path;
    }

    NSMutableArray *rpathStack = [NSMutableArray array];

    [rpathStack addObject:@(callerExecutablePath)]; // Initial rpath stack.

    if (callerImagePath && strcmp(callerImagePath, callerExecutablePath) != 0) {
        [rpathStack addObject:@(callerImagePath)];
    }

    if (!callerImagePath) {
        callerImagePath = path;
    }

    NSMutableArray *fileCaches = [NSMutableArray array];

    NSMutableDictionary<NSString *, NSArray<NSString *> *> *rpathsByLoader = [NSMutableDictionary dictionary];
    recurse_handler(@(path),
                    @(callerImagePath),
                    @(callerExecutablePath),
                    workingDirectory ? @(workingDirectory) : nil,
                    fileCaches,
                    rpathStack,
                    rpathsByLoader,
                    preferredArch,
                    cdhashesOut,
                    cdhashCountOut);
}
