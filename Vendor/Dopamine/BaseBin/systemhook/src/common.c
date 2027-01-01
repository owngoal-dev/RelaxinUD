#include "common.h"
#include "envbuf.h"
#include "private.h"
#include "roothider.h"

#include <dlfcn.h>
#include <errno.h>
#include <libjailbreak/hookd.h>
#include <libjailbreak/jbclient_xpc.h>
#include <libjailbreak/jbserver_domains.h>
#include <libjailbreak/util.h>
#include <libkern/OSCacheControl.h>
#include <mach-o/dyld.h>
#include <paths.h>
#include <sandbox.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <xpc/xpc.h>

bool string_has_prefix(const char *str, const char *prefix) {
    if (!str || !prefix) {
        return false;
    }

    size_t stringLength = strlen(str);
    size_t prefixLength = strlen(prefix);

    if (stringLength < prefixLength) {
        return false;
    }

    return !strncmp(str, prefix, prefixLength);
}

bool string_has_suffix(const char *str, const char *suffix) {
    if (!str || !suffix) {
        return false;
    }

    size_t stringLength = strlen(str);
    size_t suffixLength = strlen(suffix);

    if (stringLength < suffixLength) {
        return false;
    }

    return !strcmp(str + stringLength - suffixLength, suffix);
}

void string_enumerate_components(const char *string,
                                 const char *separator,
                                 void (^enumBlock)(const char *pathString, bool *stop)) {
    char *stringCopy = strdup(string);
    char *curString = strtok(stringCopy, separator);
    while (curString != NULL) {
        bool stop = false;
        enumBlock(curString, &stop);
        if (stop)
            break;
        curString = strtok(NULL, separator);
    }
    free(stringCopy);
}

kSpawnConfig spawn_config_for_executable(const char *path, char *const argv[restrict]) {
    // Blacklist to ensure general system stability
    // I don't like this but for some processes it seems neccessary
    const char *processBlacklist[] = {
        "/System/Library/Frameworks/GSS.framework/Helpers/GSSCred",
        "/System/Library/PrivateFrameworks/DataAccess.framework/Support/dataaccessd",
        "/System/Library/PrivateFrameworks/IDSBlastDoorSupport.framework/XPCServices/IDSBlastDoorService.xpc/IDSBlastDoorService",
        "/System/Library/PrivateFrameworks/MessagesBlastDoorSupport.framework/XPCServices/MessagesAirlockService.xpc/MessagesAirlockService",
        "/System/Library/PrivateFrameworks/MessagesBlastDoorSupport.framework/XPCServices/MessagesBlastDoorService.xpc/MessagesBlastDoorService",
    };
    size_t blacklistCount = sizeof(processBlacklist) / sizeof(processBlacklist[0]);
    for (size_t i = 0; i < blacklistCount; i++) {
        if (!strcmp(processBlacklist[i], path))
            return 0;
    }

    return (kSpawnConfigInject | kSpawnConfigTrust | kSpawnConfigPatchProcess);
}

int __posix_spawn_orig(pid_t *restrict pid,
                       const char *restrict path,
                       struct _posix_spawn_args_desc *desc,
                       char *const argv[restrict],
                       char *const envp[restrict]) {
    return syscall(SYS_posix_spawn, pid, path, desc, argv, envp);
}

int __execve_orig(const char *path, char *const argv[], char *const envp[]) {
    return syscall(SYS_execve, path, argv, envp);
}

// 1. Ensure the binary about to be spawned and all of its dependencies are added to the trust cache.
// 2. Insert "DYLD_INSERT_LIBRARIES=/usr/lib/systemhook.dylib" into all binaries spawned
// 3. Increase Jetsam limit to more sane value (Multipler defined as JETSAM_MULTIPLIER)

static int spawn_exec_hook_common(bool isExec,
                                  const char *path,
                                  char *const argv[restrict],
                                  char *const envp[restrict],
                                  struct _posix_spawn_args_desc *desc,
                                  int (*trustBinary)(const char *path),
                                  double jetsamMultiplier,
                                  int (^orig)(pid_t *pid, char *const envp[restrict])) {
    if (!path) {
        return orig(NULL, envp);
    }

    bool personaFixNeedsResume = true;
    bool personaFixRequested = false;
    int personaFixUid = -1;
    int personaFixGid = -1;
    short personaOriginalSpawnFlags = 0;
    bool personaSpawnFlagsChanged = false;
    struct _posix_spawn_persona_info *personaInfoToRestore = NULL;
    uid_t personaOriginalUid = 0;
    gid_t personaOriginalGid = 0;
    posix_spawnattr_t attr = NULL;
    if (desc)
        attr = desc->attrp;

    kSpawnConfig spawnConfig = spawn_config_for_executable(path, argv);

    if (spawnConfig & kSpawnConfigTrust) {
        // Add the binary to the trust cache if needed.
        trustBinary(path);
    }

    const char *existingLibraryInserts = envbuf_getenv(envp, "DYLD_INSERT_LIBRARIES");
    __block bool systemHookAlreadyInserted = false;
    if (existingLibraryInserts) {
        string_enumerate_components(existingLibraryInserts, ":", ^(const char *existingLibraryInsert, bool *stop) {
            if (!strcmp(existingLibraryInsert, gHookDylibPath)) {
                systemHookAlreadyInserted = true;
            }
        });
    }

    int JBEnvAlreadyInsertedCount = (int)systemHookAlreadyInserted;

    // Check if we can find at least one reason to not insert jailbreak related environment variables
    // In this case we also need to remove pre existing environment variables if they are already set
    bool shouldInsertJBEnv = true;
    bool hasSafeModeVariable = false;
    do {
        if (!(spawnConfig & kSpawnConfigInject)) {
            shouldInsertJBEnv = false;
            break;
        }

        // Check if we can find a _SafeMode or _MSSafeMode variable
        // In this case we do not want to inject anything
        const char *safeModeValue = envbuf_getenv(envp, "_SafeMode");
        const char *msSafeModeValue = envbuf_getenv(envp, "_MSSafeMode");
        if (safeModeValue) {
            if (!strcmp(safeModeValue, "1")) {
                if (!allow_inject_with_safe_mode(path))
                    shouldInsertJBEnv = false;
                hasSafeModeVariable = true;
                break;
            }
        }
        if (msSafeModeValue) {
            if (!strcmp(msSafeModeValue, "1")) {
                if (!allow_inject_with_safe_mode(path))
                    shouldInsertJBEnv = false;
                hasSafeModeVariable = true;
                break;
            }
        }

        int proctype = 0;
        if (posix_spawnattr_getprocesstype_np(&attr, &proctype) == 0) {
            if (proctype == POSIX_SPAWN_PROC_TYPE_DRIVER) {
                // Do not inject hook into DriverKit drivers
                shouldInsertJBEnv = false;
                break;
            }
        }

        if (access(gHookDylibPath, F_OK) != 0) {
            // If the hook dylib doesn't exist, don't try to inject it (would crash the process)
            shouldInsertJBEnv = false;
            break;
        }
    } while (0);

    uint8_t *attrStruct = (uint8_t *)attr;
    if (attrStruct) {
        // If systemhook is being injected and jetsam limits are set, increase them by a factor of jetsamMultiplier
        if (shouldInsertJBEnv) {
            if (jetsamMultiplier == 0 || isnan(jetsamMultiplier))
                jetsamMultiplier = 3; // default value (3x)
            if (jetsamMultiplier > 1) {
                int activeMemoryLimit = *(int *)(attrStruct + POSIX_SPAWNATTR_OFF_MEMLIMIT_ACTIVE);
                if (activeMemoryLimit != -1) {
                    *(int *)(attrStruct + POSIX_SPAWNATTR_OFF_MEMLIMIT_ACTIVE) = activeMemoryLimit * jetsamMultiplier;
                }
                int inactiveMemoryLimit = *(int *)(attrStruct + POSIX_SPAWNATTR_OFF_MEMLIMIT_INACTIVE);
                if (inactiveMemoryLimit != -1) {
                    *(int *)(attrStruct + POSIX_SPAWNATTR_OFF_MEMLIMIT_INACTIVE) = inactiveMemoryLimit
                        * jetsamMultiplier;
                }
            }
        }

        // On iOS 17.6 Apple neutered persona overwrites from non-root to root.
        // Since jailbreak infra relies on this, we need to reenable it via our patches
        // Spawn the process suspended, modify its ucred to the desired UID/GID, and resume it.
        if (__builtin_available(iOS 17.6, *)) {
            short flags = 0;
            int flagsStatus = posix_spawnattr_getflags(&attr, &flags);
            if (flagsStatus == 0 && getuid() != 0) {
                struct _posix_spawn_persona_info *personaInfo = NULL;
                if (desc && desc->persona_info && desc->persona_info_size >= sizeof(*personaInfo)) {
                    personaInfo = desc->persona_info;
                }
                if (!personaInfo) {
                    personaInfo =
                        *(struct _posix_spawn_persona_info **)(attrStruct + POSIX_SPAWNATTR_OFF_PERSONA);
                }
                if (personaInfo) {
                    if (personaInfo->pspi_id == 99 && (personaInfo->pspi_flags & POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE)) {
                        if (personaInfo->pspi_flags & POSIX_SPAWN_PERSONA_UID) {
                            personaFixUid = personaInfo->pspi_uid;
                        }
                        if (personaInfo->pspi_flags & POSIX_SPAWN_PERSONA_GID) {
                            personaFixGid = personaInfo->pspi_gid;
                        }
                    }
                }

                if (personaFixUid == 0 || personaFixGid == 0) {
                    if (isExec || (flags & POSIX_SPAWN_SETEXEC)) {
                        SYSTEMHOOK_LOG_ERROR("persona root patch rejected for SETEXEC path=%s", path);
                        return ENOTSUP;
                    }
                    if (personaFixGid == 0 && personaFixUid != 0) {
                        SYSTEMHOOK_LOG_ERROR("persona root patch rejected for gid-only request " "path=%s uid=%d gid=%d",
                                             path,
                                             personaFixUid,
                                             personaFixGid);
                        return ENOTSUP;
                    }
                    if (!shouldInsertJBEnv) {
                        SYSTEMHOOK_LOG_ERROR(
                            "persona root patch rejected because SystemHook " "is unavailable path=%s uid=%d gid=%d",
                            path,
                            personaFixUid,
                            personaFixGid);
                        return ENOTSUP;
                    }

                    personaFixRequested = true;
                    personaInfoToRestore = personaInfo;
                    personaOriginalUid = personaInfo->pspi_uid;
                    personaOriginalGid = personaInfo->pspi_gid;
                    personaOriginalSpawnFlags = flags;

                    // Revert any request to become root back to mobile
                    // Otherwise posix_spawn will straight up fail
                    if (personaFixUid == 0)
                        personaInfo->pspi_uid = 501;
                    if (personaFixGid == 0)
                        personaInfo->pspi_gid = 501;

                    if (flags & POSIX_SPAWN_START_SUSPENDED) {
                        personaFixNeedsResume = false;
                    } else {
                        int suspendStatus = posix_spawnattr_setflags(&attr, flags | POSIX_SPAWN_START_SUSPENDED);
                        if (suspendStatus != 0) {
                            personaInfo->pspi_uid = personaOriginalUid;
                            personaInfo->pspi_gid = personaOriginalGid;
                            return suspendStatus;
                        }
                        personaSpawnFlagsChanged = true;
                    }
                }
            }
        }

        // Relaxin drops only its effective UID at startup, retaining saved root for privileged app actions.
        if (getpid() == 1 && path && is_removable_bundle_path(path) && is_relaxin_executable_path(path)) {
            posix_spawnattr_set_persona_np(&attr, 99, POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE);
            posix_spawnattr_set_persona_uid_np(&attr, 0);
            posix_spawnattr_set_persona_gid_np(&attr, 0);
        }
    }

    int r = -1;

    pid_t childPid = -1;

    if (!personaFixRequested
        && ((shouldInsertJBEnv && JBEnvAlreadyInsertedCount == 1)
            || (!shouldInsertJBEnv && JBEnvAlreadyInsertedCount == 0 && !hasSafeModeVariable))) {
        // we're already good, just call orig
        r = orig(&childPid, envp);
    } else {
        // the state we want to be in is not the state we are in right now

        char **envc = envbuf_mutcopy(envp);

        if (shouldInsertJBEnv) {
            if (!systemHookAlreadyInserted) {
                char newLibraryInsert[strlen(gHookDylibPath)
                                      + (existingLibraryInserts ? (strlen(existingLibraryInserts) + 1) : 0) + 1];
                strcpy(newLibraryInsert, gHookDylibPath);
                if (existingLibraryInserts) {
                    strcat(newLibraryInsert, ":");
                    strcat(newLibraryInsert, existingLibraryInserts);
                }
                envbuf_setenv(&envc, "DYLD_INSERT_LIBRARIES", newLibraryInsert);
            }
        } else {
            if (systemHookAlreadyInserted && existingLibraryInserts) {
                if (!strcmp(existingLibraryInserts, gHookDylibPath)) {
                    envbuf_unsetenv(&envc, "DYLD_INSERT_LIBRARIES");
                } else {
                    char *newLibraryInsert = malloc(strlen(existingLibraryInserts) + 1);
                    newLibraryInsert[0] = '\0';

                    __block bool first = true;
                    string_enumerate_components(existingLibraryInserts,
                                                ":",
                                                ^(const char *existingLibraryInsert, bool *stop) {
                                                    if (strcmp(existingLibraryInsert, gHookDylibPath) != 0) {
                                                        if (first) {
                                                            strcpy(newLibraryInsert, existingLibraryInsert);
                                                            first = false;
                                                        } else {
                                                            strcat(newLibraryInsert, ":");
                                                            strcat(newLibraryInsert, existingLibraryInsert);
                                                        }
                                                    }
                                                });
                    envbuf_setenv(&envc, "DYLD_INSERT_LIBRARIES", newLibraryInsert);

                    free(newLibraryInsert);
                }
            }
            envbuf_unsetenv(&envc, "_SafeMode");
            envbuf_unsetenv(&envc, "_MSSafeMode");
        }

        r = orig(&childPid, envc);

        envbuf_free(envc);
    }

    if (personaInfoToRestore) {
        personaInfoToRestore->pspi_uid = personaOriginalUid;
        personaInfoToRestore->pspi_gid = personaOriginalGid;
    }
    if (personaSpawnFlagsChanged) {
        (void)posix_spawnattr_setflags(&attr, personaOriginalSpawnFlags);
    }

    if (r != 0 || !personaFixRequested)
        return r;
    if (childPid <= 0)
        return ECHILD;

    int patchStatus = jbclient_persona_fix(childPid, personaFixUid, personaFixGid, personaFixNeedsResume);
    if (patchStatus != 0) {
        SYSTEMHOOK_LOG_ERROR("persona root patch failed child=%d uid=%d gid=%d resume=%u status=%d path=%s",
                             childPid,
                             personaFixUid,
                             personaFixGid,
                             personaFixNeedsResume,
                             patchStatus,
                             path);
        if (kill(childPid, SIGKILL) == 0) {
            while (waitpid(childPid, NULL, 0) < 0 && errno == EINTR) {
            }
        } else {
            (void)waitpid(childPid, NULL, WNOHANG);
        }
        return patchStatus > 0 ? patchStatus : EACCES;
    }

    SYSTEMHOOK_LOG_DEBUG("persona root patch complete child=%d uid=%d gid=%d resume=%u path=%s",
                         childPid,
                         personaFixUid,
                         personaFixGid,
                         personaFixNeedsResume,
                         path);

    return r;
}

int posix_spawn_hook_shared(pid_t *restrict pid,
                            const char *restrict path,
                            struct _posix_spawn_args_desc *desc,
                            char *const argv[restrict],
                            char *const envp[restrict],
                            void *orig,
                            int (*trustBinary)(const char *path),
                            int (*set_process_debugged)(uint64_t pid, bool fullyDebugged),
                            double jetsamMultiplier) {
    int (*posix_spawn_orig)(pid_t *restrict,
                            const char *restrict,
                            struct _posix_spawn_args_desc *,
                            char *const[restrict],
                            char *const[restrict]) = orig;

    int r = spawn_exec_hook_common(false,
                                   path,
                                   argv,
                                   envp,
                                   desc,
                                   trustBinary,
                                   jetsamMultiplier,
                                   ^int(pid_t *pidOut, char *const envp_patched[restrict]) {
                                       int rr = posix_spawn_orig(pid ?: pidOut, path, desc, argv, envp_patched);
                                       if (rr == 0 && pid && pidOut) {
                                           *pidOut = *pid;
                                       }
                                       return rr;
                                   });

    if (r == 0 && pid && desc) {
        posix_spawnattr_t attr = desc->attrp;
        short flags = 0;
        if (posix_spawnattr_getflags(&attr, &flags) == 0) {
            if (flags & POSIX_SPAWN_START_SUSPENDED) {
                // If something spawns a process as suspended, ensure mapping invalid pages in it is possible
                // Normally it would only be possible after systemhook.dylib enables it
                // Fixes Frida issues
                set_process_debugged(*pid, false);
            }
        }
    }

    return r;
}

int execve_hook_shared(const char *path,
                       char *const argv[],
                       char *const envp[],
                       void *orig,
                       int (*trustBinary)(const char *path)) {
    int (*execve_orig)(const char *, char *const[], char *const[]) = orig;

    int r = spawn_exec_hook_common(true,
                                   path,
                                   argv,
                                   envp,
                                   NULL,
                                   trustBinary,
                                   0,
                                   ^int(pid_t *pidOut, char *const envp_patched[restrict]) {
                                       return execve_orig(path, argv, envp_patched);
                                   });

    return r;
}

#if RELAXIN_LEGACY_FRIDA_HOOKS
kern_return_t vm_allocate_nearby(vm_map_t targetTask,
                                 vm_address_t fromArea,
                                 vm_size_t fromAreaSize,
                                 vm_address_t *address,
                                 vm_size_t size,
                                 uint64_t limit) {
    if (fromArea == 0 || fromAreaSize == 0 || !address || size == 0 || vm_page_size == 0 || size % vm_page_size != 0
        || limit <= fromAreaSize / 2)
        return KERN_NO_SPACE;

    vm_address_t areaEnd = 0;
    if (__builtin_add_overflow(fromArea, fromAreaSize, &areaEnd))
        return KERN_NO_SPACE;

    vm_address_t upperBase = areaEnd - areaEnd % vm_page_size;
    bool hasLowerBase = fromArea >= size;
    vm_address_t lowerBase = hasLowerBase ? fromArea - size : 0;
    lowerBase -= lowerBase % vm_page_size;
    vm_address_t lowerEnd = 0;
    if (hasLowerBase && __builtin_add_overflow(lowerBase, size, &lowerEnd))
        return KERN_NO_SPACE;

    uint64_t realLimit = limit - fromAreaSize / 2;
    uint64_t skip[2] = {0, 0};
    for (uint64_t offset = 0; offset < realLimit; offset += MIN((uint64_t)vm_page_size, realLimit - offset)) {
        for (unsigned int side = 0; side < 2; side++) {
            if (offset < skip[side])
                continue;

            bool lower = side != 0;
            vm_address_t candidate = 0;
            if (lower) {
                if (!hasLowerBase || offset > lowerBase)
                    continue;
                candidate = lowerBase - offset;
            } else if (__builtin_add_overflow(upperBase, offset, &candidate)) {
                skip[side] = UINT64_MAX;
                continue;
            }

            mach_vm_address_t candidateEnd = 0;
            if (__builtin_add_overflow(candidate, size, &candidateEnd)) {
                skip[side] = UINT64_MAX;
                continue;
            }

            mach_vm_address_t regionAddress = candidate;
            mach_vm_size_t regionSize = 0;
            natural_t depth = 0;
            vm_region_submap_info_data_64_t info;
            mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
            kern_return_t status = mach_vm_region_recurse(targetTask,
                                                          &regionAddress,
                                                          &regionSize,
                                                          &depth,
                                                          (vm_region_recurse_info_t)&info,
                                                          &count);
            mach_vm_address_t regionEnd = 0;
            if (status == KERN_SUCCESS && regionSize != 0
                && !__builtin_add_overflow(regionAddress, regionSize, &regionEnd) && regionAddress < candidateEnd
                && regionEnd > candidate) {
                skip[side] = lower ? lowerEnd - regionAddress : regionEnd - upperBase;
                continue;
            }

            status = vm_allocate(targetTask, &candidate, size, VM_FLAGS_FIXED);
            if (status == KERN_SUCCESS) {
                *address = candidate;
                return status;
            }
        }
    }

    return KERN_NO_SPACE;
}

__attribute__((noinline, naked)) volatile void *get_tpidrr0_el0(void) {
    __asm("mrs x0, tpidrro_el0");
    __asm("ret");
}
#endif

kern_return_t litehook_hook_memory_hookd(void *target, void *source, size_t sourceSize) {
    kern_return_t status = hookd_hook(mach_task_self_, (uint64_t)target, source, sourceSize);
    if (status == KERN_SUCCESS)
        sys_icache_invalidate(target, sourceSize);
    return status;
}

kern_return_t mach_vm_protect_fixed(mach_port_name_t task,
                                    mach_vm_address_t address,
                                    mach_vm_size_t size,
                                    boolean_t setMaximum,
                                    vm_prot_t newProtection) {
    if ((newProtection & VM_PROT_EXECUTE) || (newProtection & VM_PROT_COPY))
        return hookd_vm_protect(task, address, size, setMaximum, newProtection);

    kern_return_t status = _kernelrpc_mach_vm_protect_trap(task, address, size, setMaximum, newProtection);
    if (status == MACH_SEND_INVALID_DEST)
        status = _kernelrpc_mach_vm_protect(task, address, size, setMaximum, newProtection);
    return status;
}
