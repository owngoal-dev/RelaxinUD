#import <Foundation/Foundation.h>

#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <libgen.h>
#include <libproc.h>
#include <mach-o/dyld.h>
#include <sandbox.h>
#include <signal.h>
#include <spawn.h>
#include <sys/mount.h>
#include <sys/proc.h>
#include <sys/proc_info.h>
#include <xpc/xpc.h>

#include "../codesign.h"
#include "../info.h"
#include "../libjailbreak.h"
#include "../log.h"
#include "../status.h"
#include "../trustcache_diag.h"
#include "../trustcache_runtime.h"
#include "common.h"
#include "jailbreakd.h"

bool gLaunchdHookFirstLoad = false;

// To replace dyld patch, make dyld respect DYLD_ environment variables
int proc_patch_csflags(pid_t pid) {
    uint64_t proc = proc_find(pid);
    if (!proc) {
        JBLogError("proc_patch_csflags: process lookup failed pid=%d", pid);
        return -1;
    }

    int ret = proc_csflags_set(proc, CS_GET_TASK_ALLOW);
    if (ret != 0) {
        JBLogError("proc_patch_csflags: CS_GET_TASK_ALLOW update failed pid=%d proc=0x%llx status=%d",
                   pid,
                   (unsigned long long)proc,
                   ret);
        proc_rele(proc);
        return ret;
    }

    proc_rele(proc);
    return 0;
}

#define P_LTRACED       0x00000400      /* */
#define P_LNOATTACH     0x00001000      /* */

bool proc_cantrace(pid_t pid) {
    uint64_t proc = proc_find(pid);
    if (proc == 0) {
        return false;
    }
    uint64_t lflagOffset = koffsetof(proc, flag) + 4;
    uint32_t lflag = kread32(proc + lflagOffset);
    bool canTrace = (lflag & (P_LTRACED | P_LNOATTACH)) == 0;
    proc_rele(proc);
    return canTrace;
}

pid_t proc_get_ppid(pid_t pid) {
    struct proc_bsdinfo procInfo;
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &procInfo, sizeof(procInfo)) != sizeof(procInfo)) {
        return -1;
    }
    return procInfo.pbi_ppid;
}

// #define PROC_PIDPATHINFO_MAXSIZE        (4*MAXPATHLEN)
char *proc_get_path(pid_t pid, char buffer[PATH_MAX]) {
    static char __thread threadBuffer[PATH_MAX];
    if (!buffer)
        buffer = threadBuffer;
    int ret = proc_pidpath(pid, buffer, PATH_MAX); /* proc_pidpath is not always reliable, 
    it will return ENOENT if the original executable file of a running process is removed from disk (e.g.  upgrading/reinstalling a package) */
    if (ret <= 0)
        return NULL;
    return buffer;
}

struct proc_uniqidentifierinfo {
    uint8_t p_uuid[16];   /* UUID of the main executable */
    uint64_t p_uniqueid;  /* 64 bit unique identifier for process */
    uint64_t p_puniqueid; /* unique identifier for process's parent */
    int32_t p_idversion;  /* pid version */
    uint32_t p_reserve2;  /* reserved for future use */
    uint64_t p_reserve3;  /* reserved for future use */
    uint64_t p_reserve4;  /* reserved for future use */
};

#define PROC_PIDUNIQIDENTIFIERINFO      17
#define PROC_PIDUNIQIDENTIFIERINFO_SIZE (sizeof(struct proc_uniqidentifierinfo))

int proc_get_pidversion(pid_t pid) {
    struct proc_uniqidentifierinfo uniqueIdentifierInfo = {0};
    int ret = proc_pidinfo(pid, PROC_PIDUNIQIDENTIFIERINFO, 0, &uniqueIdentifierInfo, sizeof(uniqueIdentifierInfo));
    if (ret <= 0) {
        return 0;
    }
    return uniqueIdentifierInfo.p_idversion;
}

uint64_t proc_get_uniqueid(pid_t pid) {
    struct proc_uniqidentifierinfo uniqueIdentifierInfo = {0};
    int ret = proc_pidinfo(pid, PROC_PIDUNIQIDENTIFIERINFO, 0, &uniqueIdentifierInfo, sizeof(uniqueIdentifierInfo));
    if (ret <= 0) {
        return 0;
    }
    return uniqueIdentifierInfo.p_uniqueid;
}

int proc_paused(pid_t pid, bool *paused) {
    *paused = false;

    struct proc_bsdinfo procInfo = {0};
    int ret = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &procInfo, sizeof(procInfo));
    if (ret != sizeof(procInfo)) {
        return -1;
    }

    if (procInfo.pbi_status == SSTOP) {
        *paused = true;
    } else if (procInfo.pbi_status != SRUN) {
        return -1;
    }

    return 0;
}

int unrestrict(pid_t pid, int (*callback)(pid_t), bool resume) {
    while (true) {
        bool paused = false;
        if (proc_paused(pid, &paused) != 0) {
            JBLogError("Failed to check if process(%d) is paused", pid);
            return -1;
        }
        if (paused) {
            // Wait for the process to be fully initialized (new task IPC enabling, csflags updating, etc.).
            usleep(100 * 1000);
            break;
        }
        usleep(10 * 1000);
    }

    int ret = callback(pid);
    if (ret != 0) {
        JBLogError("Failed to invoke callback for process %d: %d", pid, ret);
        return ret;
    }

    if (resume)
        kill(pid, SIGCONT);

    return 0;
}

int roothide_patch_proc(pid_t pid) {
    int ret = proc_patch_csflags(pid);
    if (ret != 0) {
        char path[PATH_MAX] = {0};
        const char *processPath = proc_get_path(pid, path);
        JBLogError("roothide_patch_proc: preparation failed pid=%d path=%s status=%d",
                   pid,
                   processPath ?: "<unavailable>",
                   ret);
    }
    return ret;
}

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

#define APP_PATH_PREFIX "/private/var/containers/Bundle/Application/"

char *getAppUUIDPath(const char *path) {
    if (!path)
        return NULL;

    char absolutePath[PATH_MAX];
    if (!realpath(path, absolutePath))
        return NULL;

    if (strncmp(absolutePath, APP_PATH_PREFIX, sizeof(APP_PATH_PREFIX) - 1) != 0)
        return NULL;

    char *p1 = absolutePath + sizeof(APP_PATH_PREFIX) - 1;
    char *p2 = strchr(p1, '/');
    if (!p2)
        return NULL;

    //is normal app or jailbroken app/daemon?
    if ((p2 - p1) != (sizeof("xxxxxxxx-xxxx-xxxx-yxxx-xxxxxxxxxxxx") - 1))
        return NULL;

    *p2 = '\0';

    return strdup(absolutePath);
}

bool isRemovableBundlePath(const char *path) {
    const char *uuidPath = getAppUUIDPath(path);
    if (!uuidPath)
        return false;
    free((void *)uuidPath);
    return true;
}

bool hasTrollstoreLiteMarker(const char *path) {
    char *uuidPath = getAppUUIDPath(path);
    if (!uuidPath)
        return false;

    char *markerPath = NULL;
    asprintf(&markerPath, "%s/_TrollStoreLite", uuidPath);

    int ret = access(markerPath, F_OK);

    free((void *)markerPath);
    free((void *)uuidPath);

    return ret == 0;
}

// {jbroot}/var/... realpath()s out to /var; this is not a jailbreak-root test.
bool isSubPathOf(const char *child, const char *parent) {
    char realChild[PATH_MAX] = {0};
    char realParent[PATH_MAX] = {0};

    if (!realpath(child, realChild))
        return false;
    if (!realpath(parent, realParent))
        return false;

    if (!string_has_prefix(realChild, realParent))
        return false;

    return realChild[strlen(realParent)] == '/';
}

void ensure_jbroot_symlink(const char *filepath) {
    if (access(filepath, F_OK) != 0)
        return;

    char realFilePath[PATH_MAX] = {0};
    if (!realpath(filepath, realFilePath))
        return;

    char realDirectoryPath[PATH_MAX + 1] = {0};
    dirname_r(realFilePath, realDirectoryPath);
    if (realDirectoryPath[0] && realDirectoryPath[strlen(realDirectoryPath) - 1] != '/') {
        strlcat(realDirectoryPath, "/", sizeof(realDirectoryPath));
    }

    char jailbreakRootPath[PATH_MAX + 1] = {0};
    assert(realpath(JBROOT_PATH("/"), jailbreakRootPath) != NULL);
    if (jailbreakRootPath[0] && jailbreakRootPath[strlen(jailbreakRootPath) - 1] != '/') {
        strlcat(jailbreakRootPath, "/", sizeof(jailbreakRootPath));
    }

    if (strncmp(realDirectoryPath, jailbreakRootPath, strlen(jailbreakRootPath)) != 0) {
        return;
    }

    struct stat jailbreakRootAttributes;
    assert(stat(jailbreakRootPath, &jailbreakRootAttributes) == 0);

    char symlinkPath[PATH_MAX];
    snprintf(symlinkPath, sizeof(symlinkPath), "%s/.jbroot", realDirectoryPath);

    struct stat symlinkAttributes;
    if (lstat(symlinkPath, &symlinkAttributes) == 0) {
        if (S_ISLNK(symlinkAttributes.st_mode)) {
            if (stat(symlinkPath, &symlinkAttributes) == 0) {
                if (symlinkAttributes.st_dev == jailbreakRootAttributes.st_dev
                    && symlinkAttributes.st_ino == jailbreakRootAttributes.st_ino)
                    return;
            }

            assert(unlink(symlinkPath) == 0);

        } else {
            //not a symlink? just let it go
            return;
        }
    }

    if (symlink(jailbreakRootPath, symlinkPath) != 0) {
        JBLogError("Symlink creation failed at %s", symlinkPath);
    }
}

char *generate_sandbox_extensions(audit_token_t *processToken, bool writable) {
    char *sandboxExtensionsOut = NULL;

    char jailbreakRootBase[PATH_MAX];
    char jailbreakRootWritable[PATH_MAX];
    snprintf(jailbreakRootBase,
             sizeof(jailbreakRootBase),
             "/private/var/containers/Bundle/Application/.jbroot-%016llX/",
             jbinfo(jbrand));
    snprintf(jailbreakRootWritable,
             sizeof(jailbreakRootWritable),
             "/private/var/mobile/Containers/Shared/AppGroup/.jbroot-%016llX/",
             jbinfo(jbrand));

    char *fileClass = writable ? "com.apple.app-sandbox.read-write" : "com.apple.app-sandbox.read";
    char *extension1 = sandbox_extension_issue_file_to_process(fileClass, jailbreakRootWritable, 0, *processToken);

    char *extension2 = sandbox_extension_issue_file_to_process("com.apple.app-sandbox.read",
                                                               jailbreakRootBase,
                                                               0,
                                                               *processToken);
    char *extension3 = sandbox_extension_issue_file_to_process("com.apple.sandbox.executable",
                                                               jailbreakRootBase,
                                                               0,
                                                               *processToken);

    if (extension1 && extension2 && extension3) {
        asprintf(&sandboxExtensionsOut, "%s|%s|%s", extension1, extension2, extension3);
    }

    if (extension1)
        free(extension1);
    if (extension2)
        free(extension2);
    if (extension3)
        free(extension3);

    return sandboxExtensionsOut;
}

static int randomize_and_publish_basebin_trustcache(const char *basebinPath, bool bootstrap) {
    if (bootstrap)
        trustcache_diag_reset();
    if (!basebinPath) {
        if (bootstrap)
            trustcache_diag_record_failure("basebin.invalid_path", EINVAL, "path=null");
        return EINVAL;
    }

    bool requiresHookd = false;
    if (__builtin_available(iOS 19.0, *))
        requiresHookd = true;

    cdhash_t *baseBinCDHashes = NULL;
    uint32_t baseBinCDHashCount = 0;
    uint32_t regularFileCount = 0;
    uint32_t skippedNonMachOCount = 0;
    uint32_t unexpectedFailureCount = 0;

    NSDirectoryEnumerator<NSURL *> *directoryEnumerator = [[NSFileManager defaultManager]
                   enumeratorAtURL:[NSURL fileURLWithPath:@(basebinPath)]
        includingPropertiesForKeys:nil
                           options:0
                      errorHandler:nil];
    if (!directoryEnumerator) {
        if (bootstrap)
            trustcache_diag_record_failure("basebin.enumerate", ENOENT, "path=%s", basebinPath);
        return ENOENT;
    }
    for (NSURL *fileURL in directoryEnumerator) {
        NSNumber *isFile = nil;
        [fileURL getResourceValue:&isFile forKey:NSURLIsRegularFileKey error:nil];
        if (!isFile || !isFile.boolValue)
            continue;
        if (!requiresHookd && directoryEnumerator.level == 1 && [fileURL.lastPathComponent isEqualToString:@"hookd"])
            continue;

        regularFileCount++;
        const char *filePath = fileURL.path.fileSystemRepresentation;
        cdhash_t cdhash = {0};
        errno = 0;
        if (ensure_randomized_cdhash(filePath, cdhash) == 0) {
            if (baseBinCDHashCount == UINT32_MAX) {
                free(baseBinCDHashes);
                return EOVERFLOW;
            }
            cdhash_t *resized = realloc(baseBinCDHashes, (baseBinCDHashCount + 1) * sizeof(cdhash_t));
            if (!resized) {
                free(baseBinCDHashes);
                return ENOMEM;
            }
            baseBinCDHashes = resized;
            memcpy(&baseBinCDHashes[baseBinCDHashCount], cdhash, sizeof(cdhash_t));
            baseBinCDHashCount++;
        } else {
            int fileStatus = errno > 0 ? errno : ENOEXEC;
            if (fileStatus == ENOEXEC) {
                skippedNonMachOCount++;
            } else {
                unexpectedFailureCount++;
                if (bootstrap && unexpectedFailureCount <= 3) {
                    trustcache_diag_append("basebin_file_warn",
                                           "file=%s status=%s detail=%s",
                                           fileURL.lastPathComponent.UTF8String ?: "(unknown)",
                                           jbstatus_string(fileStatus),
                                           trustcache_diag_signature_failure());
                }
            }
        }
    }

    if (bootstrap) {
        trustcache_diag_append("basebin_scan",
                               "requires_hookd=%d regular=%u hashed=%u non_macho=%u warn=%u",
                               requiresHookd,
                               regularFileCount,
                               baseBinCDHashCount,
                               skippedNonMachOCount,
                               unexpectedFailureCount);
    }

    if (!baseBinCDHashes) {
        if (bootstrap) {
            trustcache_diag_record_failure("basebin.scan_empty",
                                           ENOEXEC,
                                           "path=%s regular=%u non_macho=%u warn=%u",
                                           basebinPath,
                                           regularFileCount,
                                           skippedNonMachOCount,
                                           unexpectedFailureCount);
        }
        return ENOEXEC;
    }

    if ((size_t)baseBinCDHashCount > SIZE_MAX / sizeof(trustcache_entry_v1)) {
        free(baseBinCDHashes);
        return EOVERFLOW;
    }
    trustcache_entry_v1 *basebinEntries = calloc(baseBinCDHashCount, sizeof(*basebinEntries));
    if (!basebinEntries) {
        free(baseBinCDHashes);
        return ENOMEM;
    }
    for (uint32_t index = 0; index < baseBinCDHashCount; index++) {
        memcpy(basebinEntries[index].hash, baseBinCDHashes[index], sizeof(cdhash_t));
        basebinEntries[index].hash_type = 2;
    }
    free(baseBinCDHashes);

    cdhash_t requiredHashes[4] = {{0}};
    static const char *const requiredNames[] = {
        "jbctl",
        "opainject",
        "launchdhook.dylib",
        "hookd",
    };
    size_t requiredCount = requiresHookd ? 4 : 3;
    if (bootstrap) {
        for (size_t index = 0; index < requiredCount; index++) {
            size_t pathSize = 0;
            if (__builtin_add_overflow(strlen(basebinPath), strlen(requiredNames[index]), &pathSize)
                || __builtin_add_overflow(pathSize, 2, &pathSize)) {
                free(basebinEntries);
                return EOVERFLOW;
            }
            char *path = malloc(pathSize);
            if (!path) {
                free(basebinEntries);
                return ENOMEM;
            }
            snprintf(path, pathSize, "%s/%s", basebinPath, requiredNames[index]);
            errno = 0;
            int hashStatus = ensure_randomized_cdhash(path, requiredHashes[index]);
            int savedErrno = errno;
            free(path);
            if (hashStatus != 0) {
                int failStatus = savedErrno > 0 ? savedErrno : ENOEXEC;
                trustcache_diag_record_failure("basebin.required_hash",
                                               failStatus,
                                               "index=%zu file=%s detail=%s",
                                               index,
                                               requiredNames[index],
                                               trustcache_diag_signature_failure());
                free(basebinEntries);
                return failStatus;
            }
        }
        trustcache_diag_append("basebin_required",
                               requiresHookd ? "0:jbctl,1:opainject,2:launchdhook.dylib,3:hookd"
                                             : "0:jbctl,1:opainject,2:launchdhook.dylib");
    }

    int status = bootstrap ? trustcache_bootstrap_append_entries(basebinEntries,
                                                                 baseBinCDHashCount,
                                                                 requiredHashes,
                                                                 (uint32_t)requiredCount)
                           : trustcache_append_entries(basebinEntries, baseBinCDHashCount);
    free(basebinEntries);
    return status > 0 ? status : (status == 0 ? 0 : EIO);
}

int randomizeAndBootstrapBasebinTrustcache(const char *basebinPath) {
    return randomize_and_publish_basebin_trustcache(basebinPath, true);
}

int randomizeAndAppendBasebinTrustcache(const char *basebinPath) {
    return randomize_and_publish_basebin_trustcache(basebinPath, false);
}

kern_return_t bootstrap_look_up(mach_port_t port, const char *service, mach_port_t *serverPort);

bool isOtherJailbreakActive(bool postExploit) {
    (void)postExploit;

    if (!jbclient_roothide_jailbroken()) {
        // it works even rootless dopamine 2.x is hidden
        const char *rootPath = jbclient_get_jbroot();
        if (rootPath && strlen(rootPath) > 0) {
            return true; // rootless dopamine 2.x
        }
    }

    struct statfs fs = {0};
    int sfsret = statfs("/usr/lib", &fs);
    // not work when rootless dopamine 2.x is hidden
    if (sfsret == 0 && strcmp(fs.f_mntonname, "/usr/lib") == 0) {
        return true; // rootless dopamine
    }

    if (access("/dev/md0", F_OK) == 0) {
        return true; // rootless palera1n
    }

    if (access("/dev/rmd0", F_OK) == 0) {
        return true; // rootless palera1n
    }

    // not work in sandbox
    char pathbuf[PATH_MAX] = {0};
    int ret = proc_pidpath(1, pathbuf, sizeof(pathbuf));
    if (ret > 0) {
        if (strcmp(pathbuf, "/sbin/launchd") != 0) {
            return true; // RootHide Bootstrap or NathanLR
        }
    } else {
        JBLogError("proc_pidpath failed for PID 1: %d", ret);
        assert(!postExploit);
        // return true;
    }

    // not work in sandbox
    mach_port_t port = MACH_PORT_NULL;
    kern_return_t kr = bootstrap_look_up(bootstrap_port, "com.opa334.jailbreakd", &port);
    if (kr == KERN_SUCCESS) {
        return true; // RootHide Dopamine 1.x
    }

    // Detect RootHide Dopamine 1.x in the sandbox.
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        if (strncmp(_dyld_get_image_name(i), "/usr/lib/systemhook-", sizeof("/usr/lib/systemhook-") - 1) == 0) {
            return true;
        }
    }

    return false;
}

#define RB_QUICK	0x400
#define RB_PANIC	0x800
#define RB2_USERREBOOT (0x2000000000000000llu)
int reboot_np(int howto, const char *message);

void launchd_panic(const char *fmt, ...) {
    char *reason = NULL;

    va_list args;
    va_start(args, fmt);
    vasprintf(&reason, fmt, args);
    va_end(args);

    JBLogError("launchd panic: %s", reason);
    reboot_np(RB_QUICK | RB_PANIC, reason);
    __asm("brk #0x1234");
    _exit(0);
}

static bool execPatchEnabled = true;

void exec_set_patch(bool enabled) {
    execPatchEnabled = enabled;
}

int exec_cmd_roothide_spawn(pid_t *pidp,
                            const char *path,
                            const posix_spawn_file_actions_t *fap,
                            const posix_spawnattr_t *attrp,
                            char *const argv[],
                            char *const envp[]) {
    posix_spawnattr_t attr = NULL;
    if (!attrp) {
        posix_spawnattr_init(&attr);
        attrp = &attr;
    }

    bool needPatchChild = execPatchEnabled;
    if (dlopen("systemhook.dylib", RTLD_NOLOAD)) {
        /*
         * If systemhook is loaded into this process, posix_spawn is already
         * hooked and child patching can be skipped.
         */
        needPatchChild = false;
    }

    if (needPatchChild && getpid() != 1) {
        int trustStatus = jbclient_trust_executable_recurse(path, NULL);
        if (trustStatus != 0) {
            JBLogError("Failed to trust executable: %s", path);
            return trustStatus;
        }
    }

    short flags = 0;
    posix_spawnattr_getflags(attrp, &flags);
    bool shouldResume = (flags & POSIX_SPAWN_START_SUSPENDED) == 0;

    posix_spawnattr_setflags((posix_spawnattr_t *)attrp, flags | POSIX_SPAWN_START_SUSPENDED);

    pid_t pidval = 0;
    if (!pidp)
        pidp = &pidval;
    int ret = posix_spawn(pidp, path, fap, attrp, argv, envp);
    pid_t pid = *pidp;

    if (ret == 0 && pid > 0) {
        if (needPatchChild) {
            // will fail before launchdhook injected and dyld patched, eg: opainject...
            int patchStatus = jbdSpawnPatchChild(pid, shouldResume);
            if (patchStatus != 0) {
                JBLogError("Failed to patch spawned process (%d) %s", pid, path);
                return patchStatus;
            }
        } else {
            if (shouldResume) {
                kill(pid, SIGCONT);
            }
        }
    }

    if (attr) {
        posix_spawnattr_destroy(&attr);
        attrp = NULL;
    }

    return ret;
}

bool is_apple_internal_identifier(const char *identifier) {
    if (!identifier || !*identifier)
        return false;

    for (NSString *item in APPLE_INTERNAL_IDENTIFIERS) {
        if ([@(identifier) hasPrefix:item]) {
            return true;
        }
    }
    return false;
}

// Xcode debugging breaks after a userspace reboot while /Developer stays mounted.
// On iOS 15 it is too late to unmount it once launchd re-executes itself.
void unmount_developer_disk_before_userspace_reboot(xpc_object_t xmsg) {
    if (xpc_dictionary_get_uint64(xmsg, "flags") != RB2_USERREBOOT) {
        return;
    }
    if (xpc_dictionary_get_uint64(xmsg, "type") != 1) {
        return;
    }
    if (!xpc_dictionary_get_value(xmsg, "handle") || xpc_dictionary_get_uint64(xmsg, "handle") != 0) {
        return;
    }

    if (getpid() != 1) {
        JBLogError("usereboot message not from launchd?");
        return;
    }

    audit_token_t clientToken = {0};
    xpc_dictionary_get_audit_token(xmsg, &clientToken);

    uint32_t csflags = 0;
    csops(audit_token_to_pid(clientToken), CS_OPS_STATUS, &csflags, sizeof(csflags));

    if ((csflags & CS_PLATFORM_BINARY) == 0) {
        JBLogError("usereboot message not from platform process?");
        return;
    }

    struct statfs fsb = {0};
    if (statfs("/Developer", &fsb) != 0) {
        JBLogError("unable to statfs /Developer, already broken?");
        return;
    }

    if (strcmp(fsb.f_mntonname, "/Developer") != 0)
        return;

    int retval = unmount("/Developer", MNT_FORCE);

    if (retval != 0) {
        JBLogError("unmount /Developer : %d %d,%s", retval, errno, strerror(errno));
    }
}

int setBasebinDependency(bool present) {
    if (present) {
        return symlink(JBROOT_PATH("/Library/Frameworks"), JBROOT_PATH("/basebin/present"));
    } else {
        return unlink(JBROOT_PATH("/basebin/present"));
    }
}
