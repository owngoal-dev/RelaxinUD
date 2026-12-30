#import <Foundation/Foundation.h>

#include <mach/mach.h>
#include <signal.h>
#include <spawn.h>
#include <substrate.h>

#include <libjailbreak/libjailbreak.h>
#include <libjailbreak/log.h>
#include <libjailbreak/roothider.h>
#include <libjailbreak/trustcache_fs.h>

#include "../../../systemhook/src/common.h"
#include "../../../systemhook/src/envbuf.h"
#include "process_custom_trust.h"
#include "systemhook_generation.h"

const char *gHookDylibPath = NULL;

static NSString *systemhook_source_path(uint64_t generation) {
    char filename[RLX_SYSTEMHOOK_FILENAME_MAX];
    if (!rlx_systemhook_format_filename(filename, sizeof(filename), jbinfo(jbrand), generation))
        launchd_panic("Failed formatting SystemHook generation path.");
    return [JBROOT_PATH(@"/basebin") stringByAppendingPathComponent:@(filename)];
}

static NSString *systemhook_published_path(NSString *sourcePath) {
    return [@"/usr/lib" stringByAppendingPathComponent:sourcePath.lastPathComponent];
}

static uint64_t systemhook_latest_generation(void) {
    uint64_t latestGeneration = 0;
    NSArray<NSString *> *items = [NSFileManager.defaultManager contentsOfDirectoryAtPath:JBROOT_PATH(@"/basebin")
                                                                                   error:nil];
    for (NSString *item in items) {
        latestGeneration = rlx_systemhook_consider_filename(latestGeneration,
                                                            item.fileSystemRepresentation,
                                                            jbinfo(jbrand));
    }
    return latestGeneration;
}

static NSString *systemhook_next_update_path(uint64_t latestGeneration) {
    if (latestGeneration == UINT64_MAX)
        launchd_panic("SystemHook generation exhausted.");

    uint64_t generation = latestGeneration + 1;
    while (true) {
        NSString *sourcePath = systemhook_source_path(generation);
        NSString *publishedPath = systemhook_published_path(sourcePath);
        if (![NSFileManager.defaultManager fileExistsAtPath:sourcePath]
            && access(publishedPath.fileSystemRepresentation, F_OK) != 0) {
            return sourcePath;
        }
        if (generation == UINT64_MAX)
            launchd_panic("SystemHook generation exhausted.");
        generation++;
    }
}

#define POSIX_SPAWN_PROC_TYPE_DRIVER 0x700
extern int posix_spawnattr_getprocesstype_np(const posix_spawnattr_t *__restrict, int *__restrict)
    __API_AVAILABLE(macos(10.8), ios(6.0));

static int trust_trollstore_lite_bundle_before_spawn(const char *path) {
    if (!hasTrollstoreLiteMarker(path))
        return 0;

    NSString *bundlePath = getAppBundlePathFromSpawnPath(path);
    if (!bundlePath)
        return EINVAL;

    int status = trustcache_add_directory(bundlePath.fileSystemRepresentation, true);
    if (status != 0) {
        JBLogError("blacklisted spawn trust failed path=%s bundle=%s status=%d",
                   path,
                   bundlePath.fileSystemRepresentation,
                   status);
    }
    return status;
}

// A blacklisted TrollStore Lite process never loads SystemHook, so it never
// performs the process check-in that applies "jb.pmap_cs.custom_trust". Without
// that trust level, TXM/PMAP_CS kills the process with an invalid page as soon
// as it executes generated code. Apply the entitlement while the child is still
// suspended after exec, mirroring what check-in does for every other process.
static int apply_trollstore_lite_spawn_custom_trust(pid_t pid, const char *path) {
    int status = process_custom_trust_apply_to_pid(pid);
    if (status != 0) {
        JBLogError("blacklisted spawn trust failed phase=custom-trust pid=%d path=%s status=%d", pid, path, status);
    }
    return status;
}

extern int posix_spawnattr_setexceptionports_np(posix_spawnattr_t *__restrict,
                                                exception_mask_t,
                                                mach_port_t,
                                                exception_behavior_t,
                                                thread_state_flavor_t)
    __OSX_AVAILABLE_STARTING(__MAC_10_5, __IPHONE_2_0);

// From launchdhook/spawn_hook.c.
extern int platform_set_process_debugged(uint64_t pid, bool fullyDebugged);
extern int __posix_spawn_hook(pid_t *restrict pid,
                              const char *restrict path,
                              struct _posix_spawn_args_desc *desc,
                              char *const argv[restrict],
                              char *const envp[restrict]);
extern int __posix_spawn_orig_wrapper(pid_t *restrict pid,
                                      const char *restrict path,
                                      struct _posix_spawn_args_desc *desc,
                                      char *const argv[restrict],
                                      char *const envp[restrict]);

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
int (*orig_bind)(int socketFD, const struct sockaddr *address, socklen_t addressLength);

int new_bind(int socketFD, const struct sockaddr *address, socklen_t addressLength) {
    if (address->sa_family == AF_INET && addressLength >= sizeof(struct sockaddr_in)) {
        struct sockaddr_in ipv4Address = *(struct sockaddr_in *)address;
        in_port_t port = ntohs(ipv4Address.sin_port);
        if (port == 0) {
            int result = -1;
            for (port = IPPORT_HIFIRSTAUTO; port <= IPPORT_HILASTAUTO; port++) {
                ipv4Address.sin_port = htons(port);
                result = orig_bind(socketFD, (struct sockaddr *)&ipv4Address, addressLength);
                if (result == 0 || errno != EADDRINUSE) {
                    break;
                }
            }
            return result;
        }
    } else if (address->sa_family == AF_INET6 && addressLength >= sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 ipv6Address = *(struct sockaddr_in6 *)address;
        in_port_t port = ntohs(ipv6Address.sin6_port);
        if (port == 0) {
            int result = -1;
            for (port = IPPORT_HIFIRSTAUTO; port <= IPPORT_HILASTAUTO; port++) {
                ipv6Address.sin6_port = htons(port);
                result = orig_bind(socketFD, (struct sockaddr *)&ipv6Address, addressLength);
                if (result == 0 || errno != EADDRINUSE) {
                    break;
                }
            }
            return result;
        }
    }
    return orig_bind(socketFD, address, addressLength);
}

void roothide_launchd_preinit() {
    exec_set_patch(false);
}

void roothide_launchd_postinit(bool firstLoad) {
    gLaunchdHookFirstLoad = firstLoad;

    exec_set_patch(true);

    if (firstLoad) {
        gHookDylibPath = "";
    } else {
        NSFileManager *fileManager = NSFileManager.defaultManager;
        NSString *unbrandedPath = JBROOT_PATH(@"/basebin/systemhook.dylib");
        NSString *initialSourcePath = systemhook_source_path(0);
        NSString *initialPublishedPath = systemhook_published_path(initialSourcePath);
        uint64_t latestGeneration = systemhook_latest_generation();
        NSString *systemhookFilePath = latestGeneration > 0 ? systemhook_source_path(latestGeneration)
                                                            : initialSourcePath;

        if ([fileManager fileExistsAtPath:unbrandedPath]) {
            BOOL initialNameAvailable = ![fileManager fileExistsAtPath:initialSourcePath]
                && access(initialPublishedPath.fileSystemRepresentation, F_OK) != 0 && latestGeneration == 0;
            /* Namecache aliases survive a userspace reboot. Keep every published
             * source vnode and give only replacement payloads a fresh basename. */
            systemhookFilePath = initialNameAvailable ? initialSourcePath
                                                      : systemhook_next_update_path(latestGeneration);

            NSError *moveError = nil;
            if (![fileManager moveItemAtPath:unbrandedPath toPath:systemhookFilePath error:&moveError]) {
                launchd_panic("Failed moving SystemHook to %s: %s",
                              systemhookFilePath.fileSystemRepresentation,
                              moveError.localizedDescription.UTF8String);
            }
        }

        if (unsandbox("/usr/lib", systemhookFilePath.fileSystemRepresentation) != 0) {
            launchd_panic("Failed publishing SystemHook %s: %s",
                          systemhookFilePath.fileSystemRepresentation,
                          strerror(errno));
        }

        NSString *publishedPath = systemhook_published_path(systemhookFilePath);
        gHookDylibPath = strdup(publishedPath.fileSystemRepresentation);
    }

    if (__builtin_available(iOS 16.0, *)) {
        MSHookFunction(&bind, (void *)new_bind, (void **)&orig_bind); // Fix network issues on iOS 16 and later.
    }

    // Load jailbreakd after applying hooks.
    assert(initJailbreakd(firstLoad) == 0);
}

#include <IOKit/IOKitLib.h>
#include <dlfcn.h>

void fix_iosurface_connection() {
    MSImageRef ioSurfaceImage = MSGetImageByName("/System/Library/Frameworks/IOSurface.framework/IOSurface");
    assert(ioSurfaceImage != NULL);

    io_service_t *ioSurfaceServicePointer = MSFindSymbol(ioSurfaceImage, "__iosService");
    io_connect_t *ioSurfaceConnectionPointer = MSFindSymbol(ioSurfaceImage, "__iosConnect");
    assert(ioSurfaceServicePointer != NULL && ioSurfaceConnectionPointer != NULL);

    kern_return_t (*ioServiceClose)(io_connect_t connection);
    kern_return_t (
        *ioServiceOpen)(io_service_t service, task_port_t owningTask, uint32_t type, io_connect_t *connectionOut);

    *(void **)&ioServiceOpen = dlsym(RTLD_DEFAULT, "IOServiceOpen");
    *(void **)&ioServiceClose = dlsym(RTLD_DEFAULT, "IOServiceClose");
    assert(ioServiceOpen != NULL && ioServiceClose != NULL);

    io_connect_t oldConnection = *ioSurfaceConnectionPointer;

    if (oldConnection) {

        assert(*ioSurfaceServicePointer != 0);

        kern_return_t status = ioServiceOpen(*ioSurfaceServicePointer, mach_task_self(), 0, ioSurfaceConnectionPointer);
        assert(status == KERN_SUCCESS);

        status = ioServiceClose(oldConnection);
        assert(status == KERN_SUCCESS);
    }
}

int roothide_trust_executable_recurse(const char *executablePath,
                                      const char *processWorkingDir,
                                      xpc_object_t preferredArchsArray);

int roothide_launchd_trust_executable(const char *path) {
    return roothide_trust_executable_recurse(path, "/", NULL);
}

int roothide_launchd___posix_spawn_posthook(pid_t *restrict pidp,
                                            const char *restrict path,
                                            struct _posix_spawn_args_desc *desc,
                                            char *const argv[restrict],
                                            char *const envp[restrict]) {
    // The spawn pre-hook ensures this is always available.
    posix_spawnattr_t attributes = &desc->attrp;

    short flags = 0;
    posix_spawnattr_getflags(attributes, &flags);

    int processType = 0;
    posix_spawnattr_getprocesstype_np(attributes, &processType);

    bool shouldSuspend = (processType != POSIX_SPAWN_PROC_TYPE_DRIVER);
    bool shouldResume = shouldSuspend && (flags & POSIX_SPAWN_START_SUSPENDED) == 0;
    bool patchExec = shouldSuspend && (flags & POSIX_SPAWN_SETEXEC) != 0;
    uint64_t txmTrustRequestID = 0;

    if (shouldSuspend) {
        posix_spawnattr_setflags(attributes, flags | POSIX_SPAWN_START_SUSPENDED);
        int prepareStatus = jbdSpawnPrepare(path,
                                            attributes,
                                            system_info_uses_sptm(),
                                            patchExec,
                                            shouldResume,
                                            &txmTrustRequestID);
        if (prepareStatus != 0) {
            posix_spawnattr_setflags(attributes, flags);
            return prepareStatus;
        }
    }

    // Keep the established stock-dyld injection environment. When SystemHook
    // is requested, do not let the in-cache dyld path bypass that request.
    char **environmentCopy = envbuf_mutcopy(envp);
    if (envbuf_getenv(environmentCopy, "DYLD_INSERT_LIBRARIES")) {
        envbuf_setenv(&environmentCopy, "DYLD_IN_CACHE", "0");
        if (__builtin_available(iOS 18.4, *)) {
            if (!envbuf_getenv(environmentCopy, "DYLD_SHARED_REGION")) {
                envbuf_setenv(&environmentCopy, "DYLD_SHARED_REGION", "use");
            }
        }
    }

    pid_t pidval = 0;
    if (!pidp)
        pidp = &pidval;
    int result = __posix_spawn_orig_wrapper(pidp, path, desc, argv, environmentCopy);
    pid_t pid = *pidp;

    envbuf_free(environmentCopy);

    posix_spawnattr_setflags(attributes, flags); // The caller may use it again.

    if (shouldSuspend)
        result = jbdSpawnComplete(patchExec, txmTrustRequestID, result, pid, shouldResume);

    return result;
}

int roothide_launchd___posix_spawn_prehook(pid_t *restrict pidp,
                                           const char *restrict path,
                                           struct _posix_spawn_args_desc *desc,
                                           char *const argv[restrict],
                                           char *const envp[restrict]) {
    if (!desc || !desc->attrp) {
        posix_spawnattr_t attributes = NULL;
        posix_spawnattr_init(&attributes);
        int result = posix_spawn(pidp,
                                 path,
                                 (desc && desc->file_actions) ? &desc->file_actions : NULL,
                                 &attributes,
                                 argv,
                                 envp);
        posix_spawnattr_destroy(&attributes);
        return result;
    }
    posix_spawnattr_t attributes = &desc->attrp;

    if (!path) {
        return __posix_spawn_hook(pidp, path, desc, argv, envp);
    }

    if (isRemovableBundlePath(path)) {
        static dispatch_once_t onceToken = {0};
        dispatch_once(&onceToken, ^{
            fix_iosurface_connection();
        });
    }

    if (strcmp(path, "/sbin/launchd") == 0) {
        short flags = 0;
        posix_spawnattr_getflags(attributes, &flags);
        posix_spawnattr_setflags(attributes, flags | POSIX_SPAWN_START_SUSPENDED);
        return __posix_spawn_hook(pidp, path, desc, argv, envp);
    }

    if (path && isRemovableBundlePath(path) && is_relaxin_executable_path(path)) {
        /*
         * If jailbreak activation is interrupted, prevent the app from
         * relaunching into an unknown system state.
        */
        if (gLaunchdHookFirstLoad) {
            launchd_panic("reboot device due to jailbreak failure!");
            return EPERM;
        }

        char rootHideMarkerPath[PATH_MAX];
        snprintf(rootHideMarkerPath, sizeof(rootHideMarkerPath), "%s.roothide", path);
        if (access(rootHideMarkerPath, F_OK) != 0) {
            return EPERM;
        }
    }

    if (string_has_suffix(path, "/basebin/jailbreakd") || string_has_suffix(path, "/basebin/hookd")) {
        return __posix_spawn_orig_wrapper(pidp, path, desc, argv, envp);
    }

    // Preserve the no-injection path selected by Choicy and RootHide.
    bool isChoicyBlocked = false;
#ifdef __arm64e__
    if (!__builtin_available(iOS 16.0, *)) {
        if (envbuf_getenv(envp, "_SafeMode") || envbuf_getenv(envp, "_MSSafeMode")) {
            if (path && isRemovableBundlePath(path) && !hasTrollstoreLiteMarker(path)) {
                isChoicyBlocked = true;
            }
        }
    }
#endif

    bool isRootHideBlacklisted = isBlacklistedPath(path);
    if (isChoicyBlocked || isRootHideBlacklisted) {
        bool isTrollStoreLite = hasTrollstoreLiteMarker(path);
        int trustStatus = trust_trollstore_lite_bundle_before_spawn(path);
        if (trustStatus != 0)
            return trustStatus;

        char **environmentCopy = envbuf_mutcopy(envp);

        // Choicy may set these.
        envbuf_unsetenv(&environmentCopy, "_SafeMode");
        envbuf_unsetenv(&environmentCopy, "_MSSafeMode");

        /* The custom trust entitlement lives on the app executable, so the
         * spawned child has to be inspected before it starts running code. */
        short originalFlags = 0;
        posix_spawnattr_getflags(attributes, &originalFlags);

        int processType = 0;
        posix_spawnattr_getprocesstype_np(attributes, &processType);

        bool shouldSuspend = isTrollStoreLite && processType != POSIX_SPAWN_PROC_TYPE_DRIVER
            && (originalFlags & POSIX_SPAWN_SETEXEC) == 0;
        bool shouldResume = shouldSuspend && (originalFlags & POSIX_SPAWN_START_SUSPENDED) == 0;
        if (shouldSuspend)
            posix_spawnattr_setflags(attributes, originalFlags | POSIX_SPAWN_START_SUSPENDED);

        pid_t pidval = 0;
        if (!pidp)
            pidp = &pidval;
        int result = __posix_spawn_orig_wrapper(pidp, path, desc, argv, environmentCopy);
        pid_t pid = *pidp;

        envbuf_free(environmentCopy);

        if (shouldSuspend)
            posix_spawnattr_setflags(attributes, originalFlags);

        if (result == 0 && pid > 0) {
            if (shouldSuspend) {
                apply_trollstore_lite_spawn_custom_trust(pid, path);
                if (shouldResume && kill(pid, SIGCONT) != 0) {
                    JBLogError("blacklisted spawn resume failed pid=%d path=%s errno=%d", pid, path, errno);
                }
            }

            short flags = 0;
            posix_spawnattr_getflags(attributes, &flags);
            if ((flags & POSIX_SPAWN_START_SUSPENDED) != 0) {
                platform_set_process_debugged(pid, false);
            }
        }

        return result;
    }

    if (gLaunchdHookFirstLoad) {
        // Do not enable system-wide injection until the jailbreak is finalized by a userspace reboot.
        return __posix_spawn_orig_wrapper(pidp, path, desc, argv, envp);
    }

    return __posix_spawn_hook(pidp, path, desc, argv, envp);
}
