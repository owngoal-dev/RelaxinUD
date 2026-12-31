#include "spawn_hook.h"
#include "../systemhook/src/common.h"
#include "boomerang.h"
#include "hookd_provider.h"
#include "update.h"

#include <errno.h>
#include <libjailbreak/info.h>
#include <libjailbreak/log.h>
#include <libjailbreak/physrw_pte.h>
#include <libjailbreak/roothider/common.h>
#include <libjailbreak/roothider/crashreporter.h>
#include <libjailbreak/util.h>
#include <libproc.h>
#include <mach-o/dyld.h>
#include <spawn.h>
#include <stdatomic.h>
#include <substrate.h>
#include <sys/mount.h>
#include <sys/param.h>
extern char **environ;

extern int roothide_launchd_trust_executable(const char *path);
extern int roothide_launchd___posix_spawn_prehook(pid_t *restrict pidp,
                                                  const char *restrict path,
                                                  struct _posix_spawn_args_desc *desc,
                                                  char *const argv[restrict],
                                                  char *const envp[restrict]);
extern int roothide_launchd___posix_spawn_posthook(pid_t *restrict pidp,
                                                   const char *restrict path,
                                                   struct _posix_spawn_args_desc *desc,
                                                   char *const argv[restrict],
                                                   char *const envp[restrict]);

extern int platform_set_process_debugged(uint64_t pid, bool fullyDebugged);

extern bool gInEarlyBoot;
extern bool gFreeBootLogoBeforeBackboardd;
void free_boot_logo(void);

static _Atomic(pid_t) gBackboarddPID;

static bool is_backboardd_spawn(const char *path, char *const argv[restrict]) {
    return path && !strcmp(path, "/usr/libexec/xpcproxy") && argv && argv[1]
        && (!strcmp(argv[1], "com.apple.backboardd") || !strcmp(argv[1], "com.apple.backboardd\n"));
}

static void cache_running_backboardd(void) {
    int count = proc_listallpids(NULL, 0);
    if (count <= 0)
        return;

    pid_t *pids = calloc((size_t)count, sizeof(*pids));
    if (!pids)
        return;

    count = proc_listallpids(pids, count * (int)sizeof(*pids));
    for (int index = 0; index < count; index++) {
        char processPath[PATH_MAX];
        if (pids[index] > 0 && proc_pidpath(pids[index], processPath, sizeof(processPath)) > 0
            && !strcmp(processPath, "/usr/libexec/backboardd")) {
            atomic_store_explicit(&gBackboarddPID, pids[index], memory_order_relaxed);
            break;
        }
    }
    free(pids);
}

void terminate_backboardd(void) {
    pid_t pid = atomic_exchange_explicit(&gBackboarddPID, 0, memory_order_relaxed);
    if (pid > 0)
        kill(pid, SIGTERM);
}

void early_boot_done(void) {
    gInEarlyBoot = false;
}

int __posix_spawn_orig_wrapper(pid_t *restrict pid,
                               const char *restrict path,
                               struct _posix_spawn_args_desc *desc,
                               char *const argv[restrict],
                               char *const envp[restrict]) {
    // launchd's task exception port must not be inherited by the child.
    crashreporter_pause();
    int result = __posix_spawn_orig(pid, path, desc, argv, envp);
    int spawnError = errno;
    crashreporter_resume();
    errno = spawnError;

    return result;
}

int __posix_spawn_hook(pid_t *restrict pid,
                       const char *restrict path,
                       struct _posix_spawn_args_desc *desc,
                       char *const argv[restrict],
                       char *const envp[restrict]) {
    if (path) {
        char executablePath[1024];
        uint32_t bufferSize = sizeof(executablePath);
        _NSGetExecutablePath(&executablePath[0], &bufferSize);
        if (!strcmp(path, executablePath)) {
            // This spawn will perform a userspace reboot...
            // Instead of the ordinary hook, we want to reinsert this dylib
            // This has already been done in envp so we only need to call the original posix_spawn

            // We are back in "early boot" for the remainder of this launchd instance
            // Mainly so we don't lock up while spawning boomerang
            gInEarlyBoot = true;

            if (__builtin_available(iOS 19.0, *))
                hookd_provider_teardown();

            // Before the userspace reboot, we want to stash the primitives into boomerang
            boomerang_stash_primitives();

            // Fix Xcode debugging being broken after the userspace reboot
            if (__builtin_available(iOS 17.0, *)) {
                unmount("/System/Developer", MNT_FORCE);
            } else {
                unmount("/Developer", MNT_FORCE);
            }

            const char *stagedJailbreakUpdate = getenv("STAGED_JAILBREAK_UPDATE");
            if (stagedJailbreakUpdate) {
                int status = jbupdate_basebin(stagedJailbreakUpdate);
                if (status != 0)
                    launchd_panic("Failed updating BaseBin (error %d).", status);
                unsetenv("STAGED_JAILBREAK_UPDATE");
            }

            // Clear any raw single-PTE entries in this launchd's address space
            // before the new launchd image replaces it. Leaving synthetic PTEs
            // behind corrupts pmap page references during VM teardown and can
            // panic later in pmap_recycle_page().
            physrw_pte_prepare_for_process_exit();

            // Always use environ instead of envp because boomerang_stash_primitives calls setenv.
            // setenv / unsetenv can sometimes cause environ to get reallocated
            // In that case envp may point to garbage or be empty
            // Say goodbye to this process
            return __posix_spawn_orig_wrapper(pid, path, desc, argv, environ);
        }
    }

    // We can't support injection into processes that get spawned before the launchd XPC server is up
    // (Technically we could but there is little reason to, since it requires additional work)
    if (gInEarlyBoot) {
        if (!strcmp(path, "/usr/libexec/xpcproxy")) {
            // The spawned process being xpcproxy indicates that the launchd XPC server is up
            // All processes spawned including this one should be injected into
            early_boot_done();
        } else {
            return __posix_spawn_orig_wrapper(pid, path, desc, argv, envp);
        }
    }

    bool isBackboarddSpawn = is_backboardd_spawn(path, argv);
    if (gFreeBootLogoBeforeBackboardd && isBackboarddSpawn) {
        free_boot_logo();
        gFreeBootLogoBeforeBackboardd = false;
    }

    int result = posix_spawn_hook_shared(pid,
                                         path,
                                         desc,
                                         argv,
                                         envp,
                                         roothide_launchd___posix_spawn_posthook,
                                         roothide_launchd_trust_executable,
                                         platform_set_process_debugged,
                                         jbsetting(jetsamMultiplier));
    if (result == 0 && isBackboarddSpawn && pid && *pid > 0)
        atomic_store_explicit(&gBackboarddPID, *pid, memory_order_relaxed);
    return result;
}

void init_spawn_hooks(bool firstLoad) {
    if (firstLoad)
        cache_running_backboardd();
    MSHookFunction(&__posix_spawn, (void *)roothide_launchd___posix_spawn_prehook, NULL);
}
