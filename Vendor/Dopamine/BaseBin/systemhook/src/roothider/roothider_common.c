#include <libproc.h>
#include <stdio.h>
#include <sys/mount.h>
#include <sys/proc_info.h>
#include <sys/sysctl.h>
#include <unistd.h>

#include "roothider.h"

pid_t __getppid() {
    int32_t opt[4] = {
        CTL_KERN,
        KERN_PROC,
        KERN_PROC_PID,
        getpid(),
    };
    struct kinfo_proc info = {0};
    size_t len = sizeof(struct kinfo_proc);
    if (sysctl(opt, 4, &info, &len, NULL, 0) == 0) {
        if ((info.kp_proc.p_flag & P_TRACED) != 0) {
            return info.kp_proc.p_oppid;
        }
    }

    struct proc_bsdinfo procInfo;
    // Some processes may be killed by the sandbox when calling the system getppid(), so try this first.
    if (proc_pidinfo(getpid(), PROC_PIDTBSDINFO, 0, &procInfo, sizeof(procInfo)) == sizeof(procInfo)) {
        return procInfo.pbi_ppid;
    }

    return getppid();
}

#define APP_PATH_PREFIX "/private/var/containers/Bundle/Application/"

char *get_app_uuid_path(const char *path) {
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

    // Is this a normal app or a jailbroken app/daemon?
    if ((p2 - p1) != (sizeof("xxxxxxxx-xxxx-xxxx-yxxx-xxxxxxxxxxxx") - 1))
        return NULL;

    *p2 = '\0';

    return strdup(absolutePath);
}

bool is_removable_bundle_path(const char *path) {
    const char *uuidPath = get_app_uuid_path(path);
    if (!uuidPath)
        return false;
    free((void *)uuidPath);
    return true;
}

bool has_trollstore_marker(const char *path) {
    char *uuidPath = get_app_uuid_path(path);
    if (!uuidPath)
        return false;

    char *markerPath = NULL;
    asprintf(&markerPath, "%s/_TrollStore", uuidPath);

    int ret = access(markerPath, F_OK);
    if (ret != 0) {
        free((void *)markerPath);
        markerPath = NULL;
        asprintf(&markerPath, "%s/_TrollStoreLite", uuidPath);
        ret = access(markerPath, F_OK);
    }

    free((void *)markerPath);
    free((void *)uuidPath);

    return ret == 0;
}

/* This function allows Choicy to block systemhook injection for both stock daemons and normal apps, but not for
 * their child processes. */
bool allow_inject_with_safe_mode(const char *path) {
    if (getpid() != 1) {
        return true;
    }

    if (is_removable_bundle_path(path)) {
        if (has_trollstore_marker(path)) {
            // Always inject into TrollStore apps unless the jailbreak manager blacklists them.
            return true;
        } else {
            return false;
        }
    }

    struct statfs fs = {0};
    if (statfs(path, &fs) == 0) {
        if (strcmp(fs.f_mntonname, "/") == 0) {
            // Disallow injection into a system process if Choicy blocked it.
            return false;
        }
    }

    return true;
}
