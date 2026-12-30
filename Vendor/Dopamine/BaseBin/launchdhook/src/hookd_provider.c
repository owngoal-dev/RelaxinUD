#include "hookd_provider.h"

#include <errno.h>
#include <libjailbreak/hookd.h>
#include <libjailbreak/inline_svc.h>
#include <libjailbreak/libjailbreak.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>

struct hookd_provider {
    pthread_mutex_t lock;
    pid_t pid;
    mach_port_t server_port;
    mach_port_t reply_port;
};

static struct hookd_provider gHookdProvider = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .pid = -1,
};

int posix_spawnattr_set_registered_ports_np(posix_spawnattr_t *__restrict attr,
                                            mach_port_t portarray[],
                                            uint32_t count);

static void hookd_stop(pid_t pid) {
    if (pid == -1)
        return;

    int status = 0;
    int result;
    do {
        result = waitpid_inline(pid, &status, WNOHANG);
    } while (result == -1 && errno == EINTR);
    if (result != 0)
        return;

    (void)kill(pid, SIGKILL);
    while (waitpid_inline(pid, &status, 0) == -1 && errno == EINTR) {
    }
}

static int hookd_start(pid_t *pid, mach_port_t *machPort) {
    if (!pid || !machPort)
        return EINVAL;

    mach_port_t checkinPort = MACH_PORT_NULL;
    kern_return_t kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &checkinPort);
    if (kr != KERN_SUCCESS)
        return kr;
    kr = mach_port_insert_right(mach_task_self(), checkinPort, checkinPort, MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) {
        mach_port_destroy(mach_task_self(), checkinPort);
        return kr;
    }

    posix_spawnattr_t attr;
    int r = posix_spawnattr_init(&attr);
    if (r != 0) {
        mach_port_destroy(mach_task_self(), checkinPort);
        return r;
    }
    r = posix_spawnattr_set_registered_ports_np(&attr, (mach_port_t[]){MACH_PORT_NULL, MACH_PORT_NULL, checkinPort}, 3);
    if (r != 0) {
        posix_spawnattr_destroy(&attr);
        mach_port_destroy(mach_task_self(), checkinPort);
        return r;
    }

    const char *envp[] = {
        "_SafeMode=1",
        NULL,
    };

    pid_t childPid = -1;
    const char *path = JBROOT_PATH("/basebin/hookd");
    r = posix_spawn(&childPid, path, NULL, &attr, (char *[]){(char *)path, NULL}, (char *const *)envp);
    posix_spawnattr_destroy(&attr);
    if (r != 0) {
        mach_port_destroy(mach_task_self(), checkinPort);
        return r;
    }

    uint8_t checkinBuffer[sizeof(mach_msg_header_t) + MAX_TRAILER_SIZE] = {0};
    mach_msg_header_t *hdr = (mach_msg_header_t *)checkinBuffer;
    hdr->msgh_size = sizeof(checkinBuffer);
    kr = mach_msg(hdr, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, hdr->msgh_size, checkinPort, 5000, MACH_PORT_NULL);
    if (kr != KERN_SUCCESS) {
        mach_port_destroy(mach_task_self(), checkinPort);
        hookd_stop(childPid);
        return kr;
    }

    if (!MACH_PORT_VALID(hdr->msgh_remote_port)) {
        mach_msg_destroy(hdr);
        mach_port_destroy(mach_task_self(), checkinPort);
        hookd_stop(childPid);
        return MACH_SEND_INVALID_RIGHT;
    }

    mach_port_t serverPort = hdr->msgh_remote_port;
    kr = mach_port_mod_refs(mach_task_self(), serverPort, MACH_PORT_RIGHT_SEND, 1);
    mach_msg_destroy(hdr);
    mach_port_destroy(mach_task_self(), checkinPort);
    if (kr != KERN_SUCCESS) {
        hookd_stop(childPid);
        return kr;
    }

    *pid = childPid;
    *machPort = serverPort;
    return 0;
}

static int ensure_hookd_running_locked(void) {
    if (gHookdProvider.pid != -1) {
        int status = 0;
        int result;
        do {
            // Keep this syscall inline: wait4 is close enough to the hook path to recurse.
            result = waitpid_inline(gHookdProvider.pid, &status, WNOHANG);
        } while (result == -1 && errno == EINTR);
        if (result == 0)
            return 0;
        if (result == -1 && errno != ECHILD)
            return errno;

        if (MACH_PORT_VALID(gHookdProvider.server_port))
            mach_port_deallocate(mach_task_self(), gHookdProvider.server_port);
        gHookdProvider.pid = -1;
        gHookdProvider.server_port = MACH_PORT_NULL;
    }

    pid_t pid = -1;
    mach_port_t serverPort = MACH_PORT_NULL;
    int status = hookd_start(&pid, &serverPort);
    if (status != 0)
        return status;

    gHookdProvider.pid = pid;
    gHookdProvider.server_port = serverPort;
    return 0;
}

static int launchd_hookd_send_msg(struct hookd_mach_msg *msg, struct hookd_mach_msg_reply *reply) {
    if (!msg || !reply)
        return KERN_INVALID_ARGUMENT;

    int status = pthread_mutex_lock(&gHookdProvider.lock);
    if (status != 0)
        return status;

    if (!MACH_PORT_VALID(gHookdProvider.reply_port)) {
        status = KERN_FAILURE;
    } else {
        status = ensure_hookd_running_locked();
        if (status == 0) {
            msg->hdr.msgh_bits |= MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
            msg->hdr.msgh_remote_port = gHookdProvider.server_port;
            msg->hdr.msgh_local_port = gHookdProvider.reply_port;
            msg->hdr.msgh_voucher_port = MACH_PORT_NULL;
            msg->hdr.msgh_id = 0x40000000;
            // ponytail: one reply port serializes RPCs; use per-request ports only if measured contention warrants it.
            status = mach_msg2_overwrite_inline(&msg->hdr,
                                                msg->hdr.msgh_size,
                                                &reply->hdr,
                                                reply->hdr.msgh_size,
                                                gHookdProvider.reply_port);
        }
    }

    pthread_mutex_unlock(&gHookdProvider.lock);
    return status;
}

int hookd_provider_init(void) {
    int status = pthread_mutex_lock(&gHookdProvider.lock);
    if (status != 0)
        return status;

    if (!MACH_PORT_VALID(gHookdProvider.reply_port)) {
        mach_port_options_t options = {.flags = MPO_REPLY_PORT};
        status = mach_port_construct(mach_task_self(), &options, 0, &gHookdProvider.reply_port);
    }
    if (status == 0)
        hookd_send_msg = launchd_hookd_send_msg;

    pthread_mutex_unlock(&gHookdProvider.lock);
    return status;
}

bool hookd_provider_is_active(void) {
    pthread_mutex_lock(&gHookdProvider.lock);
    bool active = MACH_PORT_VALID(gHookdProvider.reply_port) && hookd_send_msg == launchd_hookd_send_msg;
    pthread_mutex_unlock(&gHookdProvider.lock);
    return active;
}

void hookd_provider_teardown(void) {
    pthread_mutex_lock(&gHookdProvider.lock);
    hookd_stop(gHookdProvider.pid);
    if (MACH_PORT_VALID(gHookdProvider.server_port))
        mach_port_deallocate(mach_task_self(), gHookdProvider.server_port);
    if (MACH_PORT_VALID(gHookdProvider.reply_port))
        mach_port_destroy(mach_task_self(), gHookdProvider.reply_port);
    gHookdProvider.pid = -1;
    gHookdProvider.server_port = MACH_PORT_NULL;
    gHookdProvider.reply_port = MACH_PORT_NULL;
    pthread_mutex_unlock(&gHookdProvider.lock);
}
