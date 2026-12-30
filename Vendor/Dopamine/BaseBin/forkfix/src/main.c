#include "litehook.h"
#include "syscall.h"

#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <libjailbreak/jbclient_mach.h>
#include <signal.h>
#include <stdint.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

extern void __fork(void);
extern pid_t forkfix___fork(void);

static int childToParentPipe[2];
static int parentToChildPipe[2];
static bool gUsesSPTM = true;

enum forkfix_failure_source {
    FORKFIX_FAILURE_PIPE_OPEN,
    FORKFIX_FAILURE_PREPARE,
    FORKFIX_FAILURE_RAW_FORK,
    FORKFIX_FAILURE_RESTORE,
    FORKFIX_FAILURE_SERVER_FIX,
    FORKFIX_FAILURE_CHILD_SYNC,
};

static const char *forkfix_failure_source_name(enum forkfix_failure_source source) {
    switch (source) {
        case FORKFIX_FAILURE_PIPE_OPEN:
            return "pipe-open   ";
        case FORKFIX_FAILURE_PREPARE:
            return "prepare     ";
        case FORKFIX_FAILURE_RAW_FORK:
            return "raw-fork    ";
        case FORKFIX_FAILURE_RESTORE:
            return "restore     ";
        case FORKFIX_FAILURE_SERVER_FIX:
            return "server-fix  ";
        case FORKFIX_FAILURE_CHILD_SYNC:
            return "child-sync  ";
    }
    return "unknown     ";
}

static void forkfix_write_hex(char *output, uint64_t value, size_t width) {
    static const char digits[] = "0123456789abcdef";
    for (size_t index = 0; index < width; index++) {
        unsigned shift = (unsigned)(width - 1 - index) * 4;
        output[index] = digits[(value >> shift) & 0xf];
    }
}

#define FORKFIX_LOG_TIME_PREFIX "[forkfix] failure v=1 time=0x"
#define FORKFIX_LOG_SOURCE_PREFIX FORKFIX_LOG_TIME_PREFIX "0000000000000000 source="
#define FORKFIX_LOG_PID_PREFIX FORKFIX_LOG_SOURCE_PREFIX "............ pid=0x"
#define FORKFIX_LOG_CHILD_PREFIX FORKFIX_LOG_PID_PREFIX "00000000 child=0x"
#define FORKFIX_LOG_STATUS_PREFIX FORKFIX_LOG_CHILD_PREFIX "00000000 status=0x"

static void forkfix_log_failure(enum forkfix_failure_source source, int status, pid_t childPid) {
    char record[] = FORKFIX_LOG_STATUS_PREFIX "00000000\n";
    const char *sourceName = forkfix_failure_source_name(source);
    size_t sourceOffset = sizeof(FORKFIX_LOG_SOURCE_PREFIX) - 1;
    for (size_t index = 0; index < 12; index++)
        record[sourceOffset + index] = sourceName[index];
    struct timeval timestamp = {0};
    (void)ffsys_gettimeofday(&timestamp, NULL);
    forkfix_write_hex(&record[sizeof(FORKFIX_LOG_TIME_PREFIX) - 1], (uint64_t)timestamp.tv_sec, 16);
    forkfix_write_hex(&record[sizeof(FORKFIX_LOG_PID_PREFIX) - 1], (uint32_t)ffsys_getpid(), 8);
    forkfix_write_hex(&record[sizeof(FORKFIX_LOG_CHILD_PREFIX) - 1], (uint32_t)childPid, 8);
    forkfix_write_hex(&record[sizeof(FORKFIX_LOG_STATUS_PREFIX) - 1], (uint32_t)status, 8);

    int logFile = ffsys_open("/var/log/forkfix-failures.log",
                             O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW,
                             0644);
    int output = logFile >= 0 ? logFile : STDERR_FILENO;
    (void)ffsys_write(output, record, sizeof(record) - 1);
    if (logFile >= 0)
        (void)ffsys_close(logFile);
}

#undef FORKFIX_LOG_TIME_PREFIX
#undef FORKFIX_LOG_SOURCE_PREFIX
#undef FORKFIX_LOG_PID_PREFIX
#undef FORKFIX_LOG_CHILD_PREFIX
#undef FORKFIX_LOG_STATUS_PREFIX

static int forkfix_errno_for_status(int status) {
    return status > 0 && status <= ELAST ? status : EIO;
}

static void terminate_child(pid_t pid) {
    if (pid <= 0)
        return;
    kill(pid, SIGKILL);
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {
    }
}

static int open_pipes(void) {
    parentToChildPipe[0] = -1;
    parentToChildPipe[1] = -1;
    childToParentPipe[0] = -1;
    childToParentPipe[1] = -1;
    if (pipe(parentToChildPipe) != 0)
        return -1;
    if (pipe(childToParentPipe) != 0) {
        int savedError = errno;
        close(parentToChildPipe[0]);
        close(parentToChildPipe[1]);
        errno = savedError;
        return -1;
    }
    return 0;
}

static void close_pipes(void) {
    for (size_t index = 0; index < 2; index++) {
        if (parentToChildPipe[index] >= 0) {
            ffsys_close(parentToChildPipe[index]);
        }
        if (childToParentPipe[index] >= 0) {
            ffsys_close(childToParentPipe[index]);
        }
    }
}

static int child_fixup(void) {
    char message = ' ';
    if (ffsys_write(childToParentPipe[1], &message, sizeof(message)) != sizeof(message)) {
        return EIO;
    }
    if (ffsys_read(parentToChildPipe[0], &message, sizeof(message)) != sizeof(message)) {
        return EIO;
    }
    return 0;
}

static int parent_fixup(pid_t childPID, enum forkfix_failure_source *failureSourceOut) {
    char message = ' ';
    ssize_t readResult;
    do {
        readResult = read(childToParentPipe[0], &message, sizeof(message));
    } while (readResult < 0 && errno == EINTR);
    if (readResult != sizeof(message)) {
        *failureSourceOut = FORKFIX_FAILURE_CHILD_SYNC;
        return EIO;
    }

    int status = jbclient_mach_fork_fix(childPID);
    if (status != 0) {
        *failureSourceOut = FORKFIX_FAILURE_SERVER_FIX;
        return status;
    }

    ssize_t writeResult;
    do {
        writeResult = write(parentToChildPipe[1], &message, sizeof(message));
    } while (writeResult < 0 && errno == EINTR);
    if (writeResult != sizeof(message)) {
        *failureSourceOut = FORKFIX_FAILURE_CHILD_SYNC;
        return EIO;
    }
    return 0;
}

pid_t forkfix_pipe_fork(void) {
    if (open_pipes() != 0) {
        forkfix_log_failure(FORKFIX_FAILURE_PIPE_OPEN, errno, 0);
        return -1;
    }

    int status = 0;
    if (gUsesSPTM) {
        status = jbclient_mach_fork_fix_prepare();
        if (status != 0) {
            forkfix_log_failure(FORKFIX_FAILURE_PREPARE, status, 0);
            close_pipes();
            errno = forkfix_errno_for_status(status);
            return -1;
        }
    }

    pid_t pid = ffsys_fork();
    int forkError = pid < 0 ? errno : 0;
    if (pid != 0 && gUsesSPTM) {
        status = jbclient_mach_fork_fix_restore();
        if (status != 0) {
            forkfix_log_failure(FORKFIX_FAILURE_RESTORE, status, pid);
            terminate_child(pid);
            close_pipes();
            errno = forkfix_errno_for_status(status);
            return -1;
        }
    }
    if (pid < 0) {
        forkfix_log_failure(FORKFIX_FAILURE_RAW_FORK, forkError, 0);
        close_pipes();
        errno = forkError;
        return -1;
    }

    enum forkfix_failure_source failureSource = FORKFIX_FAILURE_CHILD_SYNC;
    status = pid == 0 ? child_fixup() : parent_fixup(pid, &failureSource);
    if (status != 0) {
        if (pid > 0) {
            forkfix_log_failure(failureSource, status, pid);
            terminate_child(pid);
        }
        close_pipes();
        errno = forkfix_errno_for_status(status);
        return -1;
    }

    close_pipes();
    return pid;
}

void apply_fork_hook(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *systemhookHandle = dlopen("systemhook.dylib", RTLD_NOLOAD);
        if (!systemhookHandle)
            return;

        kern_return_t (*hookFunction)(void *, void *) = dlsym(systemhookHandle, "litehook_hook_function");
        bool (*usesSPTMFunction)(void) = dlsym(systemhookHandle, "systemhook_uses_sptm");
        if (usesSPTMFunction)
            gUsesSPTM = usesSPTMFunction();
        if (hookFunction)
            hookFunction((void *)__fork, (void *)forkfix___fork);
    });
}

__attribute__((constructor)) static void forkfix_initialize(void) {
    apply_fork_hook();
}
