#include "root_credential_helper.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <libjailbreak/credential_escrow.h>
#include <libjailbreak/jbroot.h>

static int root_credential_helper_set_close_on_exec(int fd) {
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0)
        return errno ?: EIO;
    return fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0 ? 0 : (errno ?: EIO);
}

static int root_credential_helper_write_all(int fd, const void *buffer, size_t size) {
    const uint8_t *cursor = buffer;
    while (size > 0) {
        ssize_t written = write(fd, cursor, size);
        if (written < 0) {
            if (errno == EINTR)
                continue;
            return errno ?: EIO;
        }
        if (written == 0)
            return EIO;
        cursor += written;
        size -= (size_t)written;
    }
    return 0;
}

static int root_credential_helper_read_all(int fd, void *buffer, size_t size) {
    uint8_t *cursor = buffer;
    while (size > 0) {
        ssize_t received = read(fd, cursor, size);
        if (received < 0) {
            if (errno == EINTR)
                continue;
            return errno ?: EIO;
        }
        if (received == 0)
            return EPIPE;
        cursor += received;
        size -= (size_t)received;
    }
    return 0;
}

static int root_credential_helper_send(struct root_credential_helper *helper,
                                       enum jb_credential_escrow_command command,
                                       uint64_t value) {
    if (!helper || helper->pid <= 0 || helper->controlFd < 0)
        return EINVAL;
    struct jb_credential_escrow_message message = {
        .magic = JB_CREDENTIAL_ESCROW_MAGIC,
        .command = command,
        .value = value,
    };
    return root_credential_helper_write_all(helper->controlFd, &message, sizeof(message));
}

static int root_credential_helper_receive(struct root_credential_helper *helper,
                                          int32_t expectedCommand,
                                          struct jb_credential_escrow_message *messageOut) {
    if (!helper || helper->pid <= 0 || helper->controlFd < 0)
        return EINVAL;
    struct jb_credential_escrow_message message = {0};
    int status = root_credential_helper_read_all(helper->controlFd, &message, sizeof(message));
    if (status != 0)
        return status;
    if (message.magic != JB_CREDENTIAL_ESCROW_MAGIC || message.command != expectedCommand)
        return EPROTO;
    if (message.status != 0)
        return message.status;
    if (messageOut)
        *messageOut = message;
    return 0;
}

static int root_credential_helper_wait(pid_t pid) {
    int waitStatus = 0;
    pid_t waited;
    do {
        waited = waitpid(pid, &waitStatus, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited < 0)
        return errno ?: ECHILD;
    return WIFEXITED(waitStatus) && WEXITSTATUS(waitStatus) == 0 ? 0 : ECHILD;
}

static int root_credential_helper_finish(struct root_credential_helper *helper) {
    if (helper->controlFd >= 0) {
        close(helper->controlFd);
        helper->controlFd = -1;
    }
    pid_t pid = helper->pid;
    helper->pid = 0;
    return pid > 0 ? root_credential_helper_wait(pid) : 0;
}

int root_credential_helper_spawn(pid_t callerPid, struct root_credential_helper *helperOut) {
    if (!helperOut || callerPid <= 0)
        return EINVAL;
    *helperOut = (struct root_credential_helper)ROOT_CREDENTIAL_HELPER_INITIALIZER;

    int sockets[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0)
        return errno ?: EIO;
    int noSigPipe = 1;
    int status = root_credential_helper_set_close_on_exec(sockets[0]);
    if (status == 0)
        status = root_credential_helper_set_close_on_exec(sockets[1]);
    if (status == 0 && setsockopt(sockets[0], SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, sizeof(noSigPipe)) != 0)
        status = errno ?: EIO;
    if (status == 0 && setsockopt(sockets[1], SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, sizeof(noSigPipe)) != 0)
        status = errno ?: EIO;
    if (status != 0) {
        close(sockets[0]);
        close(sockets[1]);
        return status;
    }

    posix_spawn_file_actions_t actions = NULL;
    posix_spawnattr_t attributes = NULL;
    status = posix_spawn_file_actions_init(&actions);
    if (status == 0)
        status = posix_spawn_file_actions_addinherit_np(&actions, sockets[1]);
    if (status == 0)
        status = posix_spawn_file_actions_addclose(&actions, sockets[0]);
    if (status == 0)
        status = posix_spawnattr_init(&attributes);
    if (status == 0)
        status = posix_spawnattr_setflags(&attributes, POSIX_SPAWN_CLOEXEC_DEFAULT);

    const char *helperPath = JBROOT_PATH("/basebin/jbctl");
    char controlFdString[12];
    char callerPidString[12];
    snprintf(controlFdString, sizeof(controlFdString), "%d", sockets[1]);
    snprintf(callerPidString, sizeof(callerPidString), "%d", callerPid);
    char *const arguments[] = {
        (char *)helperPath,
        JB_CREDENTIAL_ESCROW_ARGUMENT,
        controlFdString,
        callerPidString,
        NULL,
    };
    char *const environment[] = {NULL};
    pid_t helperPid = 0;
    if (status == 0 && !helperPath)
        status = ENOENT;
    if (status == 0)
        status = posix_spawn(&helperPid, helperPath, &actions, &attributes, arguments, environment);
    if (actions)
        posix_spawn_file_actions_destroy(&actions);
    if (attributes)
        posix_spawnattr_destroy(&attributes);
    close(sockets[1]);
    if (status != 0 || helperPid <= 0) {
        close(sockets[0]);
        return status != 0 ? status : EIO;
    }

    *helperOut = (struct root_credential_helper){
        .pid = helperPid,
        .controlFd = sockets[0],
    };
    struct jb_credential_escrow_message hello = {0};
    status = root_credential_helper_receive(helperOut, 0, &hello);
    if (status == 0 && hello.parentPid != helperPid)
        status = EPROTO;
    if (status != 0) {
        root_credential_helper_abort(helperOut);
        return status;
    }
    return 0;
}

int root_credential_helper_set_ruid(struct root_credential_helper *helper, uid_t ruid) {
    int status = root_credential_helper_send(helper, JB_CREDENTIAL_ESCROW_SET_RUID, ruid);
    struct jb_credential_escrow_message reply = {0};
    if (status == 0)
        status = root_credential_helper_receive(helper, JB_CREDENTIAL_ESCROW_SET_RUID, &reply);
    if (status == 0 && reply.value != ruid)
        status = EIO;
    return status;
}

int root_credential_helper_set_euid(struct root_credential_helper *helper, uid_t euid) {
    int status = root_credential_helper_send(helper, JB_CREDENTIAL_ESCROW_SET_EUID, euid);
    struct jb_credential_escrow_message reply = {0};
    if (status == 0)
        status = root_credential_helper_receive(helper, JB_CREDENTIAL_ESCROW_SET_EUID, &reply);
    if (status == 0 && reply.value != euid)
        status = EIO;
    return status;
}

int root_credential_helper_fork(struct root_credential_helper *helper, pid_t *childPidOut) {
    if (!childPidOut)
        return EINVAL;
    *childPidOut = 0;
    int status = root_credential_helper_send(helper, JB_CREDENTIAL_ESCROW_FORK, 0);
    struct jb_credential_escrow_message reply = {0};
    if (status == 0)
        status = root_credential_helper_receive(helper, JB_CREDENTIAL_ESCROW_FORK, &reply);
    if (status == 0 && reply.childPid <= 0)
        status = EPROTO;
    if (status == 0)
        *childPidOut = reply.childPid;
    return status;
}

int root_credential_helper_release_parent(struct root_credential_helper *helper) {
    int status = root_credential_helper_send(helper, JB_CREDENTIAL_ESCROW_RELEASE_PARENT, 0);
    if (status != 0) {
        root_credential_helper_abort(helper);
        return status;
    }
    return root_credential_helper_finish(helper);
}

int root_credential_helper_exit(struct root_credential_helper *helper) {
    int status = root_credential_helper_send(helper, JB_CREDENTIAL_ESCROW_EXIT, 0);
    if (status == 0)
        status = root_credential_helper_receive(helper, JB_CREDENTIAL_ESCROW_EXIT, NULL);
    if (status != 0) {
        root_credential_helper_abort(helper);
        return status;
    }
    return root_credential_helper_finish(helper);
}

void root_credential_helper_abort(struct root_credential_helper *helper) {
    if (!helper)
        return;
    if (helper->controlFd >= 0) {
        close(helper->controlFd);
        helper->controlFd = -1;
    }
    pid_t pid = helper->pid;
    helper->pid = 0;
    if (pid > 0) {
        (void)kill(pid, SIGKILL);
        (void)root_credential_helper_wait(pid);
    }
}
