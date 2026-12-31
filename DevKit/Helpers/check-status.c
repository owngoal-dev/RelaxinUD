/* Host test of libjailbreak's status.c. Built and run by check-status.sh. */
#include "status.h"

#include <errno.h>
#include <mach/mach.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int gFailures;

static void expect(const char *what, int status, int asErrno, const char *string) {
    const char *actual = jbstatus_string(status);
    if (strcmp(actual, string) == 0 && jbstatus_errno(status) == asErrno)
        return;
    fprintf(stderr, "error: %s: got \"%s\", errno %d\n", what, actual, jbstatus_errno(status));
    gFailures++;
}

/* A real child, because the layout of a wait status is not ours to assume. */
static int run_child(int code, int signal) {
    pid_t pid = fork();
    if (pid == 0) {
        if (signal)
            kill(getpid(), signal);
        _exit(code);
    }
    int waitStatus = 0;
    waitpid(pid, &waitStatus, 0);
    return jbstatus_from_wait(waitStatus);
}

int main(void) {
    expect("success", 0, 0, "success");
    expect("Mach success", jbstatus_from_mach(KERN_SUCCESS), 0, "success");
    expect("exit code 0", run_child(0, 0), 0, "success");

    /* The number 8 in each kind. */
    expect("errno 8", ENOEXEC, ENOEXEC, "Exec format error (errno 8)");
    expect("Mach error 8", jbstatus_from_mach(KERN_NO_ACCESS), EIO, "(os/kern) no access (Mach error 0x8)");
    expect("exit code 8", run_child(8, 0), EIO, "exit code 8");
    expect("signal 9", run_child(0, SIGKILL), EIO, "ended by signal 9");

    expect("exit code 255", run_child(255, 0), EIO, "exit code 255");
    expect("Mach message error",
           jbstatus_from_mach(MACH_SEND_INVALID_DEST),
           EIO,
           "(ipc/send) invalid destination port (Mach error 0x10000003)");
    expect("-1", -1, EIO, "no reason given");
    expect("a number of no kind", 999, EIO, "unknown status 999");
    return gFailures != 0;
}
