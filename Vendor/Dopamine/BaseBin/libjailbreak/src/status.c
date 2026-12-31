#include "status.h"

#include <errno.h>
#include <mach/mach_error.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>

/* Above any errno. A Mach code needs almost all bits, so it takes the negative numbers. */
#define STATUS_EXIT 0x10000
#define STATUS_SIGNAL 0x20000
#define STATUS_MACH INT32_MIN

int jbstatus_from_mach(kern_return_t code) {
    return code == KERN_SUCCESS ? 0 : STATUS_MACH | code;
}

int jbstatus_from_wait(int waitStatus) {
    if (WIFSIGNALED(waitStatus))
        return STATUS_SIGNAL | WTERMSIG(waitStatus);
    if (!WIFEXITED(waitStatus))
        return -1;
    return WEXITSTATUS(waitStatus) == 0 ? 0 : STATUS_EXIT | WEXITSTATUS(waitStatus);
}

const char *jbstatus_string(int status) {
    static _Thread_local char string[128];
    int code = status & 0xFFFF;
    if (status == 0)
        return "success";
    if (status > 0 && status <= ELAST)
        snprintf(string, sizeof(string), "%s (errno %d)", strerror(status), status);
    else if (status == (STATUS_EXIT | code))
        snprintf(string, sizeof(string), "exit code %d", code);
    else if (status == (STATUS_SIGNAL | code))
        snprintf(string, sizeof(string), "ended by signal %d", code);
    else if (status == -1)
        return "no reason given";
    else if (status < 0 && status < -0xFFFF)
        snprintf(string,
                 sizeof(string),
                 "%s (Mach error 0x%x)",
                 mach_error_string(status & INT32_MAX),
                 status & INT32_MAX);
    else
        snprintf(string, sizeof(string), "unknown status %d", status);
    return string;
}

int jbstatus_errno(int status) {
    return status >= 0 && status <= ELAST ? status : EIO;
}
