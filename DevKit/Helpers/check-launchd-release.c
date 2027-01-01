/* Tests that no launchd stays suspended after a userspace restart. See check-kernel-info.py.
 *
 * boomerang alone resumes the new launchd, and the old one waits for boomerang. */
#include <libjailbreak/log.h>
#include <libjailbreak/roothider.h>
#include <mach/mach.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>

static bool gStopped, gSignalIsLost, gTaskPortFails, gStateFails;
static int gSuspendCount, gPatches, gPatchFailures, gFailures, gPorts;
static bool gRanUnpatched, gPatchedTooEarly;
static int gCallsSuspended;

static kern_return_t test_task_for_pid(mach_port_name_t self, int pid, mach_port_name_t *task) {
    (void)self, (void)pid;
    if (gTaskPortFails)
        return KERN_FAILURE;
    gPorts++;
    *task = 0x1003;
    return KERN_SUCCESS;
}

static kern_return_t test_task_info(task_t task,
                                    task_flavor_t flavor,
                                    task_info_t info,
                                    mach_msg_type_number_t *count) {
    (void)task, (void)flavor, (void)count;
    ((mach_task_basic_info_t)info)->suspend_count = gSuspendCount;
    return KERN_SUCCESS;
}

static kern_return_t test_task_resume(task_t task) {
    (void)task;
    gSuspendCount--;
    return KERN_SUCCESS;
}

static kern_return_t test_mach_port_deallocate(ipc_space_t self, mach_port_name_t name) {
    (void)self, (void)name;
    gPorts--;
    return KERN_SUCCESS;
}

static int test_kill(pid_t pid, int signal) {
    if (pid != 1 || signal != SIGCONT || gSignalIsLost)
        return -1;
    if (gStopped) {
        gStopped = false;
        gSuspendCount = 0;
    }
    return 0;
}

int proc_paused(pid_t pid, bool *paused) {
    (void)pid;
    *paused = !gStateFails && gStopped;
    return gStateFails ? -1 : 0;
}

int roothide_patch_proc(pid_t pid) {
    (void)pid;
    gPatchedTooEarly |= gCallsSuspended < 2;
    if (gPatchFailures > 0) {
        gPatchFailures--;
        return -1;
    }
    gPatches++;
    return 0;
}

void JBLogErrorFunction(const char *format, ...) {
    (void)format;
}

#define task_for_pid test_task_for_pid
#define task_info test_task_info
#define task_resume test_task_resume
#define mach_port_deallocate test_mach_port_deallocate
#define kill test_kill
#include "launchd_release.c"
#undef task_info

static bool suspended(void) {
    return gStopped || gSuspendCount != 0;
}

static void check(bool passed, const char *test, const char *what) {
    if (passed)
        return;
    fprintf(stderr, "error: launchd release: %s: %s\n", test, what);
    gFailures++;
}

/* The number of calls until launchd runs, or 0. */
static int calls_until_running(int limit) {
    gPatches = 0;
    gRanUnpatched = gPatchedTooEarly = false;
    gCallsSuspended = 0;
    for (int call = 1; call <= limit; call++) {
        gCallsSuspended++;
        launchd_release_if_suspended();
        if (!suspended()) {
            gRanUnpatched = gPatches == 0;
            launchd_release_if_suspended();
            return call;
        }
    }
    return 0;
}

int main(void) {
    launchd_release_if_suspended();
    check(gPatches == 0, "running", "a launchd that runs is patched");

    gStopped = true, gSuspendCount = 1;
    check(calls_until_running(5) == 2 && !gRanUnpatched && !gPatchedTooEarly,
          "stopped",
          "it is not patched and resumed");

    /* The signal reached the old task: the process runs, its task does not. */
    gStopped = false, gSuspendCount = 1;
    check(calls_until_running(5) == 2 && !gRanUnpatched, "only the task", "it stays suspended");

    gStopped = true, gSuspendCount = 1, gPatchFailures = 3;
    check(calls_until_running(10) == 5 && !gRanUnpatched, "patch fails at first", "it does not wait for the patch");

    gStopped = true, gSuspendCount = 1, gPatchFailures = 1000;
    check(calls_until_running(LAUNCHD_RELEASE_PATCH_CALLS + 5) != 0, "patch always fails", "it stays suspended");
    gPatchFailures = 0;

    gStopped = true, gSuspendCount = 1, gTaskPortFails = true;
    check(calls_until_running(5) != 0, "no task port", "it stays suspended");
    gTaskPortFails = false;

    gStopped = false, gSuspendCount = 1, gStateFails = true;
    check(calls_until_running(5) != 0, "no process state", "it stays suspended");
    gStateFails = false;

    gStopped = false, gSuspendCount = 1, gSignalIsLost = true;
    check(calls_until_running(5) != 0, "signal is lost", "it stays suspended");

    check(gPorts == 0, "ports", "a task port is left over");
    return gFailures ? 1 : 0;
}
