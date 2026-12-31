#include "launchd_release.h"

#include <libjailbreak/log.h>
#include <libjailbreak/roothider.h>

#include <mach/mach.h>
#include <signal.h>
#include <stdbool.h>

static bool launchd_task_is_suspended(task_t task) {
    mach_task_basic_info_data_t info = {0};
    mach_msg_type_number_t infoCount = MACH_TASK_BASIC_INFO_COUNT;
    return task_info(task, MACH_TASK_BASIC_INFO, (task_info_t)&info, &infoCount) == KERN_SUCCESS
        && info.suspend_count != 0;
}

void launchd_release_if_suspended(void) {
    static unsigned callsSuspended = 0;

    // Both are asked: the process can count as running while its task is still suspended.
    bool stopped = false;
    (void)proc_paused(1, &stopped);
    task_t task = MACH_PORT_NULL;
    if (task_for_pid(mach_task_self(), 1, &task) != KERN_SUCCESS)
        task = MACH_PORT_NULL;

    if (!stopped && (task == MACH_PORT_NULL || !launchd_task_is_suspended(task))) {
        callsSuspended = 0;
    } else if (++callsSuspended > 1) {
        // Not at the first call: the kernel is still setting up the flags of a process that has only just stopped.
        int patchStatus = roothide_patch_proc(1);
        bool resume = patchStatus == 0 || callsSuspended > LAUNCHD_RELEASE_PATCH_CALLS;
        if (resume) {
            (void)kill(1, SIGCONT);
            if (task != MACH_PORT_NULL && launchd_task_is_suspended(task))
                (void)task_resume(task);
        }
        if (callsSuspended <= LAUNCHD_RELEASE_PATCH_CALLS + 1)
            JBLogError("boomerang found launchd suspended calls=%u stopped=%d patch=%d resumed=%d",
                       callsSuspended,
                       stopped,
                       patchStatus,
                       resume);
    }

    if (task != MACH_PORT_NULL)
        mach_port_deallocate(mach_task_self(), task);
}
