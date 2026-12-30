#include "idownloadd-Bridging-Header.h"

#include <errno.h>
#include <kern_memorystatus.h>
#include <libproc.h>
#include <stdio.h>

static void report_jetsam_failure(const char *operation, pid_t pid, int status) {
    int errorNumber = errno;
    fprintf(stderr,
            "idownloadd: jetsam bypass failed operation=%s pid=%d status=%d errno=%d\n",
            operation,
            pid,
            status,
            errorNumber);
}

void bypass_jetsam_for_process(pid_t pid) {
    memorystatus_priority_properties_t properties = {JETSAM_PRIORITY_CRITICAL, 0};
    int status = memorystatus_control(MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES,
                                      pid,
                                      0,
                                      &properties,
                                      sizeof(properties));
    if (status < 0) {
        report_jetsam_failure("set_priority_properties", pid, status);
    }

    status = memorystatus_control(MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK, pid, -1, NULL, 0);
    if (status < 0) {
        report_jetsam_failure("clear_high_water_mark", pid, status);
    }

    status = memorystatus_control(MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT, pid, 0x400, NULL, 0);
    if (status < 0) {
        report_jetsam_failure("set_task_limit", pid, status);
    }

    status = memorystatus_control(MEMORYSTATUS_CMD_SET_PROCESS_IS_MANAGED, pid, 0, NULL, 0);
    if (status < 0) {
        report_jetsam_failure("clear_managed", pid, status);
    }

    status = memorystatus_control(MEMORYSTATUS_CMD_SET_PROCESS_IS_FREEZABLE, pid, 0, NULL, 0);
    if (status < 0) {
        report_jetsam_failure("clear_freezable", pid, status);
    }

    status = proc_track_dirty(pid, 0);
    if (status != 0) {
        report_jetsam_failure("disable_dirty_tracking", pid, status);
    }
}

uint64_t rlx_idownload_kernel_slide(void) {
    return kconstant(slide);
}

uint64_t rlx_idownload_kernel_base(void) {
    return kconstant(base);
}

bool rlx_idownload_kalloc_supported(void) {
    return gPrimitives.kalloc_global != NULL;
}

int rlx_idownload_kalloc(uint64_t *address, uint64_t size) {
    return kalloc(address, size);
}
