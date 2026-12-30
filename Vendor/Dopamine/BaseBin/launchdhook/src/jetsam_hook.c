#include <kern_memorystatus.h>
#include <string.h>
#include <substrate.h>
#include <sys/sysctl.h>
#include <unistd.h>

// Allocated page tables (created by the physical read/write handoff) count toward the physical memory footprint of
// the process that created them. Unfortunately, that means jetsam kills us if we do it too often. For launchd, we
// therefore prevent it from enabling jetsam using this hook.

int (*memorystatus_control_orig)(uint32_t command, int32_t pid, uint32_t flags, void *buffer, size_t bufferSize);

int memorystatus_control_hook(uint32_t command, int32_t pid, uint32_t flags, void *buffer, size_t bufferSize) {
    if (command == MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT) {
        return 0;
    }
    return memorystatus_control_orig(command, pid, flags, buffer, bufferSize);
}

void init_jetsam_hook(void) {
    memorystatus_control(MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT, 1, -1, NULL, 0);
    memorystatus_control(MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK, 1, -1, NULL, 0);
    MSHookFunction((void *)memorystatus_control,
                   (void *)memorystatus_control_hook,
                   (void **)&memorystatus_control_orig);
}
