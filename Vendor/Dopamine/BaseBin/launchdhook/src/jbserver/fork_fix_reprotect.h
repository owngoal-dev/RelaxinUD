#ifndef LAUNCHDHOOK_FORK_FIX_REPROTECT_H
#define LAUNCHDHOOK_FORK_FIX_REPROTECT_H

#include <mach/mach.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

struct fork_fix_reprotect_range {
    uint64_t start;
    uint64_t size;
    vm_prot_t writeProt;
    vm_prot_t restoreProt;
};

struct fork_fix_reprotect_list {
    struct fork_fix_reprotect_range *items;
    size_t count;
    size_t capacity;
};

struct fork_fix_reprotect_error {
    const char *stage;
    int status;
    uint64_t address;
    size_t size;
};

bool fork_fix_needs_exec_reprotect(void);
void fork_fix_reprotect_list_reset(struct fork_fix_reprotect_list *list);
void fork_fix_reprotect_list_free(struct fork_fix_reprotect_list *list);

int fork_fix_reprotect_collect_entry(struct fork_fix_reprotect_list *list,
                                     uint64_t start,
                                     uint64_t end,
                                     uint8_t prot,
                                     uint8_t maxProt,
                                     bool userDebug);

int fork_fix_reprotect_child(pid_t childPid,
                             const struct fork_fix_reprotect_list *list,
                             struct fork_fix_reprotect_error *errorOut);

#endif
