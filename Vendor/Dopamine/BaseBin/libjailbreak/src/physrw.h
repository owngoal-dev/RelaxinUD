#ifndef PHYSRW_H
#define PHYSRW_H

#include "primitives.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

// SPTM kernels always use PTE-only transport (including A13/A14/M1 on iOS 27+).
// PPL kernels on A10-A14/M1 use Full after the first launchd retrieval;
// PPL kernels on A15/M2 and later use PTE-only by default unless this switch is 0.
#ifndef RELAXIN_DISABLE_A15_PLUS_FULL_PHYSRW
#define RELAXIN_DISABLE_A15_PLUS_FULL_PHYSRW 1
#endif

/* Keep the full physical alias inside the reserved GPU-carveout VA window
 * (64GB..448GB). The old 0x7000000000 placement sat at the start of the top
 * user-VA L1 slot, where a platform process with extended VA support (such as
 * the post-userspace-reboot launchd) can have unrelated mappings, causing
 * pmap_map_in()'s whole-table precheck to fail. */
#define PPLRW_USER_MAPPING_OFFSET ((L1_BLOCK_SIZE * L1_BLOCK_COUNT) - 0x3000000000ULL)

bool physrw_full_handoff_enabled(void);
int physrw_handoff(pid_t pid);
int libjailbreak_physrw_init(bool receivedHandoff);
void *physrw_phystouaddr(uint64_t pa);
int physrw_physreadbuf(uint64_t pa, void *output, size_t size);
int physrw_physwritebuf(uint64_t pa, const void *input, size_t size);
int physrw_physaccess_mapped(uint64_t pa, uint64_t size, kernel_map_accessor accessorBlock);

#endif
