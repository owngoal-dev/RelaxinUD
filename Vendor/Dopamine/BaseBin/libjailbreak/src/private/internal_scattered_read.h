#ifndef RLX_INTERNAL_SCATTERED_READ_H
#define RLX_INTERNAL_SCATTERED_READ_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Only Relaxin-owned reads use this path; it does not replace public primitives.
__attribute__((visibility("hidden"))) bool rlx_internal_scattered_read_enabled(void);
__attribute__((visibility("hidden"))) int rlx_internal_scattered_kreadbuf(uint64_t address, void *output, size_t size);
__attribute__((visibility("hidden"))) int rlx_internal_scattered_slot_kreadbuf(uint64_t address,
                                                                               void *output,
                                                                               size_t size);

#endif
