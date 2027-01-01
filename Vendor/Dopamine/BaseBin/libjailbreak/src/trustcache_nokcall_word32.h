#ifndef TRUSTCACHE_NOKCALL_WORD32_H
#define TRUSTCACHE_NOKCALL_WORD32_H

#include <stdint.h>

#define TCN_WORD32_INTERNAL __attribute__((visibility("hidden")))

TCN_WORD32_INTERNAL int tcn_word32_environment_status(void);

/* Live words retain compare-before-write publication semantics. */
TCN_WORD32_INTERNAL int tcn_word32_compare_replace(uint64_t address, uint32_t expected, uint32_t desired);

#endif
