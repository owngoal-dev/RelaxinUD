#ifndef TRUSTCACHE_DYNAMIC_H
#define TRUSTCACHE_DYNAMIC_H

#include <stdbool.h>
#include <stdint.h>
#include <xpc/xpc.h>

#include "trustcache_types.h"

#ifdef __cplusplus
extern "C" {
#endif

int trustcache_dynamic_bootstrap_append_entries(const trustcache_entry_v1 *entries,
                                                uint32_t entryCount,
                                                const cdhash_t *requiredHashes,
                                                uint32_t requiredHashCount);
int trustcache_dynamic_owner_start(void);
int trustcache_dynamic_owner_append_entries(const trustcache_entry_v1 *entries, uint32_t entryCount);
int trustcache_dynamic_owner_query_cdhash(const cdhash_t hash, bool *foundOut);
int trustcache_dynamic_owner_copy_info(xpc_object_t *infoOut);
int trustcache_dynamic_owner_status(void);

#ifdef __cplusplus
}
#endif

#endif
