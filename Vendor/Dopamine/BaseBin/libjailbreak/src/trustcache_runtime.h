#ifndef TRUSTCACHE_RUNTIME_H
#define TRUSTCACHE_RUNTIME_H

#include <stdbool.h>
#include <stdint.h>
#include <xpc/xpc.h>

#include "trustcache_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TRUSTCACHE_SOURCE_OS UINT8_C(13)
#define TRUSTCACHE_SOURCE_APP UINT8_C(14)

typedef int (*trustcache_signed_loader)(void *context, uint8_t sourceKind);

int trustcache_owner_start(bool firstLoad, trustcache_signed_loader loader, void *loaderContext);
int trustcache_bootstrap_append_entries(const trustcache_entry_v1 *entries,
                                        uint32_t entryCount,
                                        const cdhash_t *requiredHashes,
                                        uint32_t requiredHashCount);

#pragma mark - Temporary bootstrap trust for IPA pre-removal

/*
 * The removal run temporarily overwrites one App/OS signed carrier to launch
 * jbctl. Restore that carrier before retiring kernel access. An append that
 * fails after a partial write can still return a snapshot in restoreOut;
 * whenever one is returned, restore it before disposing of it.
 */
typedef struct trustcache_bootstrap_restore trustcache_bootstrap_restore;
int trustcache_bootstrap_append_entries_reversible(const trustcache_entry_v1 *entries,
                                                   uint32_t entryCount,
                                                   const cdhash_t *requiredHashes,
                                                   uint32_t requiredHashCount,
                                                   trustcache_bootstrap_restore **restoreOut);
int trustcache_bootstrap_restore_source(const trustcache_bootstrap_restore *restore);
void trustcache_bootstrap_restore_dispose(trustcache_bootstrap_restore *restore);

#pragma mark - General trust-cache operations

int trustcache_append_entries(const trustcache_entry_v1 *entries, uint32_t entryCount);
int trustcache_append_cdhashes(const cdhash_t *hashes, uint32_t hashCount);
int trustcache_query_cdhash(const cdhash_t hash, bool *foundOut);
int trustcache_copy_info(xpc_object_t *infoOut);
int trustcache_owner_status(void);

#ifdef __cplusplus
}
#endif

#endif
