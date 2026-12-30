#ifndef TRUSTCACHE_COMPAT_H
#define TRUSTCACHE_COMPAT_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <uuid/uuid.h>

#include "trustcache_types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct trustcache_file_v1 {
    uint32_t version;
    uuid_t uuid;
    uint32_t length;
    trustcache_entry_v1 entries[];
} __attribute__((packed)) trustcache_file_v1;

int trustcache_list_insert(uint64_t tcKaddr);

int jb_trustcache_append_entries(const trustcache_entry_v1 *entries, uint32_t entryCount);
int jb_trustcache_append_entry(trustcache_entry_v1 entry);
int jb_trustcache_append_cdhashes(const cdhash_t *hashes, uint32_t hashCount);

int jb_trustcache_add_entries(trustcache_entry_v1 *entries, uint32_t entryCount);
int jb_trustcache_add_entry(trustcache_entry_v1 entry);
int jb_trustcache_add_cdhashes(cdhash_t *hashes, uint32_t hashCount);
int jb_trustcache_add_file(const char *filePath);
int jb_trustcache_add_directory(const char *directoryPath, bool recursive);

void jb_trustcache_debug_print(FILE *file);

int trustcache_file_upload(trustcache_file_v1 *tc);
int trustcache_file_upload_with_uuid(trustcache_file_v1 *tc, uuid_t uuid);
int trustcache_file_build_from_cdhashes(cdhash_t *hashes, uint32_t hashCount, trustcache_file_v1 **fileOut);
int trustcache_file_build_from_path(const char *path, trustcache_file_v1 **fileOut);

bool is_cdhash_trustcached(cdhash_t hash);

#ifdef __cplusplus
}
#endif

#endif
