#ifndef TRUSTCACHE_NOKCALL_MODEL_H
#define TRUSTCACHE_NOKCALL_MODEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "trustcache_types.h"

#define TCNM_HASH_SIZE CS_CDHASH_LEN
#define TCNM_ENTRY_V1_SIZE 22U
#define TCNM_ENTRY_V2_SIZE 24U
#define TCNM_MARKER_SIZE 16U
#define TCNM_FILE_HEADER_SIZE 24U
#define TCNM_MARKER_MAGIC UINT32_C(0x43544c52) /* "RLTC" */
#define TCNM_MARKER_VERSION UINT8_C(1)
#define TCNM_SOURCE_OS UINT8_C(13)
#define TCNM_SOURCE_APP UINT8_C(14)
#define TCNM_INTERNAL __attribute__((visibility("hidden")))

typedef trustcache_entry_v1 tcnm_entry;

typedef struct {
    uint32_t peerNodeLow32;
    uint32_t usedCount;
    uint8_t sourceKind;
} tcnm_marker;

TCNM_INTERNAL size_t tcnm_entry_stride(uint32_t version);
TCNM_INTERNAL bool tcnm_hash_is_zero(const uint8_t hash[TCNM_HASH_SIZE]);
TCNM_INTERNAL bool tcnm_source_kind_is_valid(uint8_t sourceKind);

TCNM_INTERNAL int tcnm_entries_normalize(const tcnm_entry *entries,
                                         uint32_t entryCount,
                                         tcnm_entry **entriesOut,
                                         uint32_t *entryCountOut);

TCNM_INTERNAL int tcnm_entries_validate_used(const uint8_t *raw, uint32_t usedCount, size_t stride);
TCNM_INTERNAL int tcnm_entries_merge(const uint8_t *currentRaw,
                                     uint32_t currentCount,
                                     size_t stride,
                                     const tcnm_entry *additions,
                                     uint32_t additionCount,
                                     uint8_t *targetRaw,
                                     uint32_t targetCapacity,
                                     uint32_t *usedCountOut);

TCNM_INTERNAL int tcnm_entries_query(const uint8_t *raw,
                                     uint32_t entryCount,
                                     size_t stride,
                                     const uint8_t hash[TCNM_HASH_SIZE],
                                     bool *foundOut);

TCNM_INTERNAL bool tcnm_entries_is_subset(const uint8_t *candidateRaw,
                                          uint32_t candidateCount,
                                          const uint8_t *containerRaw,
                                          uint32_t containerCount,
                                          size_t stride);

TCNM_INTERNAL void tcnm_entry_encode(uint8_t *raw, size_t stride, const tcnm_entry *entry);

TCNM_INTERNAL int tcnm_marker_encode(const tcnm_marker *marker, uint8_t bytes[TCNM_MARKER_SIZE]);
TCNM_INTERNAL int tcnm_marker_decode(const uint8_t bytes[TCNM_MARKER_SIZE], uint32_t capacity, tcnm_marker *markerOut);

#endif
