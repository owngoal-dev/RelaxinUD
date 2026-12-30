#include "trustcache_nokcall_model.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(sizeof(tcnm_entry) == TCNM_ENTRY_V1_SIZE, "trust cache v1 entry layout changed");

static bool tcnm_stride_is_valid(size_t stride) {
    return stride == TCNM_HASH_SIZE || stride == TCNM_ENTRY_V1_SIZE || stride == TCNM_ENTRY_V2_SIZE;
}

static uint32_t tcnm_load_u32(const uint8_t bytes[4]) {
    return (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 | (uint32_t)bytes[2] << 16 | (uint32_t)bytes[3] << 24;
}

static void tcnm_store_u32(uint8_t bytes[4], uint32_t value) {
    bytes[0] = (uint8_t)value;
    bytes[1] = (uint8_t)(value >> 8);
    bytes[2] = (uint8_t)(value >> 16);
    bytes[3] = (uint8_t)(value >> 24);
}

size_t tcnm_entry_stride(uint32_t version) {
    switch (version) {
        case 0:
            return TCNM_HASH_SIZE;
        case 1:
            return TCNM_ENTRY_V1_SIZE;
        case 2:
            return TCNM_ENTRY_V2_SIZE;
        default:
            return 0;
    }
}

bool tcnm_hash_is_zero(const uint8_t hash[TCNM_HASH_SIZE]) {
    if (!hash)
        return false;
    uint8_t value = 0;
    for (size_t index = 0; index < TCNM_HASH_SIZE; index++)
        value |= hash[index];
    return value == 0;
}

bool tcnm_source_kind_is_valid(uint8_t sourceKind) {
    return sourceKind == TCNM_SOURCE_OS || sourceKind == TCNM_SOURCE_APP;
}

static int tcnm_entry_compare(const void *leftValue, const void *rightValue) {
    const tcnm_entry *left = leftValue;
    const tcnm_entry *right = rightValue;
    int comparison = memcmp(left->hash, right->hash, TCNM_HASH_SIZE);
    if (comparison != 0)
        return comparison;
    if (left->hash_type != right->hash_type)
        return left->hash_type < right->hash_type ? -1 : 1;
    if (left->flags != right->flags)
        return left->flags < right->flags ? -1 : 1;
    return 0;
}

int tcnm_entries_normalize(const tcnm_entry *entries,
                           uint32_t entryCount,
                           tcnm_entry **entriesOut,
                           uint32_t *entryCountOut) {
    if (!entriesOut || !entryCountOut || (entryCount && !entries))
        return EINVAL;
    *entriesOut = NULL;
    *entryCountOut = 0;
    if (!entryCount)
        return 0;
    if ((size_t)entryCount > SIZE_MAX / sizeof(*entries))
        return EOVERFLOW;

    tcnm_entry *normalized = malloc((size_t)entryCount * sizeof(*normalized));
    if (!normalized)
        return ENOMEM;
    memcpy(normalized, entries, (size_t)entryCount * sizeof(*normalized));
    qsort(normalized, entryCount, sizeof(*normalized), tcnm_entry_compare);

    uint32_t uniqueCount = 0;
    for (uint32_t index = 0; index < entryCount; index++) {
        if (tcnm_hash_is_zero(normalized[index].hash)) {
            free(normalized);
            return EINVAL;
        }
        if (uniqueCount && memcmp(normalized[uniqueCount - 1].hash, normalized[index].hash, TCNM_HASH_SIZE) == 0)
            continue;
        normalized[uniqueCount++] = normalized[index];
    }
    *entriesOut = normalized;
    *entryCountOut = uniqueCount;
    return 0;
}

int tcnm_entries_validate_used(const uint8_t *raw, uint32_t usedCount, size_t stride) {
    if ((usedCount && !raw) || !tcnm_stride_is_valid(stride))
        return EINVAL;
    for (uint32_t index = 0; index < usedCount; index++) {
        const uint8_t *entry = raw + (size_t)index * stride;
        if (tcnm_hash_is_zero(entry))
            return EPROTO;
        if (index && memcmp(raw + (size_t)(index - 1) * stride, entry, TCNM_HASH_SIZE) >= 0)
            return EPROTO;
    }
    return 0;
}

void tcnm_entry_encode(uint8_t *raw, size_t stride, const tcnm_entry *entry) {
    if (!raw || !entry || !tcnm_stride_is_valid(stride))
        return;
    memset(raw, 0, stride);
    memcpy(raw, entry->hash, TCNM_HASH_SIZE);
    if (stride >= TCNM_ENTRY_V1_SIZE) {
        raw[TCNM_HASH_SIZE] = entry->hash_type;
        raw[TCNM_HASH_SIZE + 1] = entry->flags;
    }
}

int tcnm_entries_merge(const uint8_t *currentRaw,
                       uint32_t currentCount,
                       size_t stride,
                       const tcnm_entry *additions,
                       uint32_t additionCount,
                       uint8_t *targetRaw,
                       uint32_t targetCapacity,
                       uint32_t *usedCountOut) {
    if ((currentCount && !currentRaw) || (additionCount && !additions) || !targetRaw || !targetCapacity || !usedCountOut
        || !tcnm_stride_is_valid(stride)) {
        return EINVAL;
    }
    int status = tcnm_entries_validate_used(currentRaw, currentCount, stride);
    if (status != 0)
        return status;

    tcnm_entry *normalized = NULL;
    uint32_t normalizedCount = 0;
    status = tcnm_entries_normalize(additions, additionCount, &normalized, &normalizedCount);
    if (status != 0)
        return status;

    uint32_t currentIndex = 0;
    uint32_t additionIndex = 0;
    uint32_t targetCount = 0;
    while (currentIndex < currentCount || additionIndex < normalizedCount) {
        bool useCurrent = false;
        if (currentIndex < currentCount) {
            useCurrent = additionIndex == normalizedCount
                || memcmp(currentRaw + (size_t)currentIndex * stride, normalized[additionIndex].hash, TCNM_HASH_SIZE)
                    <= 0;
        }
        if (targetCount == targetCapacity) {
            free(normalized);
            return ENOSPC;
        }
        uint8_t *target = targetRaw + (size_t)targetCount * stride;
        if (useCurrent) {
            const uint8_t *current = currentRaw + (size_t)currentIndex * stride;
            memcpy(target, current, stride);
            if (additionIndex < normalizedCount
                && memcmp(current, normalized[additionIndex].hash, TCNM_HASH_SIZE) == 0) {
                additionIndex++;
            }
            currentIndex++;
        } else {
            tcnm_entry_encode(target, stride, &normalized[additionIndex]);
            additionIndex++;
        }
        targetCount++;
    }
    free(normalized);

    /* TXM searches the fixed header length, so empty slots must sort first. */
    size_t usedSize = (size_t)targetCount * stride;
    size_t unusedSize = (size_t)(targetCapacity - targetCount) * stride;
    if (usedSize)
        memmove(targetRaw + unusedSize, targetRaw, usedSize);
    memset(targetRaw, 0, unusedSize);
    *usedCountOut = targetCount;
    return tcnm_entries_validate_used(targetRaw + unusedSize, targetCount, stride);
}

int tcnm_entries_query(const uint8_t *raw,
                       uint32_t entryCount,
                       size_t stride,
                       const uint8_t hash[TCNM_HASH_SIZE],
                       bool *foundOut) {
    if ((entryCount && !raw) || !hash || !foundOut || tcnm_hash_is_zero(hash) || !tcnm_stride_is_valid(stride))
        return EINVAL;
    *foundOut = false;
    uint32_t left = 0;
    uint32_t right = entryCount;
    while (left < right) {
        uint32_t middle = left + (right - left) / 2;
        const uint8_t *entry = raw + (size_t)middle * stride;
        int comparison = memcmp(hash, entry, TCNM_HASH_SIZE);
        if (comparison == 0) {
            *foundOut = true;
            return 0;
        }
        if (comparison < 0)
            right = middle;
        else
            left = middle + 1;
    }
    return 0;
}

bool tcnm_entries_is_subset(const uint8_t *candidateRaw,
                            uint32_t candidateCount,
                            const uint8_t *containerRaw,
                            uint32_t containerCount,
                            size_t stride) {
    if ((candidateCount && !candidateRaw) || (containerCount && !containerRaw) || !tcnm_stride_is_valid(stride)) {
        return false;
    }
    if (tcnm_entries_validate_used(candidateRaw, candidateCount, stride) != 0
        || tcnm_entries_validate_used(containerRaw, containerCount, stride) != 0) {
        return false;
    }
    uint32_t candidateIndex = 0;
    uint32_t containerIndex = 0;
    while (candidateIndex < candidateCount && containerIndex < containerCount) {
        int comparison = memcmp(candidateRaw + (size_t)candidateIndex * stride,
                                containerRaw + (size_t)containerIndex * stride,
                                TCNM_HASH_SIZE);
        if (comparison == 0) {
            candidateIndex++;
            containerIndex++;
        } else if (comparison > 0) {
            containerIndex++;
        } else {
            return false;
        }
    }
    return candidateIndex == candidateCount;
}

int tcnm_marker_encode(const tcnm_marker *marker, uint8_t bytes[TCNM_MARKER_SIZE]) {
    if (!marker || !bytes || !tcnm_source_kind_is_valid(marker->sourceKind))
        return EINVAL;
    memset(bytes, 0, TCNM_MARKER_SIZE);
    tcnm_store_u32(bytes, TCNM_MARKER_MAGIC);
    tcnm_store_u32(bytes + 4, marker->peerNodeLow32);
    tcnm_store_u32(bytes + 8, marker->usedCount);
    bytes[12] = TCNM_MARKER_VERSION;
    bytes[13] = marker->sourceKind;
    return 0;
}

int tcnm_marker_decode(const uint8_t bytes[TCNM_MARKER_SIZE], uint32_t capacity, tcnm_marker *markerOut) {
    if (!bytes || !capacity || !markerOut)
        return EINVAL;
    if (tcnm_load_u32(bytes) != TCNM_MARKER_MAGIC || bytes[12] != TCNM_MARKER_VERSION
        || !tcnm_source_kind_is_valid(bytes[13]) || bytes[14] != 0 || bytes[15] != 0) {
        return ENOENT;
    }
    uint32_t usedCount = tcnm_load_u32(bytes + 8);
    if (usedCount > capacity)
        return EPROTO;
    *markerOut = (tcnm_marker){
        .peerNodeLow32 = tcnm_load_u32(bytes + 4),
        .usedCount = usedCount,
        .sourceKind = bytes[13],
    };
    return 0;
}
