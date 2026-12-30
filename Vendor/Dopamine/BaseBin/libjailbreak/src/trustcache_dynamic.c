#include "trustcache_dynamic.h"

#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "info.h"
#include "log.h"
#include "primitives.h"
#include "primitives_IOSurface.h"
#include "trustcache_nokcall_layout.h"
#include "trustcache_nokcall_model.h"

#define TCD_ALLOCATION_SIZE UINT64_C(0x4000)
#define TCD_NODE_STORAGE_SIZE 0x40U
#define TCD_NODE_TYPE UINT8_C(5)
#define TCD_MAGIC UINT64_C(0x424a424a424a424a)
#define TCD_PPL_LIST_SLOT_OFFSET UINT64_C(0x20)
#define TCD_POINTER_MINIMUM UINT64_C(0xffff000000000000)

typedef tcnl_node_view tcd_node;

typedef struct {
    uint32_t version;
    uint8_t uuid[16];
    uint32_t length;
    trustcache_entry_v1 entries[];
} __attribute__((packed)) tcd_file;

typedef struct {
    uint8_t nodeStorage[TCD_NODE_STORAGE_SIZE];
    uint64_t magic;
    tcd_file file;
} __attribute__((packed)) tcd_allocation;

typedef struct {
    uint64_t address;
    tcd_node raw;
    uint64_t next;
    uint64_t module;
    uint32_t version;
    uint8_t uuid[16];
    uint32_t length;
    size_t stride;
    int status;
    bool own;
} tcd_observed_node;

typedef struct {
    uint64_t listSlot;
    uint64_t head;
    tcd_observed_node *nodes;
    uint32_t count;
    int status;
    bool complete;
} tcd_snapshot;

typedef struct {
    pthread_mutex_t lock;
    bool started;
} tcd_owner;

static tcd_owner gDynamicOwner = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
};

#define TCD_ENTRY_CAPACITY                                                                                             \
    ((uint32_t)((TCD_ALLOCATION_SIZE - offsetof(tcd_allocation, file.entries)) / sizeof(trustcache_entry_v1)))

_Static_assert(offsetof(tcd_allocation, magic) == 0x40U, "Dopamine trust-cache magic layout changed");
_Static_assert(offsetof(tcd_allocation, file) == 0x48U, "Dopamine trust-cache file layout changed");
_Static_assert(sizeof(trustcache_entry_v1) == 22U, "trust-cache v1 entry layout changed");
_Static_assert(TCD_ENTRY_CAPACITY > 0, "Dopamine trust-cache allocation cannot hold entries");

static int tcd_status(int status) {
    return status == 0 ? 0 : (status > 0 && status <= ELAST ? status : EIO);
}

static int tcd_failure(const char *phase, int status, uint64_t node) {
    status = tcd_status(status);
    fprintf(stderr, "[trustcache-dynamic] phase=%s status=%d node=0x%llx\n", phase, status, (unsigned long long)node);
    fflush(stderr);
    JBLogError("trustcache-dynamic phase=%s status=%d node=0x%llx", phase, status, (unsigned long long)node);
    return status;
}

static bool tcd_pointer(uint64_t rawPointer, size_t alignment, uint64_t *pointerOut) {
    if (!rawPointer || !alignment || (alignment & (alignment - 1)) != 0)
        return false;
    uint64_t pointer = UNSIGN_PTR(rawPointer);
    if (pointer < TCD_POINTER_MINIMUM || (pointer & (alignment - 1)) != 0)
        return false;
    if (pointerOut)
        *pointerOut = pointer;
    return true;
}

static bool tcd_kernel_pointer(uint64_t pointer, size_t alignment) {
    return tcd_pointer(pointer, alignment, NULL);
}

static int tcd_read(uint64_t address, void *output, size_t size) {
    if (!address || !output || !size || address > UINT64_MAX - (size - 1))
        return EINVAL;
    memset(output, 0, size);
    return tcd_status(kreadbuf(address, output, size));
}

static int tcd_write_protected(uint64_t address, const void *input, size_t size) {
    if (!address || (!input && size) || address > UINT64_MAX - size)
        return EINVAL;
    return size ? tcd_status(kwritebuf_protected(address, input, size)) : 0;
}

static int tcd_system_layout(tcnl_layout *layoutOut) {
    if (!layoutOut)
        return EINVAL;
    *layoutOut = (tcnl_layout){
        .nodeSize = ksizeof(trustcache),
        .nextOffset = koffsetof(trustcache, nextptr),
        .previousOffset = koffsetof(trustcache, prevptr),
        .typeOffset = koffsetof(trustcache, type),
        .moduleSizeOffset = koffsetof(trustcache, size),
        .moduleOffset = koffsetof(trustcache, fileptr),
    };
    int status = tcnl_layout_validate(layoutOut);
    if (status != 0)
        return status;
    return layoutOut->nodeSize <= TCD_NODE_STORAGE_SIZE ? 0 : EOVERFLOW;
}

static int tcd_encode_node(const tcnl_layout *layout,
                           void *storage,
                           size_t storageSize,
                           uint64_t next,
                           uint64_t module) {
    if (!layout || !storage || !module || tcnl_layout_validate(layout) != 0 || layout->nodeSize > storageSize)
        return EINVAL;
    memset(storage, 0, storageSize);
    uint8_t *raw = storage;
    memcpy(raw + layout->nextOffset, &next, sizeof(next));
    raw[layout->typeOffset] = TCD_NODE_TYPE;
    if (layout->moduleSizeOffset) {
        uint64_t moduleSize = TCD_ALLOCATION_SIZE;
        memcpy(raw + layout->moduleSizeOffset, &moduleSize, sizeof(moduleSize));
    }
    memcpy(raw + layout->moduleOffset, &module, sizeof(module));
    return 0;
}

static int tcd_resolve_ppl_list_slot(uint64_t *listSlotOut) {
    if (!listSlotOut)
        return EINVAL;
    *listSlotOut = 0;
    if (system_info_uses_sptm())
        return ENOTSUP;

    uint64_t runtime = ksymbol(ppl_trust_cache_rt);
    if (!tcd_kernel_pointer(runtime, sizeof(uint64_t)))
        return ENOENT;
    uint64_t rawListSlot = 0;
    int status = tcd_read(runtime + TCD_PPL_LIST_SLOT_OFFSET, &rawListSlot, sizeof(rawListSlot));
    if (status != 0)
        return status;
    uint64_t listSlot = 0;
    if (!tcd_pointer(rawListSlot, sizeof(uint64_t), &listSlot))
        return EFAULT;
    *listSlotOut = listSlot;
    return 0;
}

static void tcd_snapshot_dispose(tcd_snapshot *snapshot) {
    if (!snapshot)
        return;
    free(snapshot->nodes);
    memset(snapshot, 0, sizeof(*snapshot));
}

static bool tcd_snapshot_contains_node(const tcd_snapshot *snapshot, uint64_t address) {
    for (uint32_t index = 0; index < snapshot->count; index++) {
        if (snapshot->nodes[index].address == address)
            return true;
    }
    return false;
}

static int tcd_read_observed_node(const tcnl_layout *layout, uint64_t address, tcd_observed_node *nodeOut) {
    if (!layout || !nodeOut || layout->nodeSize > TCD_NODE_STORAGE_SIZE)
        return EINVAL;
    memset(nodeOut, 0, sizeof(*nodeOut));
    nodeOut->address = address;

    uint8_t raw[TCD_NODE_STORAGE_SIZE] = {0};
    int status = tcd_read(address, raw, layout->nodeSize);
    if (status != 0)
        return status;
    status = tcnl_node_decode(layout, raw, layout->nodeSize, &nodeOut->raw);
    if (status != 0)
        return status;
    if (nodeOut->raw.next && !tcd_pointer(nodeOut->raw.next, sizeof(uint64_t), &nodeOut->next))
        return EFAULT;
    if (!tcd_pointer(nodeOut->raw.module, 1, &nodeOut->module)) {
        nodeOut->status = EFAULT;
        return 0;
    }

    tcd_file file = {0};
    status = tcd_read(nodeOut->module, &file, sizeof(file));
    if (status != 0) {
        nodeOut->status = status;
        return 0;
    }
    nodeOut->version = file.version;
    memcpy(nodeOut->uuid, file.uuid, sizeof(nodeOut->uuid));
    nodeOut->length = file.length;
    nodeOut->stride = tcnm_entry_stride(file.version);
    if (!nodeOut->stride || (uint64_t)nodeOut->length > (UINT64_MAX - sizeof(tcd_file)) / nodeOut->stride) {
        nodeOut->status = EPROTO;
        return 0;
    }
    uint64_t logicalSize = sizeof(tcd_file) + (uint64_t)nodeOut->length * nodeOut->stride;
    if (nodeOut->raw.moduleSize
        && (nodeOut->raw.moduleSize < sizeof(tcd_file) || logicalSize > nodeOut->raw.moduleSize)) {
        nodeOut->status = EPROTO;
        return 0;
    }
    if (address <= UINT64_MAX - offsetof(tcd_allocation, file)
        && nodeOut->module == address + offsetof(tcd_allocation, file) && nodeOut->version == 1
        && nodeOut->length <= TCD_ENTRY_CAPACITY && logicalSize <= TCD_ALLOCATION_SIZE) {
        uint64_t magic = 0;
        status = tcd_read(address + offsetof(tcd_allocation, magic), &magic, sizeof(magic));
        if (status != 0) {
            nodeOut->status = status;
            return 0;
        }
        nodeOut->own = magic == TCD_MAGIC;
    }
    if (!nodeOut->raw.moduleSize) {
        nodeOut->raw.moduleSize = nodeOut->own ? TCD_ALLOCATION_SIZE - offsetof(tcd_allocation, file) : logicalSize;
    }
    return 0;
}

/* JB_MAGIC identifies the Dopamine allocation format, not the creating process. */
static uint32_t tcd_owned_capacity(const tcd_observed_node *node) {
    if (!node->own || node->raw.moduleSize < sizeof(tcd_file))
        return 0;
    uint64_t capacity = (node->raw.moduleSize - sizeof(tcd_file)) / sizeof(trustcache_entry_v1);
    return capacity < TCD_ENTRY_CAPACITY ? (uint32_t)capacity : TCD_ENTRY_CAPACITY;
}

static int tcd_scan(tcd_snapshot *snapshot) {
    if (!snapshot)
        return EINVAL;
    memset(snapshot, 0, sizeof(*snapshot));

    tcnl_layout layout = {0};
    int status = tcd_system_layout(&layout);
    if (status != 0) {
        snapshot->status = status;
        return status;
    }

    status = tcd_resolve_ppl_list_slot(&snapshot->listSlot);
    if (status != 0) {
        snapshot->status = status;
        return status;
    }
    uint64_t rawHead = 0;
    status = tcd_read(snapshot->listSlot, &rawHead, sizeof(rawHead));
    if (status != 0) {
        snapshot->status = status;
        return status;
    }
    if (!rawHead) {
        snapshot->complete = true;
        return 0;
    }
    if (!tcd_pointer(rawHead, sizeof(uint64_t), &snapshot->head)) {
        snapshot->status = EFAULT;
        return EFAULT;
    }

    uint64_t address = snapshot->head;
    while (address) {
        if (tcd_snapshot_contains_node(snapshot, address)) {
            snapshot->status = ELOOP;
            return ELOOP;
        }
        if (snapshot->count == UINT32_MAX || (size_t)snapshot->count == SIZE_MAX / sizeof(*snapshot->nodes)) {
            snapshot->status = EOVERFLOW;
            return EOVERFLOW;
        }
        tcd_observed_node *nodes = realloc(snapshot->nodes, ((size_t)snapshot->count + 1) * sizeof(*snapshot->nodes));
        if (!nodes) {
            snapshot->status = ENOMEM;
            return ENOMEM;
        }
        snapshot->nodes = nodes;
        tcd_observed_node *node = &snapshot->nodes[snapshot->count++];
        status = tcd_read_observed_node(&layout, address, node);
        if (status != 0) {
            snapshot->status = status;
            return status;
        }
        if (node->status != 0 && snapshot->status == 0)
            snapshot->status = node->status;
        address = node->next;
    }
    snapshot->complete = true;
    return 0;
}

static int tcd_query_node(const tcd_observed_node *node, const uint8_t hash[CS_CDHASH_LEN], bool *foundOut) {
    if (!node || !hash || !foundOut)
        return EINVAL;
    *foundOut = false;
    if (node->status != 0)
        return node->status;

    uint32_t left = 0;
    uint32_t right = node->length;
    while (left < right) {
        uint32_t middle = left + (right - left) / 2;
        uint64_t offset = sizeof(tcd_file) + (uint64_t)middle * node->stride;
        if (node->module > UINT64_MAX - offset)
            return EOVERFLOW;
        uint8_t observed[CS_CDHASH_LEN] = {0};
        int status = tcd_read(node->module + offset, observed, sizeof(observed));
        if (status != 0)
            return status;
        int comparison = memcmp(hash, observed, sizeof(observed));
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

static int tcd_snapshot_query(const tcd_snapshot *snapshot, const uint8_t hash[CS_CDHASH_LEN], bool *foundOut) {
    if (!snapshot || !hash || !foundOut)
        return EINVAL;
    *foundOut = false;
    int firstFailure = 0;
    for (uint32_t index = 0; index < snapshot->count; index++) {
        bool found = false;
        int status = tcd_query_node(&snapshot->nodes[index], hash, &found);
        if (status != 0) {
            if (firstFailure == 0)
                firstFailure = status;
            continue;
        }
        if (found) {
            *foundOut = true;
            return 0;
        }
    }
    return firstFailure;
}

static int tcd_verify_published(const tcnl_layout *layout,
                                uint64_t listSlot,
                                uint64_t nodeAddress,
                                uint64_t previousHead,
                                const void *expected,
                                size_t expectedSize,
                                const cdhash_t *requiredHashes,
                                uint32_t requiredHashCount) {
    uint64_t observedHead = 0;
    int status = tcd_read(listSlot, &observedHead, sizeof(observedHead));
    if (status != 0)
        return status;
    if (UNSIGN_PTR(observedHead) != nodeAddress)
        return EIO;

    if (previousHead && layout->previousOffset) {
        uint64_t observedPrevious = 0;
        status = tcd_read(previousHead + layout->previousOffset, &observedPrevious, sizeof(observedPrevious));
        if (status != 0)
            return status;
        if (UNSIGN_PTR(observedPrevious) != nodeAddress)
            return EIO;
    }

    void *readback = malloc(expectedSize);
    if (!readback)
        return ENOMEM;
    status = tcd_read(nodeAddress, readback, expectedSize);
    if (status == 0 && memcmp(readback, expected, expectedSize) != 0)
        status = EIO;
    if (status == 0) {
        const tcd_allocation *allocation = readback;
        for (uint32_t index = 0; index < requiredHashCount; index++) {
            bool found = false;
            status = tcnm_entries_query((const uint8_t *)allocation->file.entries,
                                        allocation->file.length,
                                        sizeof(trustcache_entry_v1),
                                        requiredHashes[index],
                                        &found);
            if (status != 0 || !found) {
                if (status == 0)
                    status = ENOENT;
                break;
            }
        }
    }
    free(readback);
    return status;
}

int trustcache_dynamic_bootstrap_append_entries(const trustcache_entry_v1 *entries,
                                                uint32_t entryCount,
                                                const cdhash_t *requiredHashes,
                                                uint32_t requiredHashCount) {
    if (!entries || !entryCount || (requiredHashCount && !requiredHashes))
        return EINVAL;

    trustcache_entry_v1 *normalized = NULL;
    uint32_t normalizedCount = 0;
    int status = tcnm_entries_normalize(entries, entryCount, &normalized, &normalizedCount);
    if (status != 0)
        return tcd_failure("bootstrap.normalize", status, 0);
    if ((size_t)normalizedCount
        > (TCD_ALLOCATION_SIZE - offsetof(tcd_allocation, file.entries)) / sizeof(*normalized)) {
        free(normalized);
        return tcd_failure("bootstrap.capacity", ENOSPC, 0);
    }

    tcnl_layout layout = {0};
    status = tcd_system_layout(&layout);
    if (status != 0) {
        free(normalized);
        return tcd_failure("bootstrap.layout", status, 0);
    }

    uint64_t listSlot = 0;
    status = tcd_resolve_ppl_list_slot(&listSlot);
    if (status != 0) {
        free(normalized);
        return tcd_failure("bootstrap.list_slot", status, 0);
    }
    uint64_t previousHeadRaw = 0;
    status = tcd_read(listSlot, &previousHeadRaw, sizeof(previousHeadRaw));
    uint64_t previousHead = UNSIGN_PTR(previousHeadRaw);
    if (status != 0 || (previousHead && !tcd_kernel_pointer(previousHead, sizeof(uint64_t)))) {
        free(normalized);
        return tcd_failure("bootstrap.list_head", status != 0 ? status : EFAULT, 0);
    }

    libjailbreak_IOSurface_kalloc_init();
    if (!gPrimitives.kalloc_global) {
        free(normalized);
        return tcd_failure("bootstrap.kalloc_init", ENOTSUP, 0);
    }
    uint64_t nodeAddress = 0;
    status = tcd_status(gPrimitives.kalloc_global(&nodeAddress, TCD_ALLOCATION_SIZE));
    if (status != 0 || !tcd_kernel_pointer(nodeAddress, sizeof(uint64_t))) {
        free(normalized);
        return tcd_failure("bootstrap.kalloc", status != 0 ? status : EFAULT, nodeAddress);
    }

    size_t imageSize = offsetof(tcd_allocation, file.entries) + (size_t)normalizedCount * sizeof(*normalized);
    tcd_allocation *allocation = calloc(1, imageSize);
    if (!allocation) {
        free(normalized);
        return tcd_failure("bootstrap.image", ENOMEM, nodeAddress);
    }
    status = tcd_encode_node(&layout,
                             allocation->nodeStorage,
                             sizeof(allocation->nodeStorage),
                             previousHead,
                             nodeAddress + offsetof(tcd_allocation, file));
    if (status != 0) {
        free(allocation);
        free(normalized);
        return tcd_failure("bootstrap.encode_node", status, nodeAddress);
    }
    allocation->magic = TCD_MAGIC;
    allocation->file.version = 1;
    arc4random_buf(allocation->file.uuid, sizeof(allocation->file.uuid));
    allocation->file.length = normalizedCount;
    memcpy(allocation->file.entries, normalized, (size_t)normalizedCount * sizeof(*normalized));
    free(normalized);

    status = tcd_write_protected(nodeAddress, allocation, imageSize);
    if (status != 0) {
        free(allocation);
        return tcd_failure("bootstrap.write_node", status, nodeAddress);
    }
    if (previousHead && layout.previousOffset) {
        status = tcd_write_protected(previousHead + layout.previousOffset, &nodeAddress, sizeof(nodeAddress));
        if (status != 0) {
            free(allocation);
            return tcd_failure("bootstrap.link_previous", status, nodeAddress);
        }
    }
    status = tcd_write_protected(listSlot, &nodeAddress, sizeof(nodeAddress));
    if (status != 0) {
        if (previousHead && layout.previousOffset) {
            uint64_t zero = 0;
            int rollbackStatus = tcd_write_protected(previousHead + layout.previousOffset, &zero, sizeof(zero));
            if (rollbackStatus != 0)
                tcd_failure("bootstrap.rollback_previous", rollbackStatus, nodeAddress);
        }
        free(allocation);
        return tcd_failure("bootstrap.publish_head", status, nodeAddress);
    }

    status = tcd_verify_published(&layout,
                                  listSlot,
                                  nodeAddress,
                                  previousHead,
                                  allocation,
                                  imageSize,
                                  requiredHashes,
                                  requiredHashCount);
    free(allocation);
    if (status != 0)
        return tcd_failure("bootstrap.readback", status, nodeAddress);

    fprintf(
        stderr,
        "[trustcache-dynamic] phase=bootstrap.published status=0 node=0x%llx previous=0x%llx entries=%u " "layout={size=0x%x,next=0x%x,previous=0x%x,type=0x%x,module-size=0x%x,module=0x%x}\n",
        (unsigned long long)nodeAddress,
        (unsigned long long)previousHead,
        normalizedCount,
        layout.nodeSize,
        layout.nextOffset,
        layout.previousOffset,
        layout.typeOffset,
        layout.moduleSizeOffset,
        layout.moduleOffset);
    fflush(stderr);
    return 0;
}

static int tcd_owner_lock(void) {
    if (getpid() != 1)
        return EPERM;
    int status = pthread_mutex_lock(&gDynamicOwner.lock);
    if (status != 0)
        return status;
    if (!gDynamicOwner.started) {
        pthread_mutex_unlock(&gDynamicOwner.lock);
        return ENXIO;
    }
    return 0;
}

static int tcd_read_owned_entries(const tcd_observed_node *node, trustcache_entry_v1 **entriesOut) {
    if (!node || !node->own || !entriesOut)
        return EINVAL;
    *entriesOut = NULL;
    if (!node->length)
        return 0;
    if ((size_t)node->length > SIZE_MAX / sizeof(trustcache_entry_v1))
        return EOVERFLOW;

    size_t size = (size_t)node->length * sizeof(trustcache_entry_v1);
    trustcache_entry_v1 *entries = malloc(size);
    if (!entries)
        return ENOMEM;
    int status = tcd_read(node->module + offsetof(tcd_file, entries), entries, size);
    if (status == 0)
        status = tcnm_entries_validate_used((const uint8_t *)entries, node->length, sizeof(*entries));
    if (status != 0) {
        free(entries);
        return status;
    }
    *entriesOut = entries;
    return 0;
}

static int tcd_append_owned_node(const tcd_observed_node *node,
                                 const trustcache_entry_v1 *additions,
                                 uint32_t additionCount) {
    if (!node || !node->own || !additions || !additionCount)
        return EINVAL;
    uint32_t capacity = tcd_owned_capacity(node);
    if (node->length > capacity || additionCount > capacity - node->length)
        return ENOSPC;

    trustcache_entry_v1 *current = NULL;
    int status = tcd_read_owned_entries(node, &current);
    if (status != 0)
        return status;
    uint32_t combinedCount = node->length + additionCount;
    trustcache_entry_v1 *combined = malloc((size_t)combinedCount * sizeof(*combined));
    if (!combined) {
        free(current);
        return ENOMEM;
    }
    if (node->length)
        memcpy(combined, current, (size_t)node->length * sizeof(*combined));
    memcpy(combined + node->length, additions, (size_t)additionCount * sizeof(*combined));
    free(current);
    trustcache_entry_v1 *normalized = NULL;
    uint32_t uniqueCount = 0;
    status = tcnm_entries_normalize(combined, combinedCount, &normalized, &uniqueCount);
    free(combined);
    if (status != 0)
        return status;
    combined = normalized;

    uint64_t entriesAddress = node->module + offsetof(tcd_file, entries);
    size_t entriesSize = (size_t)uniqueCount * sizeof(*combined);
    status = tcd_write_protected(entriesAddress, combined, entriesSize);
    if (status == 0) {
        status = tcd_write_protected(node->module + offsetof(tcd_file, length), &uniqueCount, sizeof(uniqueCount));
    }
    if (status == 0) {
        tcd_file readback = {0};
        status = tcd_read(node->module, &readback, sizeof(readback));
        if (status == 0 && readback.length != uniqueCount)
            status = EIO;
    }
    if (status == 0) {
        trustcache_entry_v1 *readback = malloc(entriesSize);
        if (!readback) {
            status = ENOMEM;
        } else {
            status = tcd_read(entriesAddress, readback, entriesSize);
            if (status == 0 && memcmp(readback, combined, entriesSize) != 0)
                status = EIO;
            free(readback);
        }
    }
    free(combined);
    return status;
}

static int tcd_grow(const trustcache_entry_v1 *entries, uint32_t entryCount) {
    if (!entries || !entryCount)
        return EINVAL;
    if (entryCount > TCD_ENTRY_CAPACITY)
        return ENOSPC;

    tcnl_layout layout = {0};
    int status = tcd_system_layout(&layout);
    if (status != 0)
        return tcd_failure("owner.grow.layout", status, 0);

    uint64_t listSlot = 0;
    status = tcd_resolve_ppl_list_slot(&listSlot);
    if (status != 0)
        return tcd_failure("owner.grow.list_slot", status, 0);
    uint64_t previousHeadRaw = 0;
    status = tcd_read(listSlot, &previousHeadRaw, sizeof(previousHeadRaw));
    uint64_t previousHead = 0;
    if (status != 0 || (previousHeadRaw && !tcd_pointer(previousHeadRaw, sizeof(uint64_t), &previousHead))) {
        return tcd_failure("owner.grow.list_head", status != 0 ? status : EFAULT, 0);
    }

    libjailbreak_IOSurface_kalloc_init();
    if (!gPrimitives.kalloc_global)
        return tcd_failure("owner.grow.kalloc_init", ENOTSUP, 0);
    uint64_t nodeAddress = 0;
    status = tcd_status(gPrimitives.kalloc_global(&nodeAddress, TCD_ALLOCATION_SIZE));
    if (status != 0 || !tcd_kernel_pointer(nodeAddress, sizeof(uint64_t)))
        return tcd_failure("owner.grow.kalloc", status != 0 ? status : EFAULT, nodeAddress);

    size_t imageSize = offsetof(tcd_allocation, file.entries) + (size_t)entryCount * sizeof(*entries);
    tcd_allocation *allocation = calloc(1, imageSize);
    if (!allocation)
        return tcd_failure("owner.grow.image", ENOMEM, nodeAddress);
    status = tcd_encode_node(&layout,
                             allocation->nodeStorage,
                             sizeof(allocation->nodeStorage),
                             previousHead,
                             nodeAddress + offsetof(tcd_allocation, file));
    if (status != 0) {
        free(allocation);
        return tcd_failure("owner.grow.encode_node", status, nodeAddress);
    }
    allocation->magic = TCD_MAGIC;
    allocation->file.version = 1;
    arc4random_buf(allocation->file.uuid, sizeof(allocation->file.uuid));
    allocation->file.length = entryCount;
    memcpy(allocation->file.entries, entries, (size_t)entryCount * sizeof(*entries));

    status = tcd_write_protected(nodeAddress, allocation, imageSize);
    if (status != 0) {
        free(allocation);
        return tcd_failure("owner.grow.write_node", status, nodeAddress);
    }
    if (previousHead && layout.previousOffset) {
        status = tcd_write_protected(previousHead + layout.previousOffset, &nodeAddress, sizeof(nodeAddress));
        if (status != 0) {
            free(allocation);
            return tcd_failure("owner.grow.link_previous", status, nodeAddress);
        }
    }
    status = tcd_write_protected(listSlot, &nodeAddress, sizeof(nodeAddress));
    if (status != 0) {
        if (previousHead && layout.previousOffset) {
            uint64_t zero = 0;
            int rollbackStatus = tcd_write_protected(previousHead + layout.previousOffset, &zero, sizeof(zero));
            if (rollbackStatus != 0)
                tcd_failure("owner.grow.rollback_previous", rollbackStatus, nodeAddress);
        }
        free(allocation);
        return tcd_failure("owner.grow.publish_head", status, nodeAddress);
    }

    status = tcd_verify_published(&layout, listSlot, nodeAddress, previousHead, allocation, imageSize, NULL, 0);
    free(allocation);
    if (status != 0)
        return tcd_failure("owner.grow.readback", status, nodeAddress);
    JBLogDebug("trustcache-dynamic phase=owner.grow.published status=0 node=0x%llx entries=%u",
               (unsigned long long)nodeAddress,
               entryCount);
    return 0;
}

int trustcache_dynamic_owner_start(void) {
    if (getpid() != 1)
        return EPERM;
    int status = pthread_mutex_lock(&gDynamicOwner.lock);
    if (status != 0)
        return status;
    if (gDynamicOwner.started) {
        pthread_mutex_unlock(&gDynamicOwner.lock);
        return EALREADY;
    }

    uint64_t listSlot = 0;
    status = tcd_resolve_ppl_list_slot(&listSlot);
    if (status == 0)
        gDynamicOwner.started = true;
    pthread_mutex_unlock(&gDynamicOwner.lock);
    if (status != 0)
        return tcd_failure("owner.start", status, 0);
    JBLogDebug("trustcache-dynamic phase=owner.start status=0 list-slot=0x%llx capacity=%u",
               (unsigned long long)listSlot,
               TCD_ENTRY_CAPACITY);
    return 0;
}

int trustcache_dynamic_owner_append_entries(const trustcache_entry_v1 *entries, uint32_t entryCount) {
    if (!entries || !entryCount)
        return EINVAL;
    int status = tcd_owner_lock();
    if (status != 0)
        return status;

    trustcache_entry_v1 *missing = NULL;
    uint32_t missingCount = 0;
    status = tcnm_entries_normalize(entries, entryCount, &missing, &missingCount);
    if (status != 0)
        goto out;

    tcd_snapshot snapshot = {0};
    status = tcd_scan(&snapshot);
    if (status != 0) {
        tcd_failure("owner.append.scan", status, 0);
        tcd_snapshot_dispose(&snapshot);
        goto out;
    }
    uint32_t unresolvedCount = 0;
    for (uint32_t index = 0; index < missingCount; index++) {
        bool found = false;
        int queryStatus = tcd_snapshot_query(&snapshot, missing[index].hash, &found);
        if (queryStatus != 0)
            tcd_failure("owner.append.dedupe", queryStatus, 0);
        if (!found)
            missing[unresolvedCount++] = missing[index];
    }
    missingCount = unresolvedCount;
    tcd_snapshot_dispose(&snapshot);

    uint32_t offset = 0;
    while (offset < missingCount) {
        status = tcd_scan(&snapshot);
        if (status != 0) {
            tcd_failure("owner.append.scan", status, 0);
            tcd_snapshot_dispose(&snapshot);
            break;
        }
        const tcd_observed_node *target = NULL;
        for (uint32_t index = 0; index < snapshot.count; index++) {
            if (snapshot.nodes[index].own && snapshot.nodes[index].status == 0
                && snapshot.nodes[index].length < tcd_owned_capacity(&snapshot.nodes[index])) {
                target = &snapshot.nodes[index];
                break;
            }
        }

        uint32_t chunk = missingCount - offset;
        if (target) {
            uint32_t freeCount = tcd_owned_capacity(target) - target->length;
            if (chunk > freeCount)
                chunk = freeCount;
            status = tcd_append_owned_node(target, missing + offset, chunk);
            if (status != 0)
                tcd_failure("owner.append.write", status, target->address);
        } else {
            if (chunk > TCD_ENTRY_CAPACITY)
                chunk = TCD_ENTRY_CAPACITY;
            status = tcd_grow(missing + offset, chunk);
        }
        tcd_snapshot_dispose(&snapshot);
        if (status != 0)
            break;
        offset += chunk;
    }

out:
    free(missing);
    pthread_mutex_unlock(&gDynamicOwner.lock);
    return tcd_status(status);
}

int trustcache_dynamic_owner_query_cdhash(const cdhash_t hash, bool *foundOut) {
    if (foundOut)
        *foundOut = false;
    if (!hash || !foundOut || tcnm_hash_is_zero(hash))
        return EINVAL;
    int status = tcd_owner_lock();
    if (status != 0)
        return status;

    tcd_snapshot snapshot = {0};
    status = tcd_scan(&snapshot);
    if (status == 0)
        status = tcd_snapshot_query(&snapshot, hash, foundOut);
    tcd_snapshot_dispose(&snapshot);
    pthread_mutex_unlock(&gDynamicOwner.lock);
    return tcd_status(status);
}

static int tcd_copy_snapshot_info(const tcd_snapshot *snapshot, xpc_object_t *infoOut) {
    xpc_object_t info = xpc_dictionary_create_empty();
    xpc_object_t sources = xpc_dictionary_create_empty();
    xpc_object_t nodes = xpc_array_create_empty();
    xpc_object_t modules = xpc_array_create_empty();
    xpc_object_t groups = xpc_array_create_empty();
    if (!info || !sources || !nodes || !modules || !groups) {
        if (info)
            xpc_release(info);
        if (sources)
            xpc_release(sources);
        if (nodes)
            xpc_release(nodes);
        if (modules)
            xpc_release(modules);
        if (groups)
            xpc_release(groups);
        return ENOMEM;
    }

    int reportStatus = snapshot->status;
    xpc_dictionary_set_uint64(info, "schema-version", 1);
    xpc_dictionary_set_uint64(info, "list-slot", snapshot->listSlot);
    xpc_dictionary_set_uint64(info, "head", snapshot->head);
    xpc_dictionary_set_int64(info, "traversal-status", snapshot->status);
    xpc_dictionary_set_bool(sources, "os", false);
    xpc_dictionary_set_bool(sources, "app", false);
    xpc_dictionary_set_value(info, "sources", sources);

    uint32_t groupIdentifier = 0;
    for (uint32_t index = 0; index < snapshot->count; index++) {
        const tcd_observed_node *node = &snapshot->nodes[index];
        xpc_object_t nodeValue = xpc_dictionary_create_empty();
        if (!nodeValue) {
            if (reportStatus == 0)
                reportStatus = ENOMEM;
            continue;
        }
        xpc_dictionary_set_uint64(nodeValue, "index", index);
        xpc_dictionary_set_uint64(nodeValue, "address", node->address);
        xpc_dictionary_set_uint64(nodeValue, "previous", UNSIGN_PTR(node->raw.previous));
        xpc_dictionary_set_uint64(nodeValue, "next", node->next);
        xpc_dictionary_set_uint64(nodeValue, "type", node->raw.type);
        xpc_dictionary_set_uint64(nodeValue, "module", node->module);
        xpc_dictionary_set_uint64(nodeValue, "module-size", node->raw.moduleSize);
        xpc_dictionary_set_uint64(nodeValue, "module-index", index);
        xpc_dictionary_set_int64(nodeValue, "status", node->status);
        xpc_array_append_value(nodes, nodeValue);
        xpc_release(nodeValue);
        if (!node->own)
            continue;

        size_t entriesSize = (size_t)node->length * sizeof(trustcache_entry_v1);
        trustcache_entry_v1 *entries = NULL;
        int moduleStatus = tcd_read_owned_entries(node, &entries);
        if (moduleStatus != 0 && reportStatus == 0)
            reportStatus = moduleStatus;

        xpc_object_t moduleValue = xpc_dictionary_create_empty();
        xpc_object_t groupValue = xpc_dictionary_create_empty();
        xpc_object_t groupNodes = xpc_array_create_empty();
        xpc_object_t groupModules = xpc_array_create_empty();
        if (!moduleValue || !groupValue || !groupNodes || !groupModules) {
            if (moduleValue)
                xpc_release(moduleValue);
            if (groupValue)
                xpc_release(groupValue);
            if (groupNodes)
                xpc_release(groupNodes);
            if (groupModules)
                xpc_release(groupModules);
            free(entries);
            if (reportStatus == 0)
                reportStatus = ENOMEM;
            continue;
        }

        xpc_dictionary_set_uint64(moduleValue, "index", index);
        xpc_dictionary_set_uint64(moduleValue, "address", node->module);
        xpc_dictionary_set_uint64(moduleValue, "size", node->raw.moduleSize);
        xpc_dictionary_set_int64(moduleValue, "status", moduleStatus);
        xpc_dictionary_set_uint64(moduleValue, "version", node->version);
        xpc_dictionary_set_data(moduleValue, "uuid", node->uuid, sizeof(node->uuid));
        xpc_dictionary_set_uint64(moduleValue, "capacity", tcd_owned_capacity(node));
        xpc_dictionary_set_uint64(moduleValue, "stride", sizeof(trustcache_entry_v1));
        xpc_dictionary_set_uint64(moduleValue, "used", node->length);
        if (moduleStatus == 0 && entriesSize)
            xpc_dictionary_set_data(moduleValue, "entries", entries, entriesSize);
        xpc_array_append_value(modules, moduleValue);

        xpc_dictionary_set_uint64(groupValue, "id", ++groupIdentifier);
        xpc_dictionary_set_string(groupValue, "state", "singleton");
        xpc_dictionary_set_string(groupValue, "reason", "dynamic-owner");
        xpc_dictionary_set_int64(groupValue, "status", moduleStatus);
        xpc_dictionary_set_bool(groupValue, "writable", moduleStatus == 0 && node->length < tcd_owned_capacity(node));
        xpc_dictionary_set_uint64(groupValue, "source-kind", TCD_NODE_TYPE);
        xpc_dictionary_set_uint64(groupValue, "capacity", tcd_owned_capacity(node));
        xpc_dictionary_set_uint64(groupValue, "used", node->length);
        xpc_dictionary_set_uint64(groupValue, "latest-node", node->address);
        xpc_dictionary_set_uint64(groupValue, "latest-module", node->module);
        xpc_array_set_uint64(groupNodes, XPC_ARRAY_APPEND, node->address);
        xpc_array_set_uint64(groupModules, XPC_ARRAY_APPEND, node->module);
        xpc_dictionary_set_value(groupValue, "nodes", groupNodes);
        xpc_dictionary_set_value(groupValue, "modules", groupModules);
        xpc_array_append_value(groups, groupValue);

        free(entries);
        xpc_release(moduleValue);
        xpc_release(groupValue);
        xpc_release(groupNodes);
        xpc_release(groupModules);
    }

    xpc_dictionary_set_value(info, "nodes", nodes);
    xpc_dictionary_set_value(info, "modules", modules);
    xpc_dictionary_set_value(info, "groups", groups);
    xpc_dictionary_set_bool(info, "complete", snapshot->complete && reportStatus == 0);
    xpc_release(sources);
    xpc_release(nodes);
    xpc_release(modules);
    xpc_release(groups);
    *infoOut = info;
    return reportStatus;
}

int trustcache_dynamic_owner_copy_info(xpc_object_t *infoOut) {
    if (!infoOut)
        return EINVAL;
    *infoOut = NULL;
    int status = tcd_owner_lock();
    if (status != 0)
        return status;

    tcd_snapshot snapshot = {0};
    status = tcd_scan(&snapshot);
    if (status == 0)
        status = tcd_copy_snapshot_info(&snapshot, infoOut);
    tcd_snapshot_dispose(&snapshot);
    pthread_mutex_unlock(&gDynamicOwner.lock);
    return tcd_status(status);
}

int trustcache_dynamic_owner_status(void) {
    if (getpid() != 1)
        return EPERM;
    int status = pthread_mutex_lock(&gDynamicOwner.lock);
    if (status != 0)
        return status;
    status = gDynamicOwner.started ? 0 : ENXIO;
    pthread_mutex_unlock(&gDynamicOwner.lock);
    return status;
}
