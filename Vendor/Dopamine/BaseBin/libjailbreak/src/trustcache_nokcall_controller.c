#include "trustcache_nokcall_controller.h"

#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "log.h"
#include "status.h"
#include "trustcache_diag.h"

typedef tcnl_node_view tcnc_raw_node;

typedef struct {
    uint32_t version;
    uint8_t uuid[TCNM_MARKER_SIZE];
    uint32_t length;
} __attribute__((packed)) tcnc_file_header;

typedef struct {
    uint64_t address;
    tcnc_raw_node raw;
    uint64_t next;
    uint64_t module;
    tcnc_file_header file;
    size_t stride;
    tcnm_marker marker;
    int status;
    bool markerValid;
    bool quarantined;
    bool traversalReady;
} tcnc_node;

typedef struct {
    uint64_t head;
    tcnc_node *nodes;
    uint32_t count;
    int status;
    bool complete;
} tcnc_snapshot;

struct tcnc_controller {
    tcnc_config config;
    tcnc_backend backend;
    uint64_t *quarantinedNodes;
    uint32_t quarantinedCount;
    uint8_t nodeBytes[];
};

struct tcnc_bootstrap_restore {
    uint64_t node;
    uint64_t module;
    uint64_t moduleSize;
    uint32_t version;
    uint32_t length;
    uint8_t uuid[TCNM_MARKER_SIZE];
    uint8_t type;
    size_t payloadSize;
    uint8_t payload[];
};

_Static_assert(sizeof(tcnc_file_header) == TCNM_FILE_HEADER_SIZE, "trust-cache file header layout changed");

static int tcnc_status(int status) {
    return status == 0 ? 0 : (status > 0 && status <= ELAST ? status : EIO);
}

static void tcnc_failure(const char *phase, int status, uint64_t node) {
    trustcache_diag_record_failure(phase, status, "node=0x%llx", (unsigned long long)node);
}

static bool tcnc_power_of_two(uint64_t value) {
    return value && (value & (value - 1)) == 0;
}

static int tcnc_read(const tcnc_controller *controller, uint64_t address, void *output, size_t size) {
    if (!controller || !address || !output || !size || address > UINT64_MAX - (size - 1))
        return EINVAL;
    memset(output, 0, size);
    return tcnc_status(controller->backend.read(controller->backend.context, address, output, size));
}

static int tcnc_read_bulk(const tcnc_controller *controller, uint64_t address, void *output, size_t size) {
    // Entry ranges and module tables use bulk reads; control fields use read.
    if (!controller || !address || !output || !size || address > UINT64_MAX - (size - 1))
        return EINVAL;
    if (!controller->backend.read_bulk)
        return tcnc_read(controller, address, output, size);
    memset(output, 0, size);
    return tcnc_status(controller->backend.read_bulk(controller->backend.context, address, output, size));
}

static uint64_t tcnc_canonical_pointer(const tcnc_controller *controller, uint64_t raw) {
    const uint64_t signBit = UINT64_C(0x0080000000000000);
    return (raw & signBit) ? raw | controller->config.pointerMask : raw & ~controller->config.pointerMask;
}

static bool tcnc_pointer(const tcnc_controller *controller, uint64_t raw, size_t alignment, uint64_t *pointerOut) {
    if (!raw || !alignment || (alignment & (alignment - 1)) != 0)
        return false;
    uint64_t pointer = tcnc_canonical_pointer(controller, raw);
    if (pointer < controller->config.pointerMinimum || (pointer & (alignment - 1)) != 0)
        return false;
    if (pointerOut)
        *pointerOut = pointer;
    return true;
}

static bool tcnc_is_quarantined(const tcnc_controller *controller, uint64_t node) {
    for (uint32_t index = 0; index < controller->quarantinedCount; index++) {
        if (controller->quarantinedNodes[index] == node)
            return true;
    }
    return false;
}

static void tcnc_quarantine(tcnc_controller *controller, uint64_t left, uint64_t right, int status) {
    const uint64_t candidates[2] = {left, right};
    int recordStatus = 0;
    for (size_t candidateIndex = 0; candidateIndex < 2; candidateIndex++) {
        uint64_t node = candidates[candidateIndex];
        if (!node || tcnc_is_quarantined(controller, node))
            continue;
        if (controller->quarantinedCount == UINT32_MAX
            || (size_t)controller->quarantinedCount == SIZE_MAX / sizeof(uint64_t)) {
            recordStatus = EOVERFLOW;
            break;
        }
        uint64_t *nodes = realloc(controller->quarantinedNodes,
                                  ((size_t)controller->quarantinedCount + 1) * sizeof(uint64_t));
        if (!nodes) {
            recordStatus = ENOMEM;
            break;
        }
        controller->quarantinedNodes = nodes;
        controller->quarantinedNodes[controller->quarantinedCount++] = node;
    }
    fprintf(stderr,
            "[trustcache] phase=group.quarantine status=%d record-status=%d left=0x%llx right=0x%llx\n",
            status,
            recordStatus,
            (unsigned long long)left,
            (unsigned long long)right);
}

static void tcnc_snapshot_dispose(tcnc_snapshot *snapshot) {
    if (!snapshot)
        return;
    free(snapshot->nodes);
    memset(snapshot, 0, sizeof(*snapshot));
}

static tcnc_node *tcnc_find_node(tcnc_snapshot *snapshot, uint64_t address) {
    if (!snapshot)
        return NULL;
    for (uint32_t index = 0; index < snapshot->count; index++) {
        if (snapshot->nodes[index].address == address)
            return &snapshot->nodes[index];
    }
    return NULL;
}

static const tcnc_node *tcnc_find_node_const(const tcnc_snapshot *snapshot, uint64_t address) {
    return tcnc_find_node((tcnc_snapshot *)snapshot, address);
}

static int tcnc_read_node(tcnc_controller *controller, uint64_t address, tcnc_node *nodeOut) {
    if (!nodeOut)
        return EINVAL;
    memset(nodeOut, 0, sizeof(*nodeOut));
    nodeOut->address = address;
    nodeOut->quarantined = tcnc_is_quarantined(controller, address);
    int status = tcnc_read(controller, address, controller->nodeBytes, controller->config.layout.nodeSize);
    if (status == 0) {
        status = tcnl_node_decode(&controller->config.layout,
                                  controller->nodeBytes,
                                  controller->config.layout.nodeSize,
                                  &nodeOut->raw);
    }
    if (status != 0) {
        trustcache_diag_record_failure("controller.read_node.read",
                                       status,
                                       "node=0x%llx",
                                       (unsigned long long)address);
        return status;
    }
    if (nodeOut->raw.next && !tcnc_pointer(controller, nodeOut->raw.next, sizeof(uint64_t), &nodeOut->next)) {
        trustcache_diag_record_failure("controller.read_node.next_ptr",
                                       EFAULT,
                                       "node=0x%llx raw_next=0x%llx canonical=0x%llx",
                                       (unsigned long long)address,
                                       (unsigned long long)nodeOut->raw.next,
                                       (unsigned long long)tcnc_canonical_pointer(controller, nodeOut->raw.next));
        return EFAULT;
    }
    nodeOut->traversalReady = true;
    if (!tcnc_pointer(controller, nodeOut->raw.module, 1, &nodeOut->module)) {
        trustcache_diag_record_failure("controller.read_node.module_ptr",
                                       EFAULT,
                                       "node=0x%llx type=0x%x raw_module=0x%llx canonical=0x%llx",
                                       (unsigned long long)address,
                                       nodeOut->raw.type,
                                       (unsigned long long)nodeOut->raw.module,
                                       (unsigned long long)tcnc_canonical_pointer(controller, nodeOut->raw.module));
        return EFAULT;
    }
    status = tcnc_read(controller, nodeOut->module, &nodeOut->file, sizeof(nodeOut->file));
    if (status != 0) {
        trustcache_diag_record_failure("controller.read_node.file_read",
                                       status,
                                       "node=0x%llx type=0x%x module=0x%llx",
                                       (unsigned long long)address,
                                       nodeOut->raw.type,
                                       (unsigned long long)nodeOut->module);
        return status;
    }
    nodeOut->stride = tcnm_entry_stride(nodeOut->file.version);
    status = tcnl_resolve_module_size(nodeOut->raw.moduleSize,
                                      nodeOut->file.length,
                                      nodeOut->stride,
                                      sizeof(nodeOut->file),
                                      &nodeOut->raw.moduleSize);
    if (status != 0) {
        trustcache_diag_record_failure("controller.read_node.module_size",
                                       status,
                                       "node=0x%llx type=0x%x module=0x%llx declared=0x%llx ver=%u len=%u stride=%zu",
                                       (unsigned long long)address,
                                       nodeOut->raw.type,
                                       (unsigned long long)nodeOut->module,
                                       (unsigned long long)nodeOut->raw.moduleSize,
                                       nodeOut->file.version,
                                       nodeOut->file.length,
                                       nodeOut->stride);
        return status;
    }
    if (nodeOut->module > UINT64_MAX - (nodeOut->raw.moduleSize - 1)) {
        trustcache_diag_record_failure("controller.read_node.module_overflow",
                                       EOVERFLOW,
                                       "node=0x%llx module=0x%llx size=0x%llx",
                                       (unsigned long long)address,
                                       (unsigned long long)nodeOut->module,
                                       (unsigned long long)nodeOut->raw.moduleSize);
        return EOVERFLOW;
    }
    status = tcnm_marker_decode(nodeOut->file.uuid, nodeOut->file.length, &nodeOut->marker);
    if (status == 0)
        nodeOut->markerValid = nodeOut->raw.type == controller->config.sharedType;
    return 0;
}

static int tcnc_scan(tcnc_controller *controller, tcnc_snapshot *snapshot) {
    if (!controller || !snapshot)
        return EINVAL;
    memset(snapshot, 0, sizeof(*snapshot));

    uint64_t headRaw = 0;
    int status = tcnc_read(controller, controller->config.listSlot, &headRaw, sizeof(headRaw));
    if (status != 0) {
        snapshot->status = status;
        trustcache_diag_record_failure("controller.scan.head_read",
                                       status,
                                       "list_slot=0x%llx",
                                       (unsigned long long)controller->config.listSlot);
        return status;
    }
    if (!headRaw) {
        snapshot->complete = true;
        return 0;
    }
    if (!tcnc_pointer(controller, headRaw, sizeof(uint64_t), &snapshot->head)) {
        snapshot->status = EFAULT;
        trustcache_diag_record_failure("controller.scan.head_ptr",
                                       EFAULT,
                                       "list_slot=0x%llx head_raw=0x%llx canonical=0x%llx",
                                       (unsigned long long)controller->config.listSlot,
                                       (unsigned long long)headRaw,
                                       (unsigned long long)tcnc_canonical_pointer(controller, headRaw));
        return EFAULT;
    }

    uint64_t address = snapshot->head;
    while (address) {
        if (tcnc_find_node(snapshot, address)) {
            snapshot->status = ELOOP;
            trustcache_diag_record_failure("controller.scan.loop",
                                           ELOOP,
                                           "repeated_node=0x%llx count=%u",
                                           (unsigned long long)address,
                                           snapshot->count);
            return ELOOP;
        }
        if (snapshot->count == UINT32_MAX || (size_t)snapshot->count == SIZE_MAX / sizeof(tcnc_node)) {
            snapshot->status = EOVERFLOW;
            return EOVERFLOW;
        }
        tcnc_node *nodes = realloc(snapshot->nodes, ((size_t)snapshot->count + 1) * sizeof(*nodes));
        if (!nodes) {
            snapshot->status = ENOMEM;
            return ENOMEM;
        }
        snapshot->nodes = nodes;
        tcnc_node *node = &snapshot->nodes[snapshot->count++];
        status = tcnc_read_node(controller, address, node);
        node->status = status;
        if (status != 0 && !snapshot->status)
            snapshot->status = status;
        if (status != 0 && !node->traversalReady)
            return status;
        address = node->next;
    }
    snapshot->complete = true;
    return 0;
}

static bool tcnc_writable_geometry(const tcnc_node *node) {
    if (!node || node->status != 0 || !node->file.length || node->stride < TCNM_ENTRY_V1_SIZE
        || (uint64_t)node->file.length > (UINT64_MAX - TCNM_FILE_HEADER_SIZE) / node->stride) {
        return false;
    }
    uint64_t payloadSize = (uint64_t)node->file.length * node->stride;
    uint64_t logicalSize = TCNM_FILE_HEADER_SIZE + payloadSize;
    return logicalSize >= TCNM_FILE_HEADER_SIZE && logicalSize <= node->raw.moduleSize;
}

static bool tcnc_source(const tcnc_node *node) {
    return tcnc_writable_geometry(node) && tcnm_source_kind_is_valid(node->raw.type);
}

static void tcnc_report_bootstrap_sources(const tcnc_snapshot *snapshot, uint32_t requiredCount) {
    tcnc_failure("bootstrap.source_missing", ENOSPC, 0);
    uint32_t sourceMatches = 0;
    uint32_t reportedNodes = 0;
    for (uint32_t index = 0; index < snapshot->count; index++) {
        const tcnc_node *candidate = &snapshot->nodes[index];
        bool isSourceKind = tcnm_source_kind_is_valid(candidate->raw.type);
        if (isSourceKind) {
            sourceMatches++;
        } else if (reportedNodes >= 12) {
            continue;
        }

        uint64_t logicalSize = 0;
        uint64_t writableSize = 0;
        bool sizeOverflow = candidate->stride
            && (uint64_t)candidate->file.length > (UINT64_MAX - TCNM_FILE_HEADER_SIZE) / candidate->stride;
        if (!sizeOverflow) {
            logicalSize = TCNM_FILE_HEADER_SIZE + (uint64_t)candidate->file.length * candidate->stride;
            if (logicalSize <= UINT64_MAX - (sizeof(uint32_t) - 1)) {
                writableSize = (logicalSize + sizeof(uint32_t) - 1) & ~(uint64_t)(sizeof(uint32_t) - 1);
            } else {
                sizeOverflow = true;
            }
        }

        bool writable = tcnc_writable_geometry(candidate);
        bool enough = candidate->status == 0 && candidate->file.length >= requiredCount;
        if (isSourceKind) {
            fprintf(
                stderr,
                "[trustcache] phase=bootstrap.source_candidate node=0x%llx type=%u status=%d "
                "module=0x%llx module-size=%llu version=%u capacity=%u stride=%zu "
                "logical-size=%llu writable-size=%llu aligned=%u size-overflow=%u "
                "writable=%u required=%u enough=%u\n",
                (unsigned long long)candidate->address,
                candidate->raw.type,
                candidate->status,
                (unsigned long long)candidate->module,
                (unsigned long long)candidate->raw.moduleSize,
                candidate->file.version,
                candidate->file.length,
                candidate->stride,
                (unsigned long long)logicalSize,
                (unsigned long long)writableSize,
                (unsigned)((candidate->module & (sizeof(uint32_t) - 1)) == 0),
                (unsigned)sizeOverflow,
                (unsigned)writable,
                requiredCount,
                (unsigned)enough);
        }
        trustcache_diag_append(isSourceKind ? "tc_source_candidate" : "tc_other_node",
                               "idx=%u node=0x%llx type=0x%x status=%s ver=%u cap=%u stride=%zu mod_size=0x%llx "
                               "writable=%u enough=%u req=%u",
                               index,
                               (unsigned long long)candidate->address,
                               candidate->raw.type,
                               jbstatus_string(candidate->status),
                               candidate->file.version,
                               candidate->file.length,
                               candidate->stride,
                               (unsigned long long)candidate->raw.moduleSize,
                               (unsigned)writable,
                               (unsigned)enough,
                               requiredCount);
        reportedNodes++;
    }
    trustcache_diag_append("tc_source_summary",
                           "total_nodes=%u source_nodes=%u required=%u",
                           snapshot->count,
                           sourceMatches,
                           requiredCount);
}

static bool tcnc_own(const tcnc_node *node) {
    return node && node->markerValid;
}

static bool tcnc_same_geometry(const tcnc_node *left, const tcnc_node *right) {
    return left && right && left->raw.moduleSize == right->raw.moduleSize && left->file.version == right->file.version
        && left->file.length == right->file.length && left->stride == right->stride;
}

static bool tcnc_same_high32(uint64_t left, uint64_t right) {
    return (left >> 32) == (right >> 32);
}

static int tcnc_entries_offset(const tcnc_node *node, uint32_t count, size_t *offsetOut) {
    if (!node || !offsetOut || !node->stride || count > node->file.length
        || (size_t)node->file.length > SIZE_MAX / node->stride) {
        return EINVAL;
    }
    *offsetOut = (size_t)(node->file.length - count) * node->stride;
    return 0;
}

static int tcnc_read_entries(const tcnc_controller *controller,
                             const tcnc_node *node,
                             uint32_t count,
                             uint8_t **rawOut) {
    if (!controller || !node || !rawOut || count > node->file.length)
        return EINVAL;
    *rawOut = NULL;
    if (!count)
        return 0;
    if ((size_t)count > SIZE_MAX / node->stride)
        return EOVERFLOW;
    size_t offset = 0;
    int status = tcnc_entries_offset(node, count, &offset);
    if (status != 0)
        return status;
    size_t size = (size_t)count * node->stride;
    uint8_t *raw = malloc(size);
    if (!raw)
        return ENOMEM;
    status = tcnc_read_bulk(controller, node->module + TCNM_FILE_HEADER_SIZE + offset, raw, size);
    if (status == 0)
        status = tcnm_entries_validate_used(raw, count, node->stride);
    if (status != 0) {
        free(raw);
        return status;
    }
    *rawOut = raw;
    return 0;
}

static int tcnc_write_live_bytes(tcnc_controller *controller, uint64_t address, const void *bytes, size_t size) {
    if (!controller || !address || (!bytes && size) || address > UINT64_MAX - size)
        return EINVAL;
    const uint8_t *source = bytes;
    while (size) {
        uint64_t wordAddress = address & ~UINT64_C(3);
        size_t offset = (size_t)(address - wordAddress);
        size_t copySize = sizeof(uint32_t) - offset;
        if (copySize > size)
            copySize = size;
        uint32_t expected = 0;
        int status = tcnc_read(controller, wordAddress, &expected, sizeof(expected));
        if (status != 0)
            return status;
        uint32_t desired = expected;
        memcpy((uint8_t *)&desired + offset, source, copySize);
        status = tcnc_status(controller->backend.protected_compare_replace32(controller->backend.context,
                                                                             wordAddress,
                                                                             expected,
                                                                             desired));
        if (status != 0)
            return status;
        address += copySize;
        source += copySize;
        size -= copySize;
    }
    return 0;
}

static int tcnc_write_detached_bytes(tcnc_controller *controller, uint64_t address, const void *bytes, size_t size) {
    if (!controller || !address || (!bytes && size) || address > UINT64_MAX - size)
        return EINVAL;
    if (!size)
        return 0;
    return tcnc_status(controller->backend.write_detached(controller->backend.context, address, bytes, size));
}

static int tcnc_write_live_marker(tcnc_controller *controller, uint64_t module, const tcnm_marker *marker) {
    uint8_t encoded[TCNM_MARKER_SIZE] = {0};
    int status = tcnm_marker_encode(marker, encoded);
    if (status != 0)
        return status;
    status = tcnc_write_live_bytes(controller,
                                   module + offsetof(tcnc_file_header, uuid) + sizeof(uint32_t),
                                   encoded + sizeof(uint32_t),
                                   sizeof(encoded) - sizeof(uint32_t));
    if (status != 0)
        return status;
    return tcnc_write_live_bytes(controller, module + offsetof(tcnc_file_header, uuid), encoded, sizeof(uint32_t));
}

static int tcnc_write_detached_marker(tcnc_controller *controller, uint64_t module, const tcnm_marker *marker) {
    uint8_t encoded[TCNM_MARKER_SIZE] = {0};
    int status = tcnm_marker_encode(marker, encoded);
    if (status != 0)
        return status;
    uint32_t clear = 0;
    status = tcnc_write_detached_bytes(controller, module + offsetof(tcnc_file_header, uuid), &clear, sizeof(clear));
    if (status != 0)
        return status;
    status = tcnc_write_detached_bytes(controller,
                                       module + offsetof(tcnc_file_header, uuid) + sizeof(uint32_t),
                                       encoded + sizeof(uint32_t),
                                       sizeof(encoded) - sizeof(uint32_t));
    if (status != 0)
        return status;
    return tcnc_write_detached_bytes(controller, module + offsetof(tcnc_file_header, uuid), encoded, sizeof(uint32_t));
}

static int tcnc_write_type(tcnc_controller *controller, const tcnc_node *node, uint8_t desired) {
    return tcnc_write_live_bytes(controller, node->address + controller->config.layout.typeOffset, &desired, 1);
}

static int tcnc_publish_module(tcnc_controller *controller, const tcnc_node *node, uint64_t desiredModule) {
    if (!tcnc_same_high32(node->module, desiredModule))
        return EXDEV;
    return tcnc_status(
        controller->backend.protected_compare_replace32(controller->backend.context,
                                                        node->address + controller->config.layout.moduleOffset,
                                                        (uint32_t)node->raw.module,
                                                        (uint32_t)desiredModule));
}

static int tcnc_make_payload(const tcnc_node *node,
                             const uint8_t *current,
                             uint32_t currentCount,
                             const tcnm_entry *additions,
                             uint32_t additionCount,
                             bool fullCapacity,
                             uint8_t **payloadOut,
                             size_t *payloadSizeOut,
                             uint32_t *usedCountOut) {
    if (!node || !payloadOut || !payloadSizeOut || !usedCountOut)
        return EINVAL;
    *payloadOut = NULL;
    *payloadSizeOut = 0;
    *usedCountOut = 0;
    if ((size_t)node->file.length > SIZE_MAX / node->stride)
        return EOVERFLOW;
    size_t capacitySize = (size_t)node->file.length * node->stride;
    uint8_t *payload = calloc(1, capacitySize);
    if (!payload)
        return ENOMEM;
    uint32_t used = 0;
    int status = tcnm_entries_merge(current,
                                    currentCount,
                                    node->stride,
                                    additions,
                                    additionCount,
                                    payload,
                                    node->file.length,
                                    &used);
    if (status != 0) {
        free(payload);
        return status;
    }
    *payloadOut = payload;
    *payloadSizeOut = fullCapacity ? capacitySize : (size_t)used * node->stride;
    *usedCountOut = used;
    return 0;
}

static uint32_t tcnc_visible_count(const tcnc_node *node) {
    return tcnc_own(node) ? node->marker.usedCount : node->file.length;
}

static int tcnc_query_node(tcnc_controller *controller,
                           const tcnc_node *node,
                           const uint8_t hash[TCNM_HASH_SIZE],
                           bool *foundOut) {
    if (!foundOut)
        return EINVAL;
    *foundOut = false;
    if (node->status != 0)
        return node->status;
    uint32_t visible = tcnc_visible_count(node);
    size_t offset = 0;
    int status = tcnc_entries_offset(node, visible, &offset);
    if (status != 0)
        return status;
    uint32_t left = 0;
    uint32_t right = visible;
    while (left < right) {
        uint32_t middle = left + (right - left) / 2;
        uint8_t candidate[TCNM_HASH_SIZE] = {0};
        status = tcnc_read(controller,
                           node->module + TCNM_FILE_HEADER_SIZE + offset + (size_t)middle * node->stride,
                           candidate,
                           sizeof(candidate));
        if (status != 0)
            return status;
        if (tcnm_hash_is_zero(candidate)) {
            trustcache_diag_record_failure("controller.query.zero_hash",
                                           EPROTO,
                                           "node=0x%llx module=0x%llx visible=%u mid=%u off=0x%zx",
                                           (unsigned long long)node->address,
                                           (unsigned long long)node->module,
                                           visible,
                                           middle,
                                           offset + (size_t)middle * node->stride);
            return EPROTO;
        }
        int comparison = memcmp(hash, candidate, sizeof(candidate));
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

static bool tcnc_module_seen_before(const tcnc_snapshot *snapshot, uint32_t index) {
    for (uint32_t previous = 0; previous < index; previous++) {
        if (snapshot->nodes[previous].module == snapshot->nodes[index].module)
            return true;
    }
    return false;
}

static int tcnc_snapshot_query(tcnc_controller *controller,
                               const tcnc_snapshot *snapshot,
                               const uint8_t hash[TCNM_HASH_SIZE],
                               bool *foundOut) {
    *foundOut = false;
    int firstFailure = 0;
    for (uint32_t index = 0; index < snapshot->count; index++) {
        if (tcnc_module_seen_before(snapshot, index))
            continue;
        bool found = false;
        int status = tcnc_query_node(controller, &snapshot->nodes[index], hash, &found);
        if (status != 0) {
            if (!firstFailure)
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

static uint32_t tcnc_binary_read_factor(uint32_t count) {
    uint32_t factor = 0;
    while (count) {
        factor++;
        count >>= 1;
    }
    return factor ? factor : 1;
}

static int tcnc_remove_present_in_node(tcnc_controller *controller,
                                       const tcnc_node *node,
                                       tcnm_entry *entries,
                                       bool *missing,
                                       uint32_t entryCount) {
    uint32_t unresolved = 0;
    for (uint32_t index = 0; index < entryCount; index++)
        unresolved += missing[index];
    uint32_t visible = tcnc_visible_count(node);
    if (!unresolved || !visible)
        return 0;

    uint64_t binaryCost = (uint64_t)unresolved * tcnc_binary_read_factor(visible) * TCNM_HASH_SIZE;
    uint64_t streamCost = (uint64_t)visible * node->stride;
    if (binaryCost <= streamCost) {
        for (uint32_t index = 0; index < entryCount; index++) {
            if (!missing[index])
                continue;
            bool found = false;
            int status = tcnc_query_node(controller, node, entries[index].hash, &found);
            if (status != 0)
                return status;
            if (found)
                missing[index] = false;
        }
        return 0;
    }

    uint8_t *raw = NULL;
    int status = tcnc_read_entries(controller, node, visible, &raw);
    if (status != 0)
        return status;
    for (uint32_t index = 0; index < entryCount; index++) {
        if (!missing[index])
            continue;
        bool found = false;
        status = tcnm_entries_query(raw, visible, node->stride, entries[index].hash, &found);
        if (status != 0)
            break;
        if (found)
            missing[index] = false;
    }
    free(raw);
    return status;
}

static int tcnc_collect_missing(tcnc_controller *controller,
                                const tcnm_entry *entries,
                                uint32_t entryCount,
                                tcnm_entry **missingOut,
                                uint32_t *missingCountOut) {
    if (!missingOut || !missingCountOut)
        return EINVAL;
    *missingOut = NULL;
    *missingCountOut = 0;
    tcnm_entry *normalized = NULL;
    uint32_t normalizedCount = 0;
    int status = tcnm_entries_normalize(entries, entryCount, &normalized, &normalizedCount);
    if (status != 0 || !normalizedCount)
        return status;
    bool *missing = malloc((size_t)normalizedCount * sizeof(*missing));
    if (!missing) {
        free(normalized);
        return ENOMEM;
    }
    memset(missing, true, (size_t)normalizedCount * sizeof(*missing));

    tcnc_snapshot snapshot = {0};
    status = tcnc_scan(controller, &snapshot);
    if (status != 0) {
        free(missing);
        free(normalized);
        tcnc_snapshot_dispose(&snapshot);
        return status;
    }
    for (uint32_t nodeIndex = 0; nodeIndex < snapshot.count; nodeIndex++) {
        if (tcnc_module_seen_before(&snapshot, nodeIndex))
            continue;
        status = tcnc_remove_present_in_node(controller,
                                             &snapshot.nodes[nodeIndex],
                                             normalized,
                                             missing,
                                             normalizedCount);
        if (status != 0) {
            /* An unreadable foreign module cannot prove presence; append conservatively. */
            tcnc_failure("append.dedupe_module", status, snapshot.nodes[nodeIndex].address);
        }
    }
    tcnc_snapshot_dispose(&snapshot);

    uint32_t missingCount = 0;
    for (uint32_t index = 0; index < normalizedCount; index++)
        missingCount += missing[index];
    if (!missingCount) {
        free(missing);
        free(normalized);
        return 0;
    }
    tcnm_entry *result = malloc((size_t)missingCount * sizeof(*result));
    if (!result) {
        free(missing);
        free(normalized);
        return ENOMEM;
    }
    uint32_t outputIndex = 0;
    for (uint32_t index = 0; index < normalizedCount; index++) {
        if (missing[index])
            result[outputIndex++] = normalized[index];
    }
    free(missing);
    free(normalized);
    *missingOut = result;
    *missingCountOut = missingCount;
    return 0;
}

static bool tcnc_marker_points_to(const tcnc_node *owner, const tcnc_node *peer) {
    return owner && peer && owner->marker.peerNodeLow32 == (uint32_t)peer->address;
}

static bool tcnc_duplicate_module(const tcnc_snapshot *snapshot, const tcnc_node *node) {
    uint32_t matches = 0;
    for (uint32_t index = 0; index < snapshot->count; index++)
        matches += snapshot->nodes[index].module == node->module;
    return matches > 1;
}

static bool tcnc_pair_shape(const tcnc_snapshot *snapshot, const tcnc_node *left, const tcnc_node *right) {
    return tcnc_own(left) && tcnc_own(right) && left != right && !left->quarantined && !right->quarantined
        && tcnc_writable_geometry(left) && tcnc_writable_geometry(right) && tcnc_marker_points_to(left, right)
        && tcnc_marker_points_to(right, left) && left->marker.sourceKind == right->marker.sourceKind
        && tcnc_same_geometry(left, right) && tcnc_same_high32(left->module, right->module)
        && left->module != right->module && !tcnc_duplicate_module(snapshot, left)
        && !tcnc_duplicate_module(snapshot, right) && left->marker.usedCount != right->marker.usedCount;
}

static int tcnc_pair_payloads(tcnc_controller *controller,
                              const tcnc_node *left,
                              const tcnc_node *right,
                              const tcnc_node **latestOut,
                              const tcnc_node **targetOut,
                              uint8_t **latestRawOut,
                              uint8_t **targetRawOut) {
    const tcnc_node *latest = left->marker.usedCount > right->marker.usedCount ? left : right;
    const tcnc_node *target = latest == left ? right : left;
    uint8_t *latestRaw = NULL;
    uint8_t *targetRaw = NULL;
    int status = tcnc_read_entries(controller, latest, latest->marker.usedCount, &latestRaw);
    if (status == 0)
        status = tcnc_read_entries(controller, target, target->marker.usedCount, &targetRaw);
    if (status == 0
        && !tcnm_entries_is_subset(targetRaw,
                                   target->marker.usedCount,
                                   latestRaw,
                                   latest->marker.usedCount,
                                   latest->stride)) {
        status = EPROTO;
    }
    if (status != 0) {
        free(latestRaw);
        free(targetRaw);
        return status;
    }
    *latestOut = latest;
    *targetOut = target;
    *latestRawOut = latestRaw;
    *targetRawOut = targetRaw;
    return 0;
}

static bool tcnc_address_was_present(const tcnc_snapshot *snapshot, uint64_t address) {
    return tcnc_find_node_const(snapshot, address) != NULL;
}

static int tcnc_restore_source(tcnc_controller *controller,
                               const tcnc_node *source,
                               const uint8_t originalUUID[TCNM_MARKER_SIZE]) {
    int uuidStatus = tcnc_write_live_bytes(controller,
                                           source->module + offsetof(tcnc_file_header, uuid),
                                           originalUUID,
                                           TCNM_MARKER_SIZE);
    int typeStatus = tcnc_write_type(controller, source, source->raw.type);
    if (uuidStatus != 0)
        return uuidStatus;
    return typeStatus;
}

/*
 * Returns a newly loaded signed node. The converted source remains type 2 and
 * still points at its original module; callers must immediately collapse it.
 */
static int tcnc_convert_source(tcnc_controller *controller,
                               const tcnc_snapshot *before,
                               const tcnc_node *source,
                               tcnc_snapshot *afterOut,
                               tcnc_node **freshSourceOut) {
    if (!controller->backend.reload_signed_source || !controller->backend.random_bytes)
        return ENOTSUP;
    uint8_t temporaryUUID[TCNM_MARKER_SIZE] = {0};
    int status = tcnc_status(
        controller->backend.random_bytes(controller->backend.context, temporaryUUID, sizeof(temporaryUUID)));
    if (status != 0)
        return status;
    if (memcmp(temporaryUUID, source->file.uuid, sizeof(temporaryUUID)) == 0 || memcmp(temporaryUUID, "RLTC", 4) == 0) {
        temporaryUUID[0] ^= UINT8_C(0x80);
    }

    status = tcnc_write_live_bytes(controller,
                                   source->module + offsetof(tcnc_file_header, uuid),
                                   temporaryUUID,
                                   sizeof(temporaryUUID));
    if (status == 0)
        status = tcnc_write_type(controller, source, controller->config.sharedType);
    if (status == 0)
        status = tcnc_status(controller->backend.reload_signed_source(controller->backend.context, source->raw.type));
    if (status != 0) {
        int restoreStatus = tcnc_restore_source(controller, source, source->file.uuid);
        if (restoreStatus != 0)
            tcnc_failure("source.rollback", restoreStatus, source->address);
        return status;
    }

    status = tcnc_scan(controller, afterOut);
    if (status == 0) {
        for (uint32_t index = 0; index < afterOut->count; index++) {
            tcnc_node *candidate = &afterOut->nodes[index];
            if (!tcnc_source(candidate) || candidate->raw.type != source->raw.type
                || tcnc_address_was_present(before, candidate->address) || !tcnc_same_geometry(source, candidate)) {
                continue;
            }
            *freshSourceOut = candidate;
            return 0;
        }
        status = ENOENT;
    }
    int restoreStatus = tcnc_restore_source(controller, source, source->file.uuid);
    if (restoreStatus != 0)
        tcnc_failure("source.rollback", restoreStatus, source->address);
    tcnc_snapshot_dispose(afterOut);
    return status;
}

static const tcnc_node *tcnc_find_pair_source(const tcnc_snapshot *snapshot, const tcnc_node *singleton) {
    const tcnc_node *best = NULL;
    for (uint32_t index = 0; index < snapshot->count; index++) {
        const tcnc_node *candidate = &snapshot->nodes[index];
        if (!tcnc_source(candidate) || candidate->raw.type != singleton->marker.sourceKind
            || !tcnc_same_geometry(candidate, singleton) || !tcnc_same_high32(candidate->module, singleton->module)) {
            continue;
        }
        if (!best || candidate->address < best->address)
            best = candidate;
    }
    return best;
}

static bool tcnc_pair_source_exists_in_other_window(const tcnc_snapshot *snapshot, const tcnc_node *singleton) {
    for (uint32_t index = 0; index < snapshot->count; index++) {
        const tcnc_node *candidate = &snapshot->nodes[index];
        if (tcnc_source(candidate) && candidate->raw.type == singleton->marker.sourceKind
            && tcnc_same_geometry(candidate, singleton) && !tcnc_same_high32(candidate->module, singleton->module)) {
            return true;
        }
    }
    return false;
}

static int tcnc_reload_pair_source(tcnc_controller *controller, const tcnc_node *singleton) {
    if (!controller->backend.reload_signed_source)
        return ENOTSUP;
    int reloadStatus = tcnc_status(
        controller->backend.reload_signed_source(controller->backend.context, singleton->marker.sourceKind));

    tcnc_snapshot after = {0};
    int status = tcnc_scan(controller, &after);
    bool sourcePresent = status == 0 && tcnc_find_pair_source(&after, singleton) != NULL;
    tcnc_snapshot_dispose(&after);
    if (status != 0)
        return status;
    if (sourcePresent)
        return 0;
    return reloadStatus != 0 ? reloadStatus : ENOENT;
}

static const tcnc_node *tcnc_find_expansion_source(const tcnc_snapshot *snapshot, const tcnc_node *anchor) {
    const tcnc_node *best = NULL;
    for (uint32_t index = 0; index < snapshot->count; index++) {
        const tcnc_node *candidate = &snapshot->nodes[index];
        if (!tcnc_source(candidate) || !tcnc_same_high32(candidate->module, anchor->module))
            continue;
        if (!best || candidate->file.length > best->file.length)
            best = candidate;
    }
    return best;
}

static int tcnc_append_pair(tcnc_controller *controller,
                            const tcnc_snapshot *snapshot,
                            const tcnc_node *left,
                            const tcnc_node *right,
                            const tcnm_entry *entries,
                            uint32_t entryCount) {
    if (!tcnc_pair_shape(snapshot, left, right))
        return EROFS;
    const tcnc_node *latest = NULL;
    const tcnc_node *target = NULL;
    uint8_t *latestRaw = NULL;
    uint8_t *targetRaw = NULL;
    int status = tcnc_pair_payloads(controller, left, right, &latest, &target, &latestRaw, &targetRaw);
    free(targetRaw);
    if (status != 0)
        return status;

    uint8_t *payload = NULL;
    size_t payloadSize = 0;
    uint32_t usedCount = 0;
    status = tcnc_make_payload(target,
                               latestRaw,
                               latest->marker.usedCount,
                               entries,
                               entryCount,
                               false,
                               &payload,
                               &payloadSize,
                               &usedCount);
    free(latestRaw);
    if (status != 0)
        return status;
    if (usedCount == latest->marker.usedCount) {
        free(payload);
        return 0;
    }

    uint64_t detachedModule = target->module;
    bool collapsed = false;
    status = tcnc_publish_module(controller, target, latest->module);
    collapsed = status == 0;
    size_t payloadOffset = 0;
    if (status == 0)
        status = tcnc_entries_offset(target, usedCount, &payloadOffset);
    if (status == 0)
        status = tcnc_write_detached_bytes(controller,
                                           detachedModule + TCNM_FILE_HEADER_SIZE + payloadOffset,
                                           payload + payloadOffset,
                                           payloadSize);
    if (status == 0) {
        tcnm_marker marker = {
            .peerNodeLow32 = (uint32_t)latest->address,
            .usedCount = usedCount,
            .sourceKind = target->marker.sourceKind,
        };
        status = tcnc_write_detached_marker(controller, detachedModule, &marker);
    }
    if (status == 0) {
        tcnc_node collapsed = *target;
        collapsed.raw.module = latest->module;
        collapsed.module = latest->module;
        status = tcnc_publish_module(controller, &collapsed, detachedModule);
    }
    free(payload);
    if (status != 0 && collapsed)
        tcnc_quarantine(controller, left->address, right->address, status);
    return status;
}

static int tcnc_pair_singleton(tcnc_controller *controller,
                               const tcnc_snapshot *snapshot,
                               const tcnc_node *singleton,
                               const tcnm_entry *entries,
                               uint32_t entryCount) {
    if (!tcnc_own(singleton) || singleton->marker.peerNodeLow32 || singleton->quarantined
        || !tcnc_writable_geometry(singleton) || tcnc_duplicate_module(snapshot, singleton)) {
        return EROFS;
    }
    const tcnc_node *source = tcnc_find_pair_source(snapshot, singleton);
    if (!source)
        return ENOENT;

    uint8_t *current = NULL;
    int status = tcnc_read_entries(controller, singleton, singleton->marker.usedCount, &current);
    if (status != 0)
        return status;
    uint8_t *payload = NULL;
    size_t payloadSize = 0;
    uint32_t usedCount = 0;
    status = tcnc_make_payload(source,
                               current,
                               singleton->marker.usedCount,
                               entries,
                               entryCount,
                               true,
                               &payload,
                               &payloadSize,
                               &usedCount);
    free(current);
    if (status != 0)
        return status;
    if (usedCount == singleton->marker.usedCount) {
        free(payload);
        return 0;
    }

    tcnc_snapshot after = {0};
    tcnc_node *freshSource = NULL;
    status = tcnc_convert_source(controller, snapshot, source, &after, &freshSource);
    if (status != 0) {
        free(payload);
        return status;
    }
    (void)freshSource;
    uint64_t detachedModule = source->module;
    bool collapsed = false;
    status = tcnc_publish_module(controller, source, singleton->module);
    collapsed = status == 0;
    if (!collapsed) {
        int restoreStatus = tcnc_restore_source(controller, source, source->file.uuid);
        if (restoreStatus != 0)
            tcnc_failure("source.rollback", restoreStatus, source->address);
    }
    if (status == 0)
        status = tcnc_write_detached_bytes(controller, detachedModule + TCNM_FILE_HEADER_SIZE, payload, payloadSize);
    if (status == 0) {
        tcnm_marker peerMarker = {
            .peerNodeLow32 = (uint32_t)singleton->address,
            .usedCount = usedCount,
            .sourceKind = singleton->marker.sourceKind,
        };
        status = tcnc_write_detached_marker(controller, detachedModule, &peerMarker);
    }
    if (status == 0) {
        tcnm_marker singletonMarker = singleton->marker;
        singletonMarker.peerNodeLow32 = (uint32_t)source->address;
        status = tcnc_write_live_marker(controller, singleton->module, &singletonMarker);
    }
    if (status == 0) {
        tcnc_node collapsed = *source;
        collapsed.raw.module = singleton->module;
        collapsed.module = singleton->module;
        status = tcnc_publish_module(controller, &collapsed, detachedModule);
    }
    free(payload);
    tcnc_snapshot_dispose(&after);
    if (status != 0 && collapsed)
        tcnc_quarantine(controller, singleton->address, source->address, status);
    return status;
}

static int tcnc_expand(tcnc_controller *controller, const tcnc_snapshot *snapshot, const tcnc_node *anchor) {
    const tcnc_node *source = tcnc_find_expansion_source(snapshot, anchor);
    if (!source)
        return ENOENT;
    if ((size_t)source->file.length > SIZE_MAX / source->stride) {
        return EOVERFLOW;
    }
    size_t payloadSize = (size_t)source->file.length * source->stride;
    uint8_t *empty = calloc(1, payloadSize);
    if (!empty)
        return ENOMEM;

    tcnc_snapshot after = {0};
    tcnc_node *freshSource = NULL;
    int status = tcnc_convert_source(controller, snapshot, source, &after, &freshSource);
    if (status != 0) {
        free(empty);
        return status;
    }
    (void)freshSource;

    uint64_t detachedModule = source->module;
    bool collapsed = false;
    status = tcnc_publish_module(controller, source, anchor->module);
    collapsed = status == 0;
    if (!collapsed) {
        int restoreStatus = tcnc_restore_source(controller, source, source->file.uuid);
        if (restoreStatus != 0)
            tcnc_failure("source.rollback", restoreStatus, source->address);
    }
    if (status == 0)
        status = tcnc_write_detached_bytes(controller, detachedModule + TCNM_FILE_HEADER_SIZE, empty, payloadSize);
    if (status == 0) {
        tcnm_marker marker = {
            .peerNodeLow32 = 0,
            .usedCount = 0,
            .sourceKind = source->raw.type,
        };
        status = tcnc_write_detached_marker(controller, detachedModule, &marker);
    }
    if (status == 0) {
        tcnc_node collapsed = *source;
        collapsed.raw.module = anchor->module;
        collapsed.module = anchor->module;
        status = tcnc_publish_module(controller, &collapsed, detachedModule);
    }
    free(empty);
    tcnc_snapshot_dispose(&after);
    if (status != 0 && collapsed)
        tcnc_quarantine(controller, anchor->address, source->address, status);
    return status;
}

static const tcnc_node *tcnc_find_seed_source(const tcnc_snapshot *snapshot) {
    const tcnc_node *best = NULL;
    for (uint32_t index = 0; index < snapshot->count; index++) {
        const tcnc_node *candidate = &snapshot->nodes[index];
        if (!tcnc_source(candidate) || tcnc_duplicate_module(snapshot, candidate))
            continue;
        if (!best || candidate->file.length > best->file.length)
            best = candidate;
    }
    return best;
}

/*
 * Starts a singleton in whatever 4 GiB window a signed source landed in. The
 * kernel picks that window, so the source can be out of reach for every module
 * we own, and a module pointer must not be changed in two halves.
 *
 * No pointer changes here. Once the signed source is loaded again, the converted
 * one only repeats its hashes, so its entries can be replaced while it is live:
 * a query that meets a half-written entry finds nothing in it and gets its
 * answer from the fresh source. If a write fails, the node keeps a random UUID
 * and no marker, and nothing uses it any more.
 */
static int tcnc_seed_singleton(tcnc_controller *controller,
                               const tcnc_snapshot *snapshot,
                               const tcnm_entry *entries,
                               uint32_t entryCount,
                               uint32_t *seededCountOut) {
    *seededCountOut = 0;
    const tcnc_node *source = tcnc_find_seed_source(snapshot);
    if (!source)
        return ENOENT;
    uint32_t count = entryCount < source->file.length ? entryCount : source->file.length;

    uint8_t *payload = NULL;
    size_t payloadSize = 0;
    uint32_t usedCount = 0;
    int status = tcnc_make_payload(source, NULL, 0, entries, count, true, &payload, &payloadSize, &usedCount);
    if (status != 0)
        return status;

    tcnc_snapshot after = {0};
    tcnc_node *freshSource = NULL;
    status = tcnc_convert_source(controller, snapshot, source, &after, &freshSource);
    if (status == 0) {
        tcnc_snapshot_dispose(&after);
        status = tcnc_write_detached_bytes(controller, source->module + TCNM_FILE_HEADER_SIZE, payload, payloadSize);
    }
    if (status == 0) {
        tcnm_marker marker = {
            .peerNodeLow32 = 0,
            .usedCount = usedCount,
            .sourceKind = source->raw.type,
        };
        status = tcnc_write_detached_marker(controller, source->module, &marker);
    }
    free(payload);
    if (status == 0)
        *seededCountOut = count;
    return status;
}

int tcnc_controller_create(const tcnc_config *config, const tcnc_backend *backend, tcnc_controller **controllerOut) {
    if (!controllerOut)
        return EINVAL;
    *controllerOut = NULL;
    if (!config || !backend || !config->listSlot || !config->pointerMask || !config->pointerMinimum
        || !tcnc_power_of_two(config->pageSize) || !config->sharedType || !backend->read
        || !backend->protected_compare_replace32 || !backend->write_detached
        || tcnl_layout_validate(&config->layout) != 0) {
        return EINVAL;
    }
    tcnc_controller *controller = calloc(1, sizeof(*controller) + config->layout.nodeSize);
    if (!controller)
        return ENOMEM;
    controller->config = *config;
    controller->backend = *backend;
    *controllerOut = controller;
    return 0;
}

void tcnc_controller_destroy(tcnc_controller *controller) {
    if (!controller)
        return;
    free(controller->quarantinedNodes);
    free(controller);
}

static int tcnc_bootstrap_append_internal(tcnc_controller *controller,
                                          const tcnm_entry *entries,
                                          uint32_t entryCount,
                                          const cdhash_t *requiredHashes,
                                          uint32_t requiredHashCount,
                                          tcnc_bootstrap_restore **restoreOut) {
    if (!controller || !entries || !entryCount || (requiredHashCount && !requiredHashes))
        return EINVAL;
    if (restoreOut)
        *restoreOut = NULL;
    tcnm_entry *normalized = NULL;
    uint32_t normalizedCount = 0;
    int status = tcnm_entries_normalize(entries, entryCount, &normalized, &normalizedCount);
    if (status != 0) {
        trustcache_diag_record_failure("bootstrap.normalize", status, "entries=%u", entryCount);
        return status;
    }
    trustcache_diag_append("tc_bootstrap_input",
                           "entries=%u normalized=%u required=%u reversible=%d",
                           entryCount,
                           normalizedCount,
                           requiredHashCount,
                           restoreOut != NULL);

    tcnc_snapshot snapshot = {0};
    status = tcnc_scan(controller, &snapshot);
    trustcache_diag_append("tc_scan",
                           "head=0x%llx nodes=%u complete=%d status=%s snapshot_status=%s",
                           (unsigned long long)snapshot.head,
                           snapshot.count,
                           snapshot.complete,
                           jbstatus_string(status),
                           jbstatus_string(snapshot.status));
    if (status != 0) {
        free(normalized);
        tcnc_snapshot_dispose(&snapshot);
        return status;
    }
    const tcnc_node *source = NULL;
    for (uint32_t index = 0; index < snapshot.count; index++) {
        const tcnc_node *candidate = &snapshot.nodes[index];
        if (!tcnc_source(candidate) || candidate->file.length < normalizedCount)
            continue;
        if (!source || candidate->file.length > source->file.length)
            source = candidate;
    }
    if (!source) {
        tcnc_report_bootstrap_sources(&snapshot, normalizedCount);
        free(normalized);
        tcnc_snapshot_dispose(&snapshot);
        return ENOSPC;
    }

    trustcache_diag_append("tc_bootstrap_source",
                           "node=0x%llx type=0x%x module=0x%llx mod_size=0x%llx ver=%u cap=%u stride=%zu",
                           (unsigned long long)source->address,
                           source->raw.type,
                           (unsigned long long)source->module,
                           (unsigned long long)source->raw.moduleSize,
                           source->file.version,
                           source->file.length,
                           source->stride);

    uint8_t *payload = NULL;
    size_t payloadSize = 0;
    uint32_t usedCount = 0;
    const char *consumeStep = "make_payload";
    status = tcnc_make_payload(source, NULL, 0, normalized, normalizedCount, true, &payload, &payloadSize, &usedCount);
    free(normalized);
    if (status == 0 && restoreOut) {
        consumeStep = "backup_source";
        if (payloadSize > SIZE_MAX - sizeof(tcnc_bootstrap_restore)) {
            status = EOVERFLOW;
        } else {
            tcnc_bootstrap_restore *restore = malloc(sizeof(*restore) + payloadSize);
            if (!restore) {
                status = ENOMEM;
            } else {
                restore->node = source->address;
                restore->module = source->module;
                restore->moduleSize = source->raw.moduleSize;
                restore->version = source->file.version;
                restore->length = source->file.length;
                memcpy(restore->uuid, source->file.uuid, sizeof(restore->uuid));
                restore->type = source->raw.type;
                restore->payloadSize = payloadSize;
                status = tcnc_read_bulk(controller,
                                        source->module + TCNM_FILE_HEADER_SIZE,
                                        restore->payload,
                                        payloadSize);
                if (status == 0)
                    *restoreOut = restore;
                else
                    free(restore);
            }
        }
    }
    if (status == 0) {
        consumeStep = "write_payload";
        status = tcnc_write_live_bytes(controller, source->module + TCNM_FILE_HEADER_SIZE, payload, payloadSize);
    }
    if (status == 0) {
        consumeStep = "write_marker";
        tcnm_marker marker = {
            .peerNodeLow32 = 0,
            .usedCount = usedCount,
            .sourceKind = source->raw.type,
        };
        status = tcnc_write_live_marker(controller, source->module, &marker);
    }
    if (status == 0) {
        consumeStep = "write_type";
        status = tcnc_write_type(controller, source, controller->config.sharedType);
    }
    uint64_t sourceAddress = source ? source->address : 0;
    uint64_t sourceModule = source ? source->module : 0;
    free(payload);
    tcnc_snapshot_dispose(&snapshot);
    if (status != 0) {
        trustcache_diag_record_failure("bootstrap.consume",
                                       status,
                                       "substep=%s node=0x%llx module=0x%llx payload_size=%zu used=%u",
                                       consumeStep,
                                       (unsigned long long)sourceAddress,
                                       (unsigned long long)sourceModule,
                                       payloadSize,
                                       usedCount);
        return status;
    }

    for (uint32_t index = 0; index < requiredHashCount; index++) {
        bool found = false;
        status = tcnc_query(controller, requiredHashes[index], &found);
        if (status != 0 || !found) {
            int queryStatus = status;
            status = status != 0 ? status : ENOENT;
            trustcache_diag_record_failure("bootstrap.critical_hash",
                                           status,
                                           "index=%u query_status=%s found=%d hash_prefix=%02x%02x%02x%02x%02x%02x%02x%02x",
                                           index,
                                           jbstatus_string(queryStatus),
                                           found,
                                           requiredHashes[index][0],
                                           requiredHashes[index][1],
                                           requiredHashes[index][2],
                                           requiredHashes[index][3],
                                           requiredHashes[index][4],
                                           requiredHashes[index][5],
                                           requiredHashes[index][6],
                                           requiredHashes[index][7]);
            return status;
        }
    }
    return 0;
}

int tcnc_bootstrap_append(tcnc_controller *controller,
                          const tcnm_entry *entries,
                          uint32_t entryCount,
                          const cdhash_t *requiredHashes,
                          uint32_t requiredHashCount) {
    return tcnc_bootstrap_append_internal(controller, entries, entryCount, requiredHashes, requiredHashCount, NULL);
}

#pragma mark - Temporary bootstrap trust for IPA pre-removal

int tcnc_bootstrap_append_reversible(tcnc_controller *controller,
                                     const tcnm_entry *entries,
                                     uint32_t entryCount,
                                     const cdhash_t *requiredHashes,
                                     uint32_t requiredHashCount,
                                     tcnc_bootstrap_restore **restoreOut) {
    if (!restoreOut)
        return EINVAL;
    return tcnc_bootstrap_append_internal(controller,
                                          entries,
                                          entryCount,
                                          requiredHashes,
                                          requiredHashCount,
                                          restoreOut);
}

int tcnc_bootstrap_restore_source(tcnc_controller *controller, const tcnc_bootstrap_restore *restore) {
    if (!controller || !restore)
        return EINVAL;
    uint64_t moduleRaw = 0;
    uint64_t moduleSize = 0;
    uint32_t version = 0;
    uint32_t length = 0;
    uint8_t type = 0;
    const char *restoreStep = "read_module";
    int status = tcnc_read(controller,
                           restore->node + controller->config.layout.moduleOffset,
                           &moduleRaw,
                           sizeof(moduleRaw));
    if (status == 0 && controller->config.layout.moduleSizeOffset) {
        restoreStep = "read_size";
        status = tcnc_read(controller,
                           restore->node + controller->config.layout.moduleSizeOffset,
                           &moduleSize,
                           sizeof(moduleSize));
    }
    if (status == 0) {
        restoreStep = "read_type";
        status = tcnc_read(controller, restore->node + controller->config.layout.typeOffset, &type, sizeof(type));
    }
    if (status == 0) {
        restoreStep = "read_version";
        status = tcnc_read(controller, restore->module, &version, sizeof(version));
    }
    if (status == 0) {
        restoreStep = "read_length";
        status = tcnc_read(controller, restore->module + offsetof(tcnc_file_header, length), &length, sizeof(length));
    }
    if (status != 0) {
        trustcache_diag_record_failure("bootstrap.restore",
                                       status,
                                       "substep=%s node=0x%llx module=0x%llx",
                                       restoreStep,
                                       (unsigned long long)restore->node,
                                       (unsigned long long)restore->module);
        return status;
    }
    status = tcnl_resolve_module_size(moduleSize,
                                      length,
                                      tcnm_entry_stride(version),
                                      TCNM_FILE_HEADER_SIZE,
                                      &moduleSize);
    if (status != 0) {
        trustcache_diag_record_failure("bootstrap.restore.resolve_size",
                                       status,
                                       "node=0x%llx module=0x%llx ver=%u len=%u declared=0x%llx",
                                       (unsigned long long)restore->node,
                                       (unsigned long long)restore->module,
                                       version,
                                       length,
                                       (unsigned long long)moduleSize);
        return status;
    }
    uint64_t canonicalModule = tcnc_canonical_pointer(controller, moduleRaw);
    if (canonicalModule != restore->module || moduleSize != restore->moduleSize || version != restore->version
        || length != restore->length || (type != restore->type && type != controller->config.sharedType)) {
        trustcache_diag_record_failure("bootstrap.restore.mismatch",
                                       EBUSY,
                                       "node=0x%llx mod=0x%llx(exp 0x%llx) size=0x%llx(exp 0x%llx) "
                                       "ver=%u(exp %u) len=%u(exp %u) type=0x%x(exp 0x%x|0x%x)",
                                       (unsigned long long)restore->node,
                                       (unsigned long long)canonicalModule,
                                       (unsigned long long)restore->module,
                                       (unsigned long long)moduleSize,
                                       (unsigned long long)restore->moduleSize,
                                       version,
                                       restore->version,
                                       length,
                                       restore->length,
                                       type,
                                       restore->type,
                                       controller->config.sharedType);
        return EBUSY;
    }

    restoreStep = "write_payload";
    status = tcnc_write_live_bytes(controller,
                                   restore->module + TCNM_FILE_HEADER_SIZE,
                                   restore->payload,
                                   restore->payloadSize);
    if (status == 0) {
        restoreStep = "write_uuid";
        status = tcnc_write_live_bytes(controller,
                                       restore->module + offsetof(tcnc_file_header, uuid),
                                       restore->uuid,
                                       sizeof(restore->uuid));
    }
    if (status == 0) {
        restoreStep = "write_type";
        status = tcnc_write_live_bytes(controller,
                                       restore->node + controller->config.layout.typeOffset,
                                       &restore->type,
                                       sizeof(restore->type));
    }
    if (status != 0) {
        trustcache_diag_record_failure("bootstrap.restore",
                                       status,
                                       "substep=%s node=0x%llx module=0x%llx",
                                       restoreStep,
                                       (unsigned long long)restore->node,
                                       (unsigned long long)restore->module);
        return status;
    }

    uint8_t verified[4096];
    for (size_t offset = 0; offset < restore->payloadSize; offset += sizeof(verified)) {
        size_t size = restore->payloadSize - offset;
        if (size > sizeof(verified))
            size = sizeof(verified);
        status = tcnc_read_bulk(controller, restore->module + TCNM_FILE_HEADER_SIZE + offset, verified, size);
        if (status != 0) {
            trustcache_diag_record_failure("bootstrap.restore.verify_read",
                                           status,
                                           "node=0x%llx offset=0x%zx size=0x%zx",
                                           (unsigned long long)restore->node,
                                           offset,
                                           size);
            break;
        }
        if (memcmp(verified, restore->payload + offset, size) != 0) {
            status = EIO;
            trustcache_diag_record_failure("bootstrap.restore.verify_payload_mismatch",
                                           status,
                                           "node=0x%llx offset=0x%zx size=0x%zx",
                                           (unsigned long long)restore->node,
                                           offset,
                                           size);
            break;
        }
    }
    uint8_t uuid[TCNM_MARKER_SIZE] = {0};
    uint8_t verifiedType = 0;
    if (status == 0) {
        status = tcnc_read(controller, restore->module + offsetof(tcnc_file_header, uuid), uuid, sizeof(uuid));
        if (status != 0) {
            trustcache_diag_record_failure("bootstrap.restore.verify_uuid_read",
                                           status,
                                           "node=0x%llx",
                                           (unsigned long long)restore->node);
        }
    }
    if (status == 0) {
        status = tcnc_read(controller,
                           restore->node + controller->config.layout.typeOffset,
                           &verifiedType,
                           sizeof(verifiedType));
        if (status != 0) {
            trustcache_diag_record_failure("bootstrap.restore.verify_type_read",
                                           status,
                                           "node=0x%llx",
                                           (unsigned long long)restore->node);
        }
    }
    if (status == 0 && (memcmp(uuid, restore->uuid, sizeof(uuid)) != 0 || verifiedType != restore->type)) {
        status = EIO;
        trustcache_diag_record_failure("bootstrap.restore.verify_header_mismatch",
                                       status,
                                       "node=0x%llx uuid_match=%d verified_type=0x%x expected_type=0x%x",
                                       (unsigned long long)restore->node,
                                       memcmp(uuid, restore->uuid, sizeof(uuid)) == 0,
                                       verifiedType,
                                       restore->type);
    }
    return status;
}

void tcnc_bootstrap_restore_dispose(tcnc_bootstrap_restore *restore) {
    free(restore);
}

#pragma mark - General trust-cache operations

static const tcnc_node *tcnc_peer_by_low32(const tcnc_snapshot *snapshot, const tcnc_node *owner, bool *ambiguousOut) {
    const tcnc_node *result = NULL;
    *ambiguousOut = false;
    for (uint32_t index = 0; index < snapshot->count; index++) {
        const tcnc_node *candidate = &snapshot->nodes[index];
        if (candidate == owner || (uint32_t)candidate->address != owner->marker.peerNodeLow32)
            continue;
        if (result) {
            *ambiguousOut = true;
            return NULL;
        }
        result = candidate;
    }
    return result;
}

int tcnc_append(tcnc_controller *controller, const tcnm_entry *entries, uint32_t entryCount) {
    if (!controller || !entries || !entryCount)
        return EINVAL;
    tcnm_entry *missing = NULL;
    uint32_t missingCount = 0;
    int status = tcnc_collect_missing(controller, entries, entryCount, &missing, &missingCount);
    if (status != 0 || !missingCount)
        return status;

    uint32_t offset = 0;
    while (offset < missingCount) {
        tcnc_snapshot snapshot = {0};
        status = tcnc_scan(controller, &snapshot);
        if (status != 0) {
            tcnc_snapshot_dispose(&snapshot);
            break;
        }
        bool progressed = false;
        const tcnc_node *reloadCandidate = NULL;

        for (uint32_t index = 0; index < snapshot.count && !progressed; index++) {
            const tcnc_node *singleton = &snapshot.nodes[index];
            if (!tcnc_own(singleton) || singleton->marker.peerNodeLow32 || singleton->quarantined
                || tcnc_duplicate_module(&snapshot, singleton)) {
                continue;
            }
            uint32_t freeCount = singleton->file.length - singleton->marker.usedCount;
            if (!freeCount)
                continue;
            if (!tcnc_find_pair_source(&snapshot, singleton)) {
                if (!reloadCandidate)
                    reloadCandidate = singleton;
                continue;
            }
            uint32_t chunk = missingCount - offset;
            if (chunk > freeCount)
                chunk = freeCount;
            status = tcnc_pair_singleton(controller, &snapshot, singleton, missing + offset, chunk);
            if (status == 0) {
                offset += chunk;
                progressed = true;
            } else {
                tcnc_failure("append.singleton", status, singleton->address);
            }
        }

        for (uint32_t index = 0; index < snapshot.count && !progressed && status == 0; index++) {
            const tcnc_node *left = &snapshot.nodes[index];
            if (!tcnc_own(left) || !left->marker.peerNodeLow32)
                continue;
            bool ambiguous = false;
            const tcnc_node *right = tcnc_peer_by_low32(&snapshot, left, &ambiguous);
            if (ambiguous || !right || left->address > right->address || !tcnc_pair_shape(&snapshot, left, right))
                continue;
            uint32_t used = left->marker.usedCount > right->marker.usedCount ? left->marker.usedCount
                                                                             : right->marker.usedCount;
            uint32_t freeCount = left->file.length - used;
            if (!freeCount)
                continue;
            uint32_t chunk = missingCount - offset;
            if (chunk > freeCount)
                chunk = freeCount;
            status = tcnc_append_pair(controller, &snapshot, left, right, missing + offset, chunk);
            if (status == 0) {
                offset += chunk;
                progressed = true;
            } else {
                tcnc_failure("append.pair", status, left->address);
            }
        }

        if (!progressed && status == 0 && reloadCandidate) {
            uint64_t candidateAddress = reloadCandidate->address;
            if (!tcnc_pair_source_exists_in_other_window(&snapshot, reloadCandidate)) {
                int reloadStatus = tcnc_reload_pair_source(controller, reloadCandidate);
                if (reloadStatus == 0) {
                    progressed = true;
                } else {
                    tcnc_failure("append.pair_source_reload", reloadStatus, candidateAddress);
                    tcnc_snapshot_dispose(&snapshot);
                    status = tcnc_scan(controller, &snapshot);
                }
            }
        }

        if (!progressed && status == 0) {
            const tcnc_node *anchor = NULL;
            for (uint32_t index = 0; index < snapshot.count; index++) {
                if (tcnc_own(&snapshot.nodes[index]) && !snapshot.nodes[index].quarantined) {
                    anchor = &snapshot.nodes[index];
                    break;
                }
            }
            if (anchor && !tcnc_find_expansion_source(&snapshot, anchor)) {
                uint32_t seededCount = 0;
                status = tcnc_seed_singleton(controller,
                                             &snapshot,
                                             missing + offset,
                                             missingCount - offset,
                                             &seededCount);
                offset += seededCount;
                if (status != 0)
                    tcnc_failure("append.seed", status, anchor->address);
            } else {
                status = anchor ? tcnc_expand(controller, &snapshot, anchor) : ENOENT;
                if (status != 0)
                    tcnc_failure("append.expand", status, anchor ? anchor->address : 0);
            }
            progressed = status == 0;
        }
        tcnc_snapshot_dispose(&snapshot);
        if (status != 0 || !progressed) {
            if (status == 0)
                status = EROFS;
            break;
        }
    }
    free(missing);
    return status;
}

int tcnc_query(tcnc_controller *controller, const uint8_t hash[TCNM_HASH_SIZE], bool *foundOut) {
    if (!controller || !hash || !foundOut || tcnm_hash_is_zero(hash))
        return EINVAL;
    *foundOut = false;
    tcnc_snapshot snapshot = {0};
    int status = tcnc_scan(controller, &snapshot);
    if (status == 0)
        status = tcnc_snapshot_query(controller, &snapshot, hash, foundOut);
    tcnc_snapshot_dispose(&snapshot);
    return status;
}

static void tcnc_group_text(tcnc_group_info *group, const char *state, const char *reason) {
    snprintf(group->state, sizeof(group->state), "%s", state ? state : "unknown");
    snprintf(group->reason, sizeof(group->reason), "%s", reason ? reason : "");
}

static int tcnc_group_addresses(tcnc_group_info *group, const tcnc_node *left, const tcnc_node *right) {
    group->nodeCount = right ? 2 : 1;
    group->moduleCount = right ? 2 : 1;
    group->nodes = calloc(group->nodeCount, sizeof(*group->nodes));
    group->modules = calloc(group->moduleCount, sizeof(*group->modules));
    if (!group->nodes || !group->modules)
        return ENOMEM;
    group->nodes[0] = left->address;
    group->modules[0] = left->module;
    if (right) {
        group->nodes[1] = right->address;
        group->modules[1] = right->module;
    }
    return 0;
}

static int tcnc_append_group(tcnc_info *info, tcnc_group_info **groupOut) {
    if (info->groupCount == UINT32_MAX || (size_t)info->groupCount == SIZE_MAX / sizeof(*info->groups))
        return EOVERFLOW;
    tcnc_group_info *groups = realloc(info->groups, ((size_t)info->groupCount + 1) * sizeof(*groups));
    if (!groups)
        return ENOMEM;
    info->groups = groups;
    tcnc_group_info *group = &info->groups[info->groupCount++];
    memset(group, 0, sizeof(*group));
    group->identifier = info->groupCount;
    *groupOut = group;
    return 0;
}

static int tcnc_copy_groups(tcnc_controller *controller, const tcnc_snapshot *snapshot, tcnc_info *info) {
    bool *grouped = calloc(snapshot->count, sizeof(*grouped));
    if (snapshot->count && !grouped)
        return ENOMEM;
    int result = 0;
    for (uint32_t index = 0; index < snapshot->count; index++) {
        const tcnc_node *left = &snapshot->nodes[index];
        bool markerMagic = left->raw.type == controller->config.sharedType && memcmp(left->file.uuid, "RLTC", 4) == 0;
        if (grouped[index] || (!tcnc_own(left) && !markerMagic))
            continue;
        tcnc_group_info *group = NULL;
        int status = tcnc_append_group(info, &group);
        if (status != 0) {
            result = status;
            break;
        }
        group->sourceKind = left->marker.sourceKind;
        group->capacity = left->file.length;
        group->usedCount = left->marker.usedCount;

        if (!tcnc_own(left)) {
            tcnc_group_text(group, "malformed", "RLTC marker failed structural validation");
            group->status = EPROTO;
            status = tcnc_group_addresses(group, left, NULL);
            grouped[index] = true;
        } else if (left->quarantined) {
            tcnc_group_text(group, "quarantined", "post-collapse failure in this owner");
            group->status = EROFS;
            status = tcnc_group_addresses(group, left, NULL);
            grouped[index] = true;
        } else if (!left->marker.peerNodeLow32) {
            bool duplicate = tcnc_duplicate_module(snapshot, left);
            group->writable = !duplicate && left->marker.usedCount < left->file.length
                && tcnc_find_pair_source(snapshot, left) != NULL;
            tcnc_group_text(group,
                            duplicate ? "collapsed" : "singleton",
                            duplicate
                                ? "multiple live nodes share this module"
                                : (left->marker.usedCount == left->file.length ? "full singleton is immutable"
                                                                               : "awaiting a matching signed source"));
            group->status = duplicate ? EROFS : 0;
            group->latestNode = left->address;
            group->latestModule = left->module;
            status = tcnc_group_addresses(group, left, NULL);
            grouped[index] = true;
        } else {
            bool ambiguous = false;
            const tcnc_node *right = tcnc_peer_by_low32(snapshot, left, &ambiguous);
            uint32_t rightIndex = UINT32_MAX;
            if (right) {
                rightIndex = (uint32_t)(right - snapshot->nodes);
            }
            if (ambiguous || !right || !tcnc_own(right) || !tcnc_marker_points_to(right, left)
                || right->marker.sourceKind != left->marker.sourceKind || !tcnc_same_geometry(left, right)
                || !tcnc_same_high32(left->module, right->module)) {
                tcnc_group_text(group, "malformed", ambiguous ? "peer low32 is ambiguous" : "pair relation is invalid");
                group->status = EPROTO;
                status = tcnc_group_addresses(group, left, right);
                grouped[index] = true;
                if (right)
                    grouped[rightIndex] = true;
            } else if (left->module == right->module || tcnc_duplicate_module(snapshot, left)
                       || tcnc_duplicate_module(snapshot, right)) {
                tcnc_group_text(group, "collapsed", "a detached bank is not represented by a live module");
                group->status = EROFS;
                status = tcnc_group_addresses(group, left, right);
                grouped[index] = true;
                grouped[rightIndex] = true;
            } else if (left->marker.usedCount == right->marker.usedCount) {
                tcnc_group_text(group, "equal", "usedCount cannot identify the latest bank");
                group->status = EROFS;
                status = tcnc_group_addresses(group, left, right);
                grouped[index] = true;
                grouped[rightIndex] = true;
            } else {
                const tcnc_node *latest = NULL;
                const tcnc_node *target = NULL;
                uint8_t *latestRaw = NULL;
                uint8_t *targetRaw = NULL;
                status = tcnc_pair_payloads(controller, left, right, &latest, &target, &latestRaw, &targetRaw);
                free(latestRaw);
                free(targetRaw);
                group->status = status;
                group->writable = status == 0 && latest && latest->marker.usedCount < latest->file.length
                    && !right->quarantined;
                if (latest) {
                    group->usedCount = latest->marker.usedCount;
                    group->latestNode = latest->address;
                    group->latestModule = latest->module;
                }
                tcnc_group_text(group,
                                status == 0 ? "pair" : "malformed",
                                status == 0 ? "reciprocal A/B pair" : "older payload is not a subset of latest");
                int addressStatus = tcnc_group_addresses(group, left, right);
                if (status == 0)
                    status = addressStatus;
                grouped[index] = true;
                grouped[rightIndex] = true;
            }
        }
        if (status != 0 && result == 0)
            result = status;
        if (group->status != 0 && result == 0)
            result = (int)group->status;
    }
    free(grouped);
    return result;
}

static uint32_t tcnc_module_index(const tcnc_info *info, uint64_t module) {
    for (uint32_t index = 0; index < info->moduleCount; index++) {
        if (info->modules[index].address == module)
            return index;
    }
    return UINT32_MAX;
}

static int tcnc_copy_module_info(tcnc_controller *controller, const tcnc_node *node, tcnc_module_info *module) {
    memset(module, 0, sizeof(*module));
    module->address = node->module;
    module->size = node->raw.moduleSize;
    module->status = node->status;
    module->version = node->file.version;
    module->capacity = node->file.length;
    module->stride = (uint32_t)node->stride;
    module->usedCount = tcnc_visible_count(node);
    memcpy(module->uuid, node->file.uuid, sizeof(module->uuid));
    if (node->status != 0 || !node->file.length)
        return node->status;
    if ((size_t)node->file.length > SIZE_MAX / node->stride)
        return EOVERFLOW;
    size_t tableSize = (size_t)node->file.length * node->stride;
    uint8_t *table = malloc(tableSize);
    if (!table)
        return ENOMEM;
    int status = tcnc_read_bulk(controller, node->module + TCNM_FILE_HEADER_SIZE, table, tableSize);
    if (status != 0) {
        free(table);
        module->status = status;
        return status;
    }
    uint32_t nonzero = 0;
    for (uint32_t index = 0; index < node->file.length; index++)
        nonzero += !tcnm_hash_is_zero(table + (size_t)index * node->stride);
    if (nonzero) {
        if ((size_t)nonzero > SIZE_MAX / node->stride) {
            free(table);
            return EOVERFLOW;
        }
        module->entriesSize = (size_t)nonzero * node->stride;
        module->entries = malloc(module->entriesSize);
        if (!module->entries) {
            free(table);
            return ENOMEM;
        }
        uint32_t output = 0;
        for (uint32_t index = 0; index < node->file.length; index++) {
            uint8_t *entry = table + (size_t)index * node->stride;
            if (!tcnm_hash_is_zero(entry))
                memcpy(module->entries + (size_t)output++ * node->stride, entry, node->stride);
        }
    }
    module->usedCount = nonzero;
    free(table);
    return 0;
}

int tcnc_copy_info(tcnc_controller *controller, tcnc_info *infoOut) {
    if (!controller || !infoOut)
        return EINVAL;
    memset(infoOut, 0, sizeof(*infoOut));
    infoOut->schemaVersion = 1;
    infoOut->listSlot = controller->config.listSlot;

    tcnc_snapshot snapshot = {0};
    int scanStatus = tcnc_scan(controller, &snapshot);
    infoOut->head = snapshot.head;
    infoOut->complete = snapshot.complete;
    infoOut->traversalStatus = scanStatus != 0 ? scanStatus : snapshot.status;
    for (uint32_t index = 0; index < snapshot.count; index++) {
        infoOut->osSourcePresent |= snapshot.nodes[index].raw.type == TCNM_SOURCE_OS;
        infoOut->appSourcePresent |= snapshot.nodes[index].raw.type == TCNM_SOURCE_APP;
    }

    if (snapshot.count) {
        infoOut->nodes = calloc(snapshot.count, sizeof(*infoOut->nodes));
        if (!infoOut->nodes) {
            tcnc_snapshot_dispose(&snapshot);
            return ENOMEM;
        }
    }
    infoOut->nodeCount = snapshot.count;
    int firstFailure = scanStatus != 0 ? scanStatus : snapshot.status;
    for (uint32_t index = 0; index < snapshot.count; index++) {
        const tcnc_node *node = &snapshot.nodes[index];
        if (tcnc_module_index(infoOut, node->module) == UINT32_MAX) {
            if (infoOut->moduleCount == UINT32_MAX
                || (size_t)infoOut->moduleCount == SIZE_MAX / sizeof(*infoOut->modules)) {
                firstFailure = firstFailure ? firstFailure : EOVERFLOW;
                break;
            }
            tcnc_module_info *modules = realloc(infoOut->modules,
                                                ((size_t)infoOut->moduleCount + 1) * sizeof(*modules));
            if (!modules) {
                firstFailure = firstFailure ? firstFailure : ENOMEM;
                break;
            }
            infoOut->modules = modules;
            int status = tcnc_copy_module_info(controller, node, &infoOut->modules[infoOut->moduleCount]);
            if (status != 0 && !firstFailure)
                firstFailure = status;
            infoOut->moduleCount++;
        }
        uint64_t previous = node->raw.previous;
        (void)tcnc_pointer(controller, node->raw.previous, sizeof(uint64_t), &previous);
        infoOut->nodes[index] = (tcnc_node_info){
            .address = node->address,
            .previous = previous,
            .next = node->next,
            .module = node->module,
            .moduleSize = node->raw.moduleSize,
            .moduleIndex = tcnc_module_index(infoOut, node->module),
            .status = (uint32_t)node->status,
            .type = node->raw.type,
        };
    }
    int groupStatus = tcnc_copy_groups(controller, &snapshot, infoOut);
    if (groupStatus != 0 && !firstFailure)
        firstFailure = groupStatus;
    if (firstFailure)
        infoOut->complete = false;
    tcnc_snapshot_dispose(&snapshot);
    return firstFailure;
}

void tcnc_info_dispose(tcnc_info *info) {
    if (!info)
        return;
    for (uint32_t index = 0; index < info->moduleCount; index++)
        free(info->modules[index].entries);
    for (uint32_t index = 0; index < info->groupCount; index++) {
        free(info->groups[index].nodes);
        free(info->groups[index].modules);
    }
    free(info->nodes);
    free(info->modules);
    free(info->groups);
    memset(info, 0, sizeof(*info));
}
