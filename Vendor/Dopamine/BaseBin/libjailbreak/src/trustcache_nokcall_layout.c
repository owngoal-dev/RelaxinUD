#include "trustcache_nokcall_layout.h"

#include <errno.h>
#include <stdbool.h>
#include <string.h>

static bool tcnl_field_fits(const tcnl_layout *layout, uint32_t offset, size_t size) {
    return size <= layout->nodeSize && offset <= layout->nodeSize - size;
}

static bool tcnl_fields_overlap(uint32_t leftOffset, size_t leftSize, uint32_t rightOffset, size_t rightSize) {
    return (size_t)leftOffset < (size_t)rightOffset + rightSize && (size_t)rightOffset < (size_t)leftOffset + leftSize;
}

int tcnl_layout_validate(const tcnl_layout *layout) {
    if (!layout || !layout->nodeSize || !layout->typeOffset || !layout->moduleOffset)
        return EPROTO;

    const struct {
        uint32_t offset;
        size_t size;
    } fields[] = {
        {layout->nextOffset, sizeof(uint64_t)},
        {layout->previousOffset, layout->previousOffset ? sizeof(uint64_t) : 0},
        {layout->typeOffset, sizeof(uint8_t)},
        {layout->moduleSizeOffset, layout->moduleSizeOffset ? sizeof(uint64_t) : 0},
        {layout->moduleOffset, sizeof(uint64_t)},
    };

    for (size_t fieldIndex = 0; fieldIndex < sizeof(fields) / sizeof(fields[0]); fieldIndex++) {
        if (!fields[fieldIndex].size)
            continue;
        if (!tcnl_field_fits(layout, fields[fieldIndex].offset, fields[fieldIndex].size))
            return EPROTO;
        for (size_t previousIndex = 0; previousIndex < fieldIndex; previousIndex++) {
            if (fields[previousIndex].size
                && tcnl_fields_overlap(fields[fieldIndex].offset,
                                       fields[fieldIndex].size,
                                       fields[previousIndex].offset,
                                       fields[previousIndex].size)) {
                return EPROTO;
            }
        }
    }
    return 0;
}

int tcnl_node_decode(const tcnl_layout *layout, const void *bytes, size_t size, tcnl_node_view *nodeOut) {
    if (!bytes || !nodeOut || tcnl_layout_validate(layout) != 0 || size < layout->nodeSize)
        return EINVAL;

    const uint8_t *raw = bytes;
    memset(nodeOut, 0, sizeof(*nodeOut));
    memcpy(&nodeOut->next, raw + layout->nextOffset, sizeof(nodeOut->next));
    if (layout->previousOffset)
        memcpy(&nodeOut->previous, raw + layout->previousOffset, sizeof(nodeOut->previous));
    nodeOut->type = raw[layout->typeOffset];
    if (layout->moduleSizeOffset)
        memcpy(&nodeOut->moduleSize, raw + layout->moduleSizeOffset, sizeof(nodeOut->moduleSize));
    memcpy(&nodeOut->module, raw + layout->moduleOffset, sizeof(nodeOut->module));
    return 0;
}

int tcnl_resolve_module_size(uint64_t declaredSize,
                             uint32_t entryCount,
                             size_t entryStride,
                             size_t headerSize,
                             uint64_t *moduleSizeOut) {
    if (!entryStride || !headerSize || !moduleSizeOut
        || (uint64_t)entryCount > (UINT64_MAX - headerSize) / entryStride) {
        return EPROTO;
    }
    uint64_t logicalSize = (uint64_t)headerSize + (uint64_t)entryCount * entryStride;
    if (declaredSize && (declaredSize < headerSize || logicalSize > declaredSize))
        return EPROTO;
    *moduleSizeOut = declaredSize ? declaredSize : logicalSize;
    return 0;
}
