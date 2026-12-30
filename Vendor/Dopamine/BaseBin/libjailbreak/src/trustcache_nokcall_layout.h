#ifndef TRUSTCACHE_NOKCALL_LAYOUT_H
#define TRUSTCACHE_NOKCALL_LAYOUT_H

#include <stddef.h>
#include <stdint.h>

#define TCNL_INTERNAL __attribute__((visibility("hidden")))

typedef struct {
    uint32_t nodeSize;
    uint32_t nextOffset;
    uint32_t previousOffset;
    uint32_t typeOffset;
    uint32_t moduleSizeOffset;
    uint32_t moduleOffset;
} tcnl_layout;

typedef struct {
    uint64_t next;
    uint64_t previous;
    uint64_t moduleSize;
    uint64_t module;
    uint8_t type;
} tcnl_node_view;

TCNL_INTERNAL int tcnl_layout_validate(const tcnl_layout *layout);
TCNL_INTERNAL int tcnl_node_decode(const tcnl_layout *layout, const void *bytes, size_t size, tcnl_node_view *nodeOut);
TCNL_INTERNAL int tcnl_resolve_module_size(uint64_t declaredSize,
                                           uint32_t entryCount,
                                           size_t entryStride,
                                           size_t headerSize,
                                           uint64_t *moduleSizeOut);

#endif
