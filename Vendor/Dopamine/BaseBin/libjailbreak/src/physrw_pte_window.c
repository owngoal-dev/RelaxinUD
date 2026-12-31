#include "physrw_pte_window.h"

#include <errno.h>
#include <limits.h>

int physrw_pte_window_range_make(uint64_t address,
                                 uint64_t size,
                                 uint64_t pageSize,
                                 size_t pageCapacity,
                                 physrw_pte_window_range *rangeOut) {
    if (!rangeOut || pageSize == 0 || (pageSize & (pageSize - 1)) != 0) {
        return EINVAL;
    }

    uint64_t lastAddress = address;
    if (size != 0) {
        if (size - 1 > UINT64_MAX - address)
            return EOVERFLOW;
        lastAddress = address + size - 1;
    }

    uint64_t pageMask = pageSize - 1;
    uint64_t firstPageAddress = address & ~pageMask;
    uint64_t lastPageAddress = lastAddress & ~pageMask;
    uint64_t pageCount = ((lastPageAddress - firstPageAddress) / pageSize) + 1;
    if (pageCount > SIZE_MAX || pageCount > pageCapacity)
        return E2BIG;

    *rangeOut = (physrw_pte_window_range){
        .firstPageAddress = firstPageAddress,
        .firstPageOffset = address & pageMask,
        .pageCount = (size_t)pageCount,
    };
    return 0;
}

int physrw_pte_window_scattered_validate(const uint64_t *pageAddresses,
                                         size_t pageCount,
                                         uint64_t pageSize,
                                         size_t pageCapacity) {
    if (!pageAddresses || pageCount == 0 || pageSize == 0 || (pageSize & (pageSize - 1)) != 0) {
        return EINVAL;
    }
    if (pageCount > pageCapacity)
        return E2BIG;

    uint64_t pageMask = pageSize - 1;
    for (size_t pageIndex = 0; pageIndex < pageCount; pageIndex++) {
        if ((pageAddresses[pageIndex] & pageMask) != 0)
            return EINVAL;
    }
    return 0;
}

bool physrw_pte_window_has_raw_guards(const uint64_t *entries, size_t entryCount, size_t firstSlot, size_t pageCount) {
    if (!entries || pageCount == 0 || firstSlot < PHYSRW_PTE_WINDOW_GUARD_PAGE_COUNT || firstSlot >= entryCount
        || pageCount >= entryCount - firstSlot) {
        return false;
    }
    return entries[firstSlot - PHYSRW_PTE_WINDOW_GUARD_PAGE_COUNT] == 0 && entries[firstSlot + pageCount] == 0;
}

size_t physrw_pte_window_find_guarded_empty_slot(const uint64_t *entries, size_t entryCount) {
    if (!entries || entryCount <= 2 * PHYSRW_PTE_WINDOW_GUARD_PAGE_COUNT)
        return SIZE_MAX;

    for (size_t slot = PHYSRW_PTE_WINDOW_GUARD_PAGE_COUNT; slot + PHYSRW_PTE_WINDOW_GUARD_PAGE_COUNT < entryCount;
         slot++) {
        if (entries[slot] == 0 && physrw_pte_window_has_raw_guards(entries, entryCount, slot, 1)) {
            return slot;
        }
    }
    return SIZE_MAX;
}
