#ifndef PHYSRW_PTE_WINDOW_H
#define PHYSRW_PTE_WINDOW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PHYSRW_PTE_WINDOW_GUARD_PAGE_COUNT 1U
#define PHYSRW_PTE_WINDOW_PAGE_CAPACITY 61U

typedef struct {
    uint64_t firstPageAddress;
    uint64_t firstPageOffset;
    size_t pageCount;
} physrw_pte_window_range;

int physrw_pte_window_range_make(uint64_t address,
                                 uint64_t size,
                                 uint64_t pageSize,
                                 size_t pageCapacity,
                                 physrw_pte_window_range *rangeOut);
int physrw_pte_window_scattered_validate(const uint64_t *pageAddresses,
                                         size_t pageCount,
                                         uint64_t pageSize,
                                         size_t pageCapacity);
bool physrw_pte_window_has_raw_guards(const uint64_t *entries, size_t entryCount, size_t firstSlot, size_t pageCount);
size_t physrw_pte_window_find_guarded_empty_slot(const uint64_t *entries, size_t entryCount);

#endif
