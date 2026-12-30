#include "trustcache_nokcall_word32.h"

#include <errno.h>
#include <libkern/OSCacheControl.h>
#include <stdbool.h>
#include <stddef.h>

#include "info.h"
#include "primitives.h"
#include "translation.h"

__attribute__((noinline, used, visibility("hidden"))) void tcn_word32_store_leaf(volatile uint32_t *target,
                                                                                 uint32_t value) {
    *target = value;
}

static int tcn_word32_status(int status) {
    return status == 0 ? 0 : (status > 0 && status <= ELAST ? status : EIO);
}

static int tcn_word32_translate(uint64_t address, uint64_t *physicalAddressOut) {
    if (!address || !physicalAddressOut || (address & 3U) != 0)
        return EINVAL;
    uint64_t pageSize = vm_real_kernel_page_size;
    if (pageSize < sizeof(uint32_t) || (pageSize & (pageSize - 1)) != 0)
        return ENOTSUP;
    if ((address & (pageSize - 1)) > pageSize - sizeof(uint32_t))
        return EINVAL;

    errno = 0;
    uint64_t physicalAddress = kvtophys(address);
    if (!physicalAddress)
        return errno ? errno : ENXIO;
    if ((physicalAddress & 3U) != 0 || (physicalAddress & (pageSize - 1)) > pageSize - sizeof(uint32_t))
        return EFAULT;
    *physicalAddressOut = physicalAddress;
    return 0;
}

static int tcn_word32_read(uint64_t physicalAddress, uint32_t *valueOut) {
    if (!gPrimitives.physreadbuf || !valueOut)
        return ENOTSUP;
    return tcn_word32_status(gPrimitives.physreadbuf(physicalAddress, valueOut, sizeof(*valueOut)));
}

static int tcn_word32_write_mapped(uint64_t physicalAddress, bool compare, uint32_t expected, uint32_t desired) {
    if (!gPrimitives.physaccess_mapped)
        return ENOTSUP;
    __block bool ran = false;
    __block int callbackStatus = 0;
    int status = gPrimitives.physaccess_mapped(physicalAddress, sizeof(uint32_t), ^(void *mapping) {
        ran = true;
        volatile uint32_t *word = mapping;
        if (compare && *word != expected) {
            callbackStatus = EAGAIN;
            return;
        }
        __asm__ volatile("dmb ish" ::: "memory");
        tcn_word32_store_leaf(word, desired);
        __asm__ volatile("dsb ishst" ::: "memory");
        sys_dcache_flush(mapping, sizeof(uint32_t));
        __asm__ volatile("dsb sy" ::: "memory");
    });
    if (status != 0)
        return tcn_word32_status(status);
    return ran ? callbackStatus : EIO;
}

int tcn_word32_environment_status(void) {
    if (!gPrimitives.physreadbuf || (!gPrimitives.kvtophys && !gPrimitives.vtophys)
        || (!gPrimitives.protectedKwrite32 && !gPrimitives.physaccess_mapped)) {
        return ENOTSUP;
    }
    return 0;
}

int tcn_word32_compare_replace(uint64_t address, uint32_t expected, uint32_t desired) {
    int status = tcn_word32_environment_status();
    if (status != 0)
        return status;
    uint64_t physicalAddress = 0;
    status = tcn_word32_translate(address, &physicalAddress);
    if (status != 0)
        return status;
    if (gPrimitives.protectedKwrite32) {
        uint32_t observed = 0;
        status = tcn_word32_read(physicalAddress, &observed);
        if (status != 0)
            return status;
        if (observed != expected)
            return EAGAIN;
        if (observed == desired)
            return 0;
        status = tcn_word32_status(gPrimitives.protectedKwrite32(address, desired));
        __asm__ volatile("dsb sy" ::: "memory");
        return status;
    }
    return tcn_word32_write_mapped(physicalAddress, true, expected, desired);
}
