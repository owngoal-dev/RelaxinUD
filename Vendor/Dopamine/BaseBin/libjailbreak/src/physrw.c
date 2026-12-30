#include "physrw.h"
#include "info.h"
#include "kernel.h"
#include "machine_info.h"
#include "primitives.h"
#include "private/internal_scattered_read.h"
#include "translation.h"
#include "util.h"

#include <errno.h>
#include <pthread.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

static pthread_once_t gFullTransportOnce = PTHREAD_ONCE_INIT;
static bool gFullTransportEnabled;

static void physrw_select_full_transport(void) {
    uint32_t cpuFamily = 0;
    size_t size = sizeof(cpuFamily);
    if (sysctlbyname("hw.cpufamily", &cpuFamily, &size, NULL, 0) != 0 || size != sizeof(cpuFamily))
        return;

    switch (cpuFamily) {
#if defined(__arm64__) && !defined(__arm64e__)
        case CPUFAMILY_ARM_HURRICANE:       // A10/A10X
        case CPUFAMILY_ARM_MONSOON_MISTRAL: // A11
#endif
        case CPUFAMILY_ARM_VORTEX_TEMPEST:     // A12
        case CPUFAMILY_ARM_LIGHTNING_THUNDER:  // A13
        case CPUFAMILY_ARM_FIRESTORM_ICESTORM: // A14/M1
            gFullTransportEnabled = true;
            break;
        default:
            gFullTransportEnabled = RELAXIN_DISABLE_A15_PLUS_FULL_PHYSRW == 0;
            break;
    }
}

bool physrw_full_handoff_enabled(void) {
    return pthread_once(&gFullTransportOnce, physrw_select_full_transport) == 0 && gFullTransportEnabled;
}

static uint64_t physrw_physical_address_space_prefix(void) {
    uint64_t level1IndexMask = kconstant(ARM_TT_L1_INDEX_MASK);
    return kconstant(physBase) & ~(level1IndexMask | (level1IndexMask - 1));
}

static int physrw_range_status(uint64_t pa, size_t size) {
    uint64_t physBase = kconstant(physBase), physSize = kconstant(physSize);
    if (!physBase || !physSize)
        return 1030;
    if (!size)
        return pa >= physBase && pa - physBase <= physSize ? 0 : 1030;
    if (pa < physBase || pa - physBase >= physSize || size > physSize - (pa - physBase))
        return 1030;
    return 0;
}

static void *physrw_phystouaddr_unchecked(uint64_t pa) {
    return (void *)((pa - physrw_physical_address_space_prefix()) + PPLRW_USER_MAPPING_OFFSET);
}

static int physrw_access_status(uint64_t pa, size_t size) {
    if (!physrw_full_handoff_enabled())
        return ENOTSUP;
    return physrw_range_status(pa, size);
}

void *physrw_phystouaddr(uint64_t pa) {
    errno = physrw_access_status(pa, 1);
    if (errno != 0)
        return NULL;

    return physrw_phystouaddr_unchecked(pa);
}

void *physrw_kvtouaddr(uint64_t va) {
    uint64_t pa = kvtophys(va);
    if (!pa)
        return 0;
    return physrw_phystouaddr(pa);
}

int physrw_physreadbuf(uint64_t pa, void *output, size_t size) {
    int status = physrw_access_status(pa, size);
    if (status != 0) {
        memset(output, 0x0, size);
        return status;
    }

    asm volatile("dmb sy");
    memcpy(output, physrw_phystouaddr_unchecked(pa), size);
    return 0;
}

int physrw_physwritebuf(uint64_t pa, const void *input, size_t size) {
    int status = physrw_access_status(pa, size);
    if (status != 0)
        return status;

    memcpy(physrw_phystouaddr_unchecked(pa), input, size);
    asm volatile("dmb sy");
    return 0;
}

int physrw_physaccess_mapped(uint64_t pa, uint64_t size, kernel_map_accessor accessorBlock) {
    int status = physrw_access_status(pa, (size_t)size);
    if (status != 0)
        return status;
    accessorBlock(physrw_phystouaddr_unchecked(pa));
    return 0;
}

bool rlx_internal_scattered_read_enabled(void) {
    return physrw_full_handoff_enabled() && !gPrimitives.kreadbuf && gPrimitives.physreadbuf == physrw_physreadbuf
        && vm_real_kernel_page_size == 0x4000;
}

static uint8_t physrw_reverse8(uint8_t value) {
    value = (uint8_t)(((value & 0x55) << 1) | ((value >> 1) & 0x55));
    value = (uint8_t)(((value & 0x33) << 2) | ((value >> 2) & 0x33));
    return (uint8_t)((value << 4) | (value >> 4));
}

static void physrw_copy_exact(volatile const uint8_t *source, uint8_t *output, size_t size) {
    while (size && ((uintptr_t)source & (sizeof(uint64_t) - 1))) {
        *output++ = *source++;
        size--;
    }
    while (size >= sizeof(uint64_t)) {
        uint64_t value = *(volatile const uint64_t *)source;
        memcpy(output, &value, sizeof(value));
        source += sizeof(value);
        output += sizeof(value);
        size -= sizeof(value);
    }
    while (size) {
        *output++ = *source++;
        size--;
    }
}

static int physrw_scattered_page_read(uint64_t pa, void *output, size_t size, size_t unitSize) {
    int status = physrw_access_status(pa, size);
    if (status != 0)
        return status;

    volatile const uint8_t *source = physrw_phystouaddr_unchecked(pa);
    uint8_t *destination = output;
    asm volatile("dmb sy" ::: "memory");

    size_t pageOffset = pa & 0x3fff;
    size_t firstLine = pageOffset / unitSize;
    size_t lastLine = (pageOffset + size - 1) / unitSize;
    unsigned lineCount = (unsigned)(lastLine - firstLine + 1);
    if (lineCount > 256)
        return EINVAL;
    unsigned span = 1;
    unsigned bits = 0;
    while (span < lineCount) {
        span <<= 1;
        bits++;
    }

    // Bit-reverse units within this page to disrupt sequential loads; restore
    // output offsets and read only requested bytes at partial boundaries.
    for (unsigned ordinal = 0; ordinal < span; ordinal++) {
        unsigned line = physrw_reverse8((uint8_t)(ordinal ^ (0x55 & (span - 1)))) >> (8 - bits);
        if (line >= lineCount)
            continue;
        size_t lineStart = (firstLine + line) * unitSize;
        size_t begin = lineStart > pageOffset ? lineStart : pageOffset;
        size_t end = lineStart + unitSize < pageOffset + size ? lineStart + unitSize : pageOffset + size;
        physrw_copy_exact(source + begin - pageOffset, destination + begin - pageOffset, end - begin);
    }
    return 0;
}

static int physrw_scattered_kreadbuf(uint64_t address, void *output, size_t size, size_t unitSize) {
    if (!rlx_internal_scattered_read_enabled())
        return ENOTSUP;
    if (!output || !address || !size || address > UINT64_MAX - (size - 1))
        return EINVAL;

    memset(output, 0, size);
    size_t completed = 0;
    while (completed < size) {
        uint64_t current = address + completed;
        size_t chunk = 0x4000 - (current & 0x3fff);
        if (chunk > size - completed)
            chunk = size - completed;
        errno = 0;
        uint64_t pa = kvtophys(current);
        if (pa == 0 && errno != 0)
            return errno;
        int status = physrw_scattered_page_read(pa, (uint8_t *)output + completed, chunk, unitSize);
        if (status != 0)
            return status;
        completed += chunk;
    }
    return 0;
}

int rlx_internal_scattered_kreadbuf(uint64_t address, void *output, size_t size) {
    return physrw_scattered_kreadbuf(address, output, size, 64);
}

int rlx_internal_scattered_slot_kreadbuf(uint64_t address, void *output, size_t size) {
    if (size != 20 && size != 32 && size != 48)
        return EINVAL;
    return physrw_scattered_kreadbuf(address, output, size, 8);
}

int physrw_handoff(pid_t pid) {
    if (!physrw_full_handoff_enabled())
        return ENOTSUP;
    if (!pid)
        return -1;

    uint64_t proc = proc_find(pid);
    if (!proc)
        return -2;

    int ret = 0;
    do {
        uint64_t task = proc_task(proc);
        if (!task) {
            ret = -3;
            break;
        };

        uint64_t vmMap = kread_ptr(task + koffsetof(task, map));
        if (!vmMap) {
            ret = -4;
            break;
        };

        uint64_t pmap = kread_ptr(vmMap + koffsetof(vm_map, pmap));
        if (!pmap) {
            ret = -5;
            break;
        };

        uint64_t physBase = kconstant(physBase);

        // Map the entire kernel physical address space into the userland process, starting at PPLRW_USER_MAPPING_OFFSET
        int mapInRet = pmap_map_in(pmap,
                                   physBase - physrw_physical_address_space_prefix() + PPLRW_USER_MAPPING_OFFSET,
                                   physBase,
                                   kconstant(physSize));
        if (mapInRet != 0)
            ret = -10 + mapInRet;
    } while (0);

    proc_rele(proc);
    return ret;
}

int libjailbreak_physrw_init(bool receivedHandoff) {
    if (!physrw_full_handoff_enabled())
        return ENOTSUP;
    int status = 0;
    if (!receivedHandoff) {
        status = physrw_handoff(getpid());
        if (status != 0)
            return status;
    }
    gPrimitives.physreadbuf = physrw_physreadbuf;
    gPrimitives.physwritebuf = physrw_physwritebuf;
    gPrimitives.physaccess_mapped = physrw_physaccess_mapped;
    gPrimitives.kreadbuf = NULL;
    gPrimitives.kwritebuf = NULL;
    gPrimitives.kaccess_mapped = NULL;

    return status;
}
