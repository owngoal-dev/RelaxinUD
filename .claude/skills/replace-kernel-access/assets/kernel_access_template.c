#include "kernel_access.h"

#include <errno.h>
#include <string.h>

/*
 * Template of a kernel access source. Replace "example", and fill in the three functions below.
 * As it is, it reports that there is no access.
 */

struct example_info {
    uint64_t kernelcacheBase; /* the outer Mach-O header, slide included */
    uint64_t ttbr1;           /* the guest's own, not a shadow table of the hypervisor */
    uint64_t slide;           /* 0 if not known */
};

/* TODO: ENOTSUP, without a crash, where this virtual machine or its access is not there. */
static int example_get_info(struct example_info *info) {
    (void)info;
    return ENOTSUP;
}

/* TODO: a single access of 1, 2, 4 or 8 bytes, to which physaddr is aligned. EFAULT if nothing is there. */
static int example_load(uint64_t physaddr, uint32_t width, uint64_t *value) {
    (void)physaddr, (void)width, (void)value;
    return ENOTSUP;
}

static int example_store(uint64_t physaddr, uint32_t width, uint64_t value) {
    (void)physaddr, (void)width, (void)value;
    return ENOTSUP;
}

/* The widest single access that fits. The kernel can be using that memory. */
static uint32_t example_width(uint64_t physaddr, size_t size) {
    uint32_t width = sizeof(uint64_t);
    while (width > size || (physaddr & (width - 1)) != 0)
        width /= 2;
    return width;
}

static int example_physreadbuf(uint64_t physaddr, void *output, size_t size) {
    if ((size && !output) || size > UINT64_MAX - physaddr)
        return EINVAL;
    uint8_t *cursor = output;
    while (size) {
        uint32_t width = example_width(physaddr, size);
        uint64_t value = 0;
        int status = example_load(physaddr, width, &value);
        if (status != 0)
            return status;
        memcpy(cursor, &value, width);
        physaddr += width;
        cursor += width;
        size -= width;
    }
    return 0;
}

static int example_physwritebuf(uint64_t physaddr, const void *input, size_t size) {
    if ((size && !input) || size > UINT64_MAX - physaddr)
        return EINVAL;
    const uint8_t *cursor = input;
    while (size) {
        uint32_t width = example_width(physaddr, size);
        uint64_t value = 0;
        memcpy(&value, cursor, width);
        int status = example_store(physaddr, width, value);
        if (status != 0)
            return status;
        physaddr += width;
        cursor += width;
        size -= width;
    }
    return 0;
}

int kernel_access_open_example(struct kernel_access_source *source) {
    if (!source)
        return EINVAL;

    struct example_info info = {0};
    int status = example_get_info(&info);
    if (status != 0)
        return status;
    if (!info.kernelcacheBase || !info.ttbr1)
        return ENOTSUP; /* also release here what example_get_info opened */

    *source = (struct kernel_access_source){
        .kernelBase = info.kernelcacheBase,
        .kernelTTEP = info.ttbr1,
        .kernelSlide = info.slide,
        .physreadbuf = example_physreadbuf,
        .physwritebuf = example_physwritebuf,
        .close = NULL, /* TODO: release a connection, if there is one */
    };
    return 0;
}
