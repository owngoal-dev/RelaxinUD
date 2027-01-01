#ifndef KERNEL_ACCESS_H
#define KERNEL_ACCESS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <xpc/xpc.h>

/*
 * A source can provide either physical memory access plus TTBR1, or direct
 * kernel-virtual access. The latter must not be represented as physical RW.
 */
struct kernel_access_source {
    uint64_t kernelBase; /* runtime Mach-O header */
    uint64_t kernelTTEP; /* TTBR1_EL1 / physical root; zero for virtual-only */
    uint64_t kernelSlide;

    int (*physreadbuf)(uint64_t physaddr, void *output, size_t size);
    int (*physwritebuf)(uint64_t physaddr, const void *input, size_t size);

    /* Optional direct kernel-virtual callbacks. */
    int (*kreadbuf)(uint64_t kaddr, void *output, size_t size);
    int (*kwritebuf)(uint64_t kaddr, const void *input, size_t size);
    bool virtualOnly;

    void (*close)(void);
};

int kernel_access_open_vmapple(struct kernel_access_source *source);
int kernel_access_open_terminus(struct kernel_access_source *source);

int kernel_access_init(const struct kernel_access_source *source, xpc_object_t found, const char **fieldOut);
void kernel_access_deinit(void);

#endif
