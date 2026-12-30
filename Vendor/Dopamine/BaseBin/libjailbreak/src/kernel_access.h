#ifndef KERNEL_ACCESS_H
#define KERNEL_ACCESS_H

#include <stddef.h>
#include <stdint.h>

/*
 * Where access to the kernel comes from: something that reads and writes physical memory
 * and knows where the kernel is. The kernel's page tables turn that into everything else.
 */
struct kernel_access_source {
    uint64_t kernelBase; /* the Mach-O header of the running kernel, slide included */
    uint64_t kernelTTEP; /* the kernel's root page table: TTBR1_EL1, or its physical address */

    /*
     * Both return 0 or an errno, also where no memory is. An aligned access of 4 or 8 bytes
     * must be a single one, because the kernel can be using that memory.
     */
    int (*physreadbuf)(uint64_t physaddr, void *output, size_t size);
    int (*physwritebuf)(uint64_t physaddr, const void *input, size_t size);

    void (*close)(void); /* may be NULL */
};

/* The access that an Apple virtual machine gives its guest. ENOTSUP if there is none. */
int kernel_access_open_vmapple(struct kernel_access_source *source);

/*
 * Fills gPrimitives from a source and checks that the kernel can be read through it.
 * kernelConstant.ARM_TT_L1_INDEX_MASK has to be set. The source belongs to this module
 * from here on: it is closed by kernel_access_deinit, or at once if this fails.
 */
int kernel_access_init(const struct kernel_access_source *source);
void kernel_access_deinit(void);

#endif
