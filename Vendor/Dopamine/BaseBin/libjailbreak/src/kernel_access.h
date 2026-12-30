#ifndef KERNEL_ACCESS_H
#define KERNEL_ACCESS_H

#include <stddef.h>
#include <stdint.h>
#include <xpc/xpc.h>

/*
 * Where access to the kernel comes from: something that reads and writes physical memory
 * and knows where the kernel is. The kernel's page tables turn that into everything else.
 *
 * This is all that the code behind an access hands over. It does not touch gSystemInfo or
 * gPrimitives, and nothing else needs to know how it works. What the kernelcache tells is
 * not part of it: that goes to jbinfo_build by name.
 */
struct kernel_access_source {
    uint64_t kernelBase; /* the Mach-O header of the running kernel, slide included */
    uint64_t kernelTTEP; /* the kernel's root page table: TTBR1_EL1, or its physical address */
    uint64_t kernelSlide; /* only to check kernelBase and the kernelcache, 0 if not known */

    /*
     * Both return 0 or an errno, also where no memory is. An aligned access of 4 or 8 bytes
     * must be a single one, because the kernel can be using that memory.
     */
    int (*physreadbuf)(uint64_t physaddr, void *output, size_t size);
    int (*physwritebuf)(uint64_t physaddr, const void *input, size_t size);

    void (*close)(void); /* may be NULL */
};

/*
 * The access that an Apple virtual machine gives its guest. ENOTSUP if there is none, or if the
 * virtual machine does not say where the kernel is. source is only set if this returns 0.
 */
int kernel_access_open_vmapple(struct kernel_access_source *source);

/*
 * Makes the kernel readable and writable: fills gPrimitives and checks that the kernel is where
 * the source says. jbinfo_build comes next and fills gSystemInfo.
 *
 * found is what jbinfo_build gets, or a first part of it. An analysis of the kernelcache alone
 * is enough here, so that the images of SPTM and TXM can be read from memory for the rest.
 *
 * Nothing is written to the kernel. EPROTO for kernelConstant.slide means that found is about
 * another kernel than the one that runs.
 *
 * Returns 0 or an errno, with the field at fault in fieldOut as jbinfo_build does. The source
 * belongs to this module from here on: it is closed by kernel_access_deinit, or at once if this
 * fails.
 */
int kernel_access_init(const struct kernel_access_source *source, xpc_object_t found, const char **fieldOut);
void kernel_access_deinit(void);

#endif
