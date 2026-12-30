#include "kernel_access.h"

#include <errno.h>
#include <vmapplephyrw/vmapplephyrw.h>

/* Without a granule the library makes one access of what is aligned to 4 or 8 bytes. */
static int vmapple_physreadbuf(uint64_t physaddr, void *output, size_t size) {
    return vmapplephyrw_physread(physaddr, output, size, 0);
}

static int vmapple_physwritebuf(uint64_t physaddr, const void *input, size_t size) {
    return vmapplephyrw_physwrite(physaddr, input, size, 0);
}

int kernel_access_open_vmapple(struct kernel_access_source *source) {
    if (!source)
        return EINVAL;

    vmapplephyrw_info_t info;
    int status = vmapplephyrw_get_info(&info);
    if (status != 0)
        return status;
    if (!info.kc_base || !info.ttbr1_el1)
        return ENOTSUP;

    /*
     * The base is that of the kernelcache, as staticBase is. info.kernel_base is the kernel
     * inside of it: also a Mach-O header, but it gives the wrong slide.
     */
    *source = (struct kernel_access_source){
        .kernelBase = info.kc_base,
        .kernelTTEP = info.ttbr1_el1,
        .kernelSlide = info.kernel_slide,
        .physreadbuf = vmapple_physreadbuf,
        .physwritebuf = vmapple_physwritebuf,
    };
    return 0;
}
