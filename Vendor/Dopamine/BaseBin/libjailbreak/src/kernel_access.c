#include "kernel_access.h"
#include "info_internal.h"
#include "primitives.h"
#include "translation.h"

#include <errno.h>
#include <mach-o/loader.h>
#include <string.h>

#define TTBR_TABLE_MASK 0x0000FFFFFFFFFFFEULL

static bool gOpen;
static void (*gClose)(void);

static uint64_t source_kvtophys(uint64_t va) {
    return vtophys(kconstant(cpuTTEP), va);
}

static uint64_t source_virtual_kvtophys(uint64_t va) {
    return kvtophys(va);
}

static int source_protected_kwrite32(uint64_t kaddr, uint32_t value) {
    if (kaddr & (sizeof(value) - 1))
        return EINVAL;
    return kwritebuf_protected(kaddr, &value, sizeof(value));
}

int kernel_access_init(const struct kernel_access_source *source, xpc_object_t found, const char **fieldOut) {
    if (fieldOut)
        *fieldOut = NULL;
    if (!source)
        return EINVAL;
    if (gOpen) {
        if (source->close)
            source->close();
        return EBUSY;
    }

    gOpen = true;
    gClose = source->close;
    int status = EINVAL;

    if (source->virtualOnly) {
        if (source->kernelBase && source->kreadbuf && source->kwritebuf)
            status = jbinfo_begin(found, source->kernelBase, 0, fieldOut);
        if (status == 0 && source->kernelSlide && source->kernelSlide != kconstant(slide)) {
            if (fieldOut)
                *fieldOut = jbinfo_name(kernelConstant.slide);
            status = EPROTO;
        }
        if (status == 0 && !translation_init_levels())
            status = ENOTSUP;
        if (status == 0) {
            gPrimitives.kreadbuf = source->kreadbuf;
            gPrimitives.kwritebuf = source->kwritebuf;
            gPrimitives.vtophys = vtophys;
            gPrimitives.kvtophys = source_virtual_kvtophys;
            /* No physical or protected-write capability is implied here. */
            gPrimitives.protectedKwrite32 = NULL;

            uint32_t magic = 0;
            status = kreadbuf(source->kernelBase, &magic, sizeof(magic));
            if (status == 0 && magic != MH_MAGIC_64)
                status = EPROTO;
        }
    } else {
        uint64_t kernelTTEP = source->kernelTTEP & TTBR_TABLE_MASK;
        if (source->kernelBase && kernelTTEP && source->physreadbuf && source->physwritebuf)
            status = jbinfo_begin(found, source->kernelBase, kernelTTEP, fieldOut);
        if (status == 0 && source->kernelSlide && source->kernelSlide != kconstant(slide)) {
            if (fieldOut)
                *fieldOut = jbinfo_name(kernelConstant.slide);
            status = EPROTO;
        }
        if (status == 0 && !translation_init_levels())
            status = ENOTSUP;
        if (status == 0) {
            gPrimitives.physreadbuf = source->physreadbuf;
            gPrimitives.physwritebuf = source->physwritebuf;
            gPrimitives.vtophys = vtophys;
            gPrimitives.kvtophys = source_kvtophys;
            gPrimitives.kreadbuf = kreadbuf_protected;
            gPrimitives.kwritebuf = kwritebuf_protected;
            gPrimitives.protectedKwrite32 = source_protected_kwrite32;

            uint32_t magic = 0;
            status = kreadbuf(source->kernelBase, &magic, sizeof(magic));
            if (status == 0 && magic != MH_MAGIC_64)
                status = EPROTO;
        }
    }

    if (status != 0)
        kernel_access_deinit();
    return status;
}

void kernel_access_deinit(void) {
    void (*closeSource)(void) = gClose;
    if (gPrimitives.kvtophys == source_kvtophys ||
        gPrimitives.kvtophys == source_virtual_kvtophys)
        memset(&gPrimitives, 0, sizeof(gPrimitives));
    gOpen = false;
    gClose = NULL;
    if (closeSource)
        closeSource();
}
