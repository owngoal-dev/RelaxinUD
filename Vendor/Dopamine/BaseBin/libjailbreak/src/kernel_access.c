#include "kernel_access.h"
#include "info.h"
#include "primitives.h"
#include "translation.h"

#include <errno.h>
#include <mach-o/loader.h>
#include <string.h>

/* TTBR1_EL1 without the ASID at the top and the CnP bit at the bottom. */
#define TTBR_TABLE_MASK 0x0000FFFFFFFFFFFEULL

static struct kernel_access_source gSource;

static uint64_t source_kvtophys(uint64_t va) {
    return vtophys(gSource.kernelTTEP, va);
}

static int source_protected_kwrite32(uint64_t kaddr, uint32_t value) {
    if (kaddr & (sizeof(value) - 1))
        return EINVAL;
    return kwritebuf_protected(kaddr, &value, sizeof(value));
}

int kernel_access_init(const struct kernel_access_source *source) {
    if (!source)
        return EINVAL;
    if (gSource.physreadbuf) {
        if (source->close)
            source->close();
        return EBUSY;
    }

    gSource = *source;
    gSource.kernelTTEP &= TTBR_TABLE_MASK;
    int status = 0;
    if (!gSource.kernelBase || !gSource.kernelTTEP || !gSource.physreadbuf || !gSource.physwritebuf) {
        status = EINVAL;
    } else if (!kconstant(ARM_TT_L1_INDEX_MASK) || !translation_init_levels()) {
        status = ENOTSUP;
    }

    if (status == 0) {
        gPrimitives.physreadbuf = gSource.physreadbuf;
        gPrimitives.physwritebuf = gSource.physwritebuf;
        gPrimitives.vtophys = vtophys;
        gPrimitives.kvtophys = source_kvtophys;
        gPrimitives.kreadbuf = kreadbuf_protected;
        gPrimitives.kwritebuf = kwritebuf_protected;
        gPrimitives.protectedKwrite32 = source_protected_kwrite32;

        uint32_t magic = 0;
        status = kreadbuf(gSource.kernelBase, &magic, sizeof(magic));
        if (status == 0 && magic != MH_MAGIC_64)
            status = EPROTO;
    }
    if (status != 0)
        kernel_access_deinit();
    return status;
}

void kernel_access_deinit(void) {
    void (*closeSource)(void) = gSource.close;
    if (gPrimitives.kvtophys == source_kvtophys)
        memset(&gPrimitives, 0, sizeof(gPrimitives));
    memset(&gSource, 0, sizeof(gSource));
    if (closeSource)
        closeSource();
}
