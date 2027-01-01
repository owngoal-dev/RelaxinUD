//
// Terminus virtual-KRW bridge.
//
// This file contains no Terminus implementation. It loads a separately built
// TerminusKRW.framework at runtime so the GPL-3.0 provider is not copied into
// Relaxin's MIT-licensed source tree. The framework must export the public
// krw_* API and be embedded in the host app's Frameworks directory.
//

#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <errno.h>
#import <string.h>

#include "kernel_access.h"

typedef struct {
    uint64_t kernelSlide;
    uint64_t kernelBase;
} RLXTerminusInfo;

typedef int (*RLXTerminusInit)(id logger);
typedef int (*RLXTerminusRead)(uint64_t address, void *output, size_t size);
typedef int (*RLXTerminusWrite64)(uint64_t address, uint64_t value);
typedef RLXTerminusInfo (*RLXTerminusGetInfo)(void);
typedef int (*RLXTerminusDeinit)(void);

static void *gTerminusHandle;
static RLXTerminusRead gTerminusRead;
static RLXTerminusWrite64 gTerminusWrite64;
static RLXTerminusDeinit gTerminusDeinit;

static int rlx_terminus_read(uint64_t address, void *output, size_t size) {
    if (size == 0)
        return 0;
    if (!output || !gTerminusRead)
        return EINVAL;
    int status = gTerminusRead(address, output, size);
    return status == 0 ? 0 : EIO;
}

/*
 * Terminus' public API exposes only a verified, aligned 64-bit write.
 * Do not emulate smaller or unaligned writes with read/modify/write: that
 * would race kernel users and could overwrite adjacent fields.
 */
static int rlx_terminus_write(uint64_t address, const void *input, size_t size) {
    if (size == 0)
        return 0;
    if (!input || !gTerminusWrite64)
        return EINVAL;
    if ((address & 7) != 0 || size != sizeof(uint64_t))
        return ENOTSUP;

    uint64_t value = 0;
    memcpy(&value, input, sizeof(value));
    int status = gTerminusWrite64(address, value);
    return status == 0 ? 0 : EIO;
}

static void rlx_terminus_close(void) {
    if (gTerminusDeinit)
        (void)gTerminusDeinit();
    gTerminusRead = NULL;
    gTerminusWrite64 = NULL;
    gTerminusDeinit = NULL;
    if (gTerminusHandle) {
        dlclose(gTerminusHandle);
        gTerminusHandle = NULL;
    }
}

static void *rlx_terminus_symbol(void *handle, const char *name) {
    return handle ? dlsym(handle, name) : NULL;
}

int kernel_access_open_terminus(struct kernel_access_source *source) {
    if (!source)
        return EINVAL;
    memset(source, 0, sizeof(*source));

    NSURL *frameworkURL = [NSBundle.mainBundle.privateFrameworksURL
        URLByAppendingPathComponent:@"TerminusKRW.framework/TerminusKRW"];
    if (!frameworkURL)
        return ENOTSUP;

    void *handle = dlopen(frameworkURL.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL);
    if (!handle)
        return ENOTSUP;

    RLXTerminusInit init = (RLXTerminusInit)rlx_terminus_symbol(handle, "krw_init");
    RLXTerminusRead read = (RLXTerminusRead)rlx_terminus_symbol(handle, "krw_kreadbuf");
    RLXTerminusWrite64 write64 = (RLXTerminusWrite64)rlx_terminus_symbol(handle, "krw_kwrite64");
    RLXTerminusGetInfo getInfo = (RLXTerminusGetInfo)rlx_terminus_symbol(handle, "krw_info");
    RLXTerminusDeinit deinit = (RLXTerminusDeinit)rlx_terminus_symbol(handle, "krw_deinit");
    if (!init || !read || !write64 || !getInfo || !deinit) {
        dlclose(handle);
        return ENOTSUP;
    }

    int status = init(nil);
    if (status != 0) {
        dlclose(handle);
        return EIO;
    }

    RLXTerminusInfo info = getInfo();
    if (!info.kernelBase || !info.kernelSlide ||
        (info.kernelBase & 0x3fff) != 0) {
        (void)deinit();
        dlclose(handle);
        return EPROTO;
    }

    gTerminusHandle = handle;
    gTerminusRead = read;
    gTerminusWrite64 = write64;
    gTerminusDeinit = deinit;

    source->kernelBase = info.kernelBase;
    source->kernelSlide = info.kernelSlide;
    source->kernelTTEP = 0; /* Terminus does not publish TTBR1_EL1. */
    source->kreadbuf = rlx_terminus_read;
    source->kwritebuf = rlx_terminus_write;
    source->virtualOnly = true;
    source->close = rlx_terminus_close;
    return 0;
}
