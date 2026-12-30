#import "info.h"
#import "kernel.h"
#import "log.h"
#import "primitives.h"
#import "translation.h"
#import "util.h"

#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurfaceRef.h>
#include <errno.h>
#include <limits.h>
#import <mach-o/dyld.h>

static bool iosurface_kernel_pointer_is_valid(uint64_t pointer) {
    return pointer && SIGN(pointer) && UNSIGN_PTR(pointer) >= 0xffff000000000000ULL;
}

static bool iosurface_read_pointer_field(uint64_t object,
                                         uint32_t objectSize,
                                         uint32_t fieldOffset,
                                         uint64_t *pointerOut) {
    if (!iosurface_kernel_pointer_is_valid(object) || !pointerOut || fieldOffset > objectSize
        || objectSize - fieldOffset < sizeof(uint64_t)) {
        return false;
    }

    size_t readSize = max(gPrimitives.krwMinSafeReadSize, sizeof(uint64_t));
    if (readSize > objectSize) {
        return false;
    }

    uint32_t readOffset = fieldOffset;
    size_t valueOffset = 0;
    if (readSize > sizeof(uint64_t)) {
        readOffset = objectSize - (uint32_t)readSize;
        if (fieldOffset < readOffset || fieldOffset + sizeof(uint64_t) > readOffset + readSize) {
            return false;
        }
        valueOffset = fieldOffset - readOffset;
    }

    uint8_t *buffer = calloc(1, readSize);
    if (!buffer) {
        return false;
    }
    int status = kreadbuf(object + readOffset, buffer, readSize);
    uint64_t rawPointer = 0;
    if (status == 0) {
        memcpy(&rawPointer, buffer + valueOffset, sizeof(rawPointer));
    }
    free(buffer);
    if (status != 0) {
        return false;
    }

    *pointerOut = UNSIGN_PTR(rawPointer);
    return true;
}

uint64_t IOSurfaceRootUserClient_get_surfaceClientById(uint64_t rootUserClient, uint32_t surfaceId) {
    uint64_t surfaceClientsArray = kread_ptr(rootUserClient + 0x118);
    return kread_ptr(surfaceClientsArray + (sizeof(uint64_t) * surfaceId));
}

uint64_t IOSurfaceClient_get_surface(uint64_t surfaceClient) {
    return kread_ptr(surfaceClient + 0x40);
}

uint64_t IOSurfaceSendRight_get_surface(uint64_t surfaceSendRight) {
    uint64_t surface = 0;
    return iosurface_read_pointer_field(surfaceSendRight, 0x30, 0x18, &surface) ? surface : 0;
}

uint64_t IOSurface_get_ranges(uint64_t surface) {
    if (!iosurface_kernel_pointer_is_valid(surface) || !koffsetof(IOSurface, ranges)) {
        return 0;
    }
    uint64_t ranges = 0;
    return kreadbuf(surface + koffsetof(IOSurface, ranges), &ranges, sizeof(ranges)) == 0 ? UNSIGN_PTR(ranges) : 0;
}

int IOSurface_set_ranges(uint64_t surface, uint64_t ranges) {
    if (!iosurface_kernel_pointer_is_valid(surface) || !koffsetof(IOSurface, ranges)) {
        return EINVAL;
    }
    return kwrite64(surface + koffsetof(IOSurface, ranges), ranges);
}

uint64_t IOSurface_get_memoryDescriptor(uint64_t surface) {
    if (!iosurface_kernel_pointer_is_valid(surface) || !koffsetof(IOSurface, memoryDescriptor)) {
        return 0;
    }
    uint64_t descriptor = 0;
    return kreadbuf(surface + koffsetof(IOSurface, memoryDescriptor), &descriptor, sizeof(descriptor)) == 0
        ? UNSIGN_PTR(descriptor)
        : 0;
}

uint64_t IOMemoryDescriptor_get_ranges(uint64_t memoryDescriptor) {
    if (!iosurface_kernel_pointer_is_valid(memoryDescriptor)) {
        return 0;
    }
    return kread_ptr(memoryDescriptor + 0x60);
}

int IOMemoryDescriptor_set_ranges(uint64_t memoryDescriptor, uint64_t ranges) {
    return kwrite64(memoryDescriptor + 0x60, ranges);
}

uint64_t IOMemoryDescriptor_get_size(uint64_t memoryDescriptor) {
    return kread64(memoryDescriptor + 0x50);
}

void IOMemoryDescriptor_set_size(uint64_t memoryDescriptor, uint64_t size) {
    kwrite64(memoryDescriptor + 0x50, size);
}

void IOMemoryDescriptor_set_wired(uint64_t memoryDescriptor, bool wired) {
    kwrite8(memoryDescriptor + 0x88, wired);
}

uint32_t IOMemoryDescriptor_get_flags(uint64_t memoryDescriptor) {
    return kread32(memoryDescriptor + 0x20);
}

void IOMemoryDescriptor_set_flags(uint64_t memoryDescriptor, uint32_t flags) {
    kwrite8(memoryDescriptor + 0x20, flags);
}

void IOMemoryDescriptor_set_memRef(uint64_t memoryDescriptor, uint64_t memRef) {
    kwrite64(memoryDescriptor + 0x28, memRef);
}

uint32_t IOSurface_get_rangeCount(uint64_t surface) {
    if (!iosurface_kernel_pointer_is_valid(surface) || !koffsetof(IOSurface, rangeCount)) {
        return 0;
    }
    uint32_t rangeCount = 0;
    return kreadbuf(surface + koffsetof(IOSurface, rangeCount), &rangeCount, sizeof(rangeCount)) == 0 ? rangeCount : 0;
}

int IOSurface_set_rangeCount(uint64_t surface, uint32_t rangeCount) {
    if (!iosurface_kernel_pointer_is_valid(surface) || !koffsetof(IOSurface, rangeCount)) {
        return EINVAL;
    }
    return kwrite32(surface + koffsetof(IOSurface, rangeCount), rangeCount);
}

static uint64_t iosurface_port_get_send_right(mach_port_t surfaceMachPort) {
    uint64_t sendRight = task_get_ipc_port_kobject(task_self(), surfaceMachPort);
    uint32_t objectOffset = koffsetof(IOMachPort, object);
    if (!sendRight || !objectOffset) {
        return sendRight;
    }

    uint64_t object = 0;
    return iosurface_read_pointer_field(sendRight, objectOffset + sizeof(uint64_t), objectOffset, &object) ? object : 0;
}

static mach_port_t iosurface_map_get_surface_port(uint64_t magic, uint32_t cacheMode) {
    NSDictionary *properties = cacheMode ? @{
        (__bridge NSString *)kIOSurfaceWidth : @120,
        (__bridge NSString *)kIOSurfaceHeight : @120,
        (__bridge NSString *)kIOSurfaceBytesPerElement : @4,
        (__bridge NSString *)kIOSurfaceCacheMode : @(cacheMode),
    }
                                         : @{
                                               (__bridge NSString *)kIOSurfaceWidth : @120,
                                               (__bridge NSString *)kIOSurfaceHeight : @120,
                                               (__bridge NSString *)kIOSurfaceBytesPerElement : @4,
                                           };
    IOSurfaceRef surfaceRef = IOSurfaceCreate((__bridge CFDictionaryRef)properties);
    if (!surfaceRef) {
        return MACH_PORT_NULL;
    }
    mach_port_t port = IOSurfaceCreateMachPort(surfaceRef);
    void *baseAddress = IOSurfaceGetBaseAddress(surfaceRef);
    if (baseAddress) {
        *((uint64_t *)baseAddress) = magic;
    }
    IOSurfaceDecrementUseCount(surfaceRef);
    CFRelease(surfaceRef);
    return port;
}

struct IOSurface_toCleanup {
    uint64_t descriptor;
    uint64_t origRanges;
    uint64_t *fakeRangesUA;
};

struct IOSurface_toCleanup *cleanups = NULL;
unsigned cleanupsCount = 0;

int IOSurface_map_withCacheMode(uint64_t pa, uint64_t size, void **uaddr, uint32_t cacheMode) {
    if (!uaddr || !size) {
        return EINVAL;
    }
    *uaddr = NULL;

    mach_port_t surfaceMachPort = iosurface_map_get_surface_port(1337, cacheMode);
    if (surfaceMachPort == MACH_PORT_NULL) {
        return ENOTSUP;
    }

    uint64_t surfaceSendRight = iosurface_port_get_send_right(surfaceMachPort);
    uint64_t surface = IOSurfaceSendRight_get_surface(surfaceSendRight);
    uint64_t desc = IOSurface_get_memoryDescriptor(surface);
    uint64_t ranges = IOMemoryDescriptor_get_ranges(desc);
    if (!iosurface_kernel_pointer_is_valid(surfaceSendRight) || !iosurface_kernel_pointer_is_valid(surface)
        || !iosurface_kernel_pointer_is_valid(desc) || !iosurface_kernel_pointer_is_valid(ranges)) {
        mach_port_deallocate(mach_task_self(), surfaceMachPort);
        return EIO;
    }

    if (gPrimitives.krwMinSafeReadSize > 0x10) {
        // If the primitive we have cannot read <=0x10 bytes at a time, we need to create our own struct
        // And later clean it up when we have a better primitive in IOSurface_map_cleanup
        uint64_t *fakeRanges = malloc(2 * sizeof(uint64_t));
        fakeRanges[0] = pa;
        fakeRanges[1] = size;

        IOMemoryDescriptor_set_ranges(desc, phystokv(vtophys(ttep_self(), (uint64_t)fakeRanges)));
        cleanups = realloc(cleanups, ++cleanupsCount * sizeof(struct IOSurface_toCleanup));
        cleanups[cleanupsCount - 1].descriptor = desc;
        cleanups[cleanupsCount - 1].origRanges = ranges;
        cleanups[cleanupsCount - 1].fakeRangesUA = fakeRanges;
    } else {
        kwrite64(ranges, pa);
        kwrite64(ranges + 8, size);
    }

    IOMemoryDescriptor_set_size(desc, size);

    kwrite64(desc + 0x70, 0);
    kwrite64(desc + 0x18, 0);
    kwrite64(desc + 0x90, 0);

    IOMemoryDescriptor_set_wired(desc, true);

    uint32_t flags = IOMemoryDescriptor_get_flags(desc);
    IOMemoryDescriptor_set_flags(desc, (flags & ~0x410) | 0x20);

    IOMemoryDescriptor_set_memRef(desc, 0);

    IOSurfaceRef mappedSurfaceRef = IOSurfaceLookupFromMachPort(surfaceMachPort);
    *uaddr = IOSurfaceGetBaseAddress(mappedSurfaceRef);

    /*********************** RootHide specific **************************************/
    vm_prot_t cur_prot, max_prot;
    vm_address_t remappedAddress = (vm_address_t)*uaddr;
    kern_return_t kr = vm_remap(mach_task_self(),
                                &remappedAddress,
                                size,
                                0,
                                VM_FLAGS_ANYWHERE,
                                mach_task_self(),
                                (vm_address_t)*uaddr,
                                FALSE,
                                &cur_prot,
                                &max_prot,
                                VM_INHERIT_NONE);
    assert(kr == KERN_SUCCESS);
    *uaddr = (void *)remappedAddress;
    /*********************************************************************************/

    return 0;
}

int IOSurface_map(uint64_t pa, uint64_t size, void **uaddr) {
    return IOSurface_map_withCacheMode(pa, size, uaddr, 0);
}

void IOSurface_map_cleanup(void) {
    if (cleanupsCount == 0)
        return;

    for (unsigned i = 0; i < cleanupsCount; i++) {
        uint64_t desc = cleanups[i].descriptor;
        uint64_t origRanges = cleanups[i].origRanges;
        uint64_t *fakeRangesUA = cleanups[i].fakeRangesUA;

        IOMemoryDescriptor_set_ranges(desc, origRanges);
        free(fakeRangesUA);
    }

    free(cleanups);
    cleanups = NULL;
    cleanupsCount = 0;
}

#define IOSURFACE_KALLOC_GRANULE 0x10ULL
#define IOSURFACE_KALLOC_LIMIT 0x10000ULL
#define IOSURFACE_KALLOC_ATTEMPTS 8
#define IOSURFACE_DUMMY_PAGE_SIZE 0x4000ULL

static mach_port_t iosurface_kalloc_create_surface_port(uint64_t rangesSize) {
    static dispatch_once_t dummyPageOnce;
    static vm_address_t dummyPage;
    static kern_return_t dummyPageStatus = KERN_FAILURE;
    dispatch_once(&dummyPageOnce, ^{
        dummyPageStatus = vm_allocate(mach_task_self(), &dummyPage, IOSURFACE_DUMMY_PAGE_SIZE, VM_FLAGS_ANYWHERE);
    });
    if (dummyPageStatus != KERN_SUCCESS || !dummyPage) {
        return MACH_PORT_NULL;
    }

    uint64_t *userspaceRanges = malloc((size_t)rangesSize);
    if (!userspaceRanges) {
        return MACH_PORT_NULL;
    }
    for (size_t index = 0; index < rangesSize / sizeof(uint64_t); index += 2) {
        userspaceRanges[index] = dummyPage;
        userspaceRanges[index + 1] = IOSURFACE_DUMMY_PAGE_SIZE;
    }

    CFDataRef rangesData = CFDataCreate(kCFAllocatorDefault, (const UInt8 *)userspaceRanges, (CFIndex)rangesSize);
    free(userspaceRanges);
    if (!rangesData) {
        return MACH_PORT_NULL;
    }

    int64_t dummyPageSize = IOSURFACE_DUMMY_PAGE_SIZE;
    CFNumberRef allocationSize = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &dummyPageSize);
    CFMutableDictionaryRef properties = CFDictionaryCreateMutable(kCFAllocatorDefault,
                                                                  2,
                                                                  &kCFTypeDictionaryKeyCallBacks,
                                                                  &kCFTypeDictionaryValueCallBacks);
    if (!allocationSize || !properties) {
        if (allocationSize) {
            CFRelease(allocationSize);
        }
        if (properties) {
            CFRelease(properties);
        }
        CFRelease(rangesData);
        return MACH_PORT_NULL;
    }
    CFDictionarySetValue(properties, CFSTR("IOSurfaceAllocSize"), allocationSize);
    CFDictionarySetValue(properties, CFSTR("IOSurfaceAddressRanges"), rangesData);

    IOSurfaceRef surfaceRef = IOSurfaceCreate(properties);
    mach_port_t port = MACH_PORT_NULL;
    if (surfaceRef) {
        port = IOSurfaceCreateMachPort(surfaceRef);
        IOSurfaceDecrementUseCount(surfaceRef);
        CFRelease(surfaceRef);
    }

    CFRelease(properties);
    CFRelease(allocationSize);
    CFRelease(rangesData);
    return port;
}

static int iosurface_kalloc_allocate(uint64_t *addressOut, uint64_t size, bool global) {
    if (!addressOut || !size || size > IOSURFACE_KALLOC_LIMIT) {
        return EINVAL;
    }
    *addressOut = 0;

    uint64_t rangesSize = (size + IOSURFACE_KALLOC_GRANULE - 1) & ~(IOSURFACE_KALLOC_GRANULE - 1);
    for (unsigned attempt = 0; attempt < IOSURFACE_KALLOC_ATTEMPTS; attempt++) {
        mach_port_t surfacePort = iosurface_kalloc_create_surface_port(rangesSize);
        if (surfacePort == MACH_PORT_NULL) {
            return ENOMEM;
        }

        uint64_t sendRight = iosurface_port_get_send_right(surfacePort);
        uint64_t surface = IOSurfaceSendRight_get_surface(sendRight);
        uint64_t ranges = IOSurface_get_ranges(surface);
        uint32_t rangeCount = IOSurface_get_rangeCount(surface);
        uint64_t capacity = (uint64_t)rangeCount * IOSURFACE_KALLOC_GRANULE;
        bool candidateValid = iosurface_kernel_pointer_is_valid(sendRight) && iosurface_kernel_pointer_is_valid(surface)
            && iosurface_kernel_pointer_is_valid(ranges)
            && rangeCount <= IOSURFACE_KALLOC_LIMIT / IOSURFACE_KALLOC_GRANULE && capacity >= rangesSize
            && ranges <= UINT64_MAX - (rangesSize - 1) && kvtophys(ranges) != 0
            && kvtophys(ranges + rangesSize - 1) != 0;
        if (!candidateValid) {
            mach_port_deallocate(mach_task_self(), surfacePort);
            continue;
        }

        if (global) {
            uint32_t zeroCount = 0;
            uint64_t zeroRanges = 0;
            int status = kwritebuf_protected(surface + koffsetof(IOSurface, rangeCount), &zeroCount, sizeof(zeroCount));
            if (status == 0) {
                status = kwritebuf_protected(surface + koffsetof(IOSurface, ranges), &zeroRanges, sizeof(zeroRanges));
            }
            if (status != 0) {
                JBLogError("IOSurface kalloc failed phase=detach status=%d size=0x%llx", status, size);
                return status;
            }
        }
        /*
         * Retain the successful send right as Dopamine does. Local allocation
         * lifetime depends on it; global allocation is detached first so the
         * kernel buffer survives the eventual port teardown.
         */
        *addressOut = ranges;
        return 0;
    }

    JBLogError("IOSurface kalloc failed phase=resolve attempts=%u size=0x%llx", IOSURFACE_KALLOC_ATTEMPTS, size);
    return EIO;
}

uint64_t IOSurface_kalloc(uint64_t size, bool global) {
    uint64_t address = 0;
    return iosurface_kalloc_allocate(&address, size, global) == 0 ? address : 0;
}

int IOSurface_kalloc_global(uint64_t *addressOut, uint64_t size) {
    return iosurface_kalloc_allocate(addressOut, size, true);
}

int IOSurface_kalloc_local(uint64_t *addressOut, uint64_t size) {
    return iosurface_kalloc_allocate(addressOut, size, false);
}

static bool iosurface_kalloc_offsets_are_valid(void) {
    uint32_t ranges = koffsetof(IOSurface, ranges);
    uint32_t rangeCount = koffsetof(IOSurface, rangeCount);
    uint32_t portObject = koffsetof(IOMachPort, object);
    /* iOS 17.4+ separates these fields; kalloc consumes them independently. */
    return ranges && ranges < 0x2000 && ranges % sizeof(uint64_t) == 0 && rangeCount && rangeCount < 0x2000
        && rangeCount % sizeof(uint32_t) == 0
        && (!portObject || (portObject < 0x200 && portObject % sizeof(uint64_t) == 0));
}

static void libjailbreak_iosurface_primitives_install(bool includeMapping) {
    IOSurfaceRef surfaceRef = IOSurfaceCreate((__bridge CFDictionaryRef) @{
        (__bridge NSString *)kIOSurfaceWidth : @120,
        (__bridge NSString *)kIOSurfaceHeight : @120,
        (__bridge NSString *)kIOSurfaceBytesPerElement : @4,
    });
    if (!surfaceRef) {
        char execPath[PATH_MAX];
        uint32_t execPathSize = PATH_MAX;
        _NSGetExecutablePath(execPath, &execPathSize);
        JBLogError("IOSurface primitive initialization failed executable=%s missing-entitlement=IOSurfaceRootUserClient",
                   execPath);
        return;
    }
    CFRelease(surfaceRef);

    if (includeMapping) {
        uint32_t memoryDescriptor = koffsetof(IOSurface, memoryDescriptor);
        if (memoryDescriptor && memoryDescriptor < 0x2000 && memoryDescriptor % sizeof(uint64_t) == 0) {
            gPrimitives.kmap = IOSurface_map;
        } else {
            JBLogError("IOSurface primitive initialization failed capability=kmap memory-descriptor=0x%x",
                       memoryDescriptor);
        }
    }
    if (iosurface_kalloc_offsets_are_valid()) {
        gPrimitives.kalloc_global = IOSurface_kalloc_global;
        gPrimitives.kalloc_local = IOSurface_kalloc_local;
    } else {
        JBLogError(
            "IOSurface primitive initialization failed capability=kalloc ranges=0x%x range-count=0x%x " "port-object=0x%x",
            koffsetof(IOSurface, ranges),
            koffsetof(IOSurface, rangeCount),
            koffsetof(IOMachPort, object));
    }
}

void libjailbreak_IOSurface_kalloc_init(void) {
    libjailbreak_iosurface_primitives_install(false);
}

void libjailbreak_IOSurface_primitives_init(void) {
    libjailbreak_iosurface_primitives_install(true);
}
