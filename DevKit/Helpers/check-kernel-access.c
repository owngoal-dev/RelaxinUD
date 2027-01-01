/* Runs libjailbreak's kernel_access.c against mock physical memory. See check-kernel-info.py. */
#include "info_internal.h"
#include "kernel.h"
#include "kernel_access.h"
#include "log.h"
#include "primitives.h"
#include "pte.h"
#include "translation.h"

#include <errno.h>
#include <mach-o/loader.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>

#define PAGE_SIZE_16K 0x4000ULL
#define MOCK_RAM_BASE 0x800000000ULL
#define MOCK_RAM_PAGES 4U
#define MOCK_RAM_SIZE (MOCK_RAM_PAGES * PAGE_SIZE_16K)

#define L1_PA (MOCK_RAM_BASE + 0 * PAGE_SIZE_16K)
#define L2_PA (MOCK_RAM_BASE + 1 * PAGE_SIZE_16K)
#define L3_PA (MOCK_RAM_BASE + 2 * PAGE_SIZE_16K)
#define KERNEL_HEADER_PA (MOCK_RAM_BASE + 3 * PAGE_SIZE_16K)

#define STATIC_BASE 0xfffffff007004000ULL
#define SLIDE 0x4000ULL
#define KERNEL_BASE (STATIC_BASE + SLIDE)
#define T1SZ_VALUE 25ULL

static uint8_t gMockRam[MOCK_RAM_SIZE];
static int gCloseCount;
static int gSecondaryCloseCount;
static int gWriteCount;
static int gFailures;

void JBLogDebugFunction(const char *format, ...) {
    (void)format;
}

void JBLogErrorFunction(const char *format, ...) {
    (void)format;
}

uint64_t proc_find(pid_t pidToFind) {
    (void)pidToFind;
    return 0;
}

uint64_t proc_task(uint64_t proc) {
    (void)proc;
    return 0;
}

int proc_rele(uint64_t proc) {
    (void)proc;
    return 0;
}

int uname(struct utsname *name) {
    memset(name, 0, sizeof(*name));
    strcpy(name->release, "23.2.0");
    strcpy(name->version, "Darwin Kernel Version 23.2.0: root:xnu-10002.62.3~1/RELEASE_ARM64_T8120");
    return 0;
}

int sysctlbyname(const char *name, void *value, size_t *size, void *newValue, size_t newSize) {
    (void)name, (void)newValue, (void)newSize;
    memset(value, 0, *size);
    return 0;
}

static void expect(bool ok, const char *what, int status, const char *field) {
    if (ok)
        return;
    printf("error: %s: got status %d, field %s\n", what, status, field ?: "none");
    gFailures++;
}

static bool primitives_are_empty(void) {
    struct kernel_primitives zero;
    memset(&zero, 0, sizeof(zero));
    return memcmp(&gPrimitives, &zero, sizeof(gPrimitives)) == 0;
}

static int mock_physreadbuf(uint64_t physaddr, void *output, size_t size) {
    if (size > 0 && !output)
        return EINVAL;
    if (physaddr < MOCK_RAM_BASE || size > MOCK_RAM_SIZE || physaddr - MOCK_RAM_BASE > MOCK_RAM_SIZE - size)
        return EFAULT;
    memcpy(output, gMockRam + (physaddr - MOCK_RAM_BASE), size);
    return 0;
}

static int mock_physwritebuf(uint64_t physaddr, const void *input, size_t size) {
    if (size > 0 && !input)
        return EINVAL;
    if (physaddr < MOCK_RAM_BASE || size > MOCK_RAM_SIZE || physaddr - MOCK_RAM_BASE > MOCK_RAM_SIZE - size)
        return EFAULT;
    gWriteCount++;
    memcpy(gMockRam + (physaddr - MOCK_RAM_BASE), input, size);
    return 0;
}

static void mock_close(void) {
    gCloseCount++;
}

static void mock_secondary_close(void) {
    gSecondaryCloseCount++;
}

static void write_u64_pa(uint64_t pa, uint64_t value) {
    memcpy(gMockRam + (pa - MOCK_RAM_BASE), &value, sizeof(value));
}

static void write_u32_pa(uint64_t pa, uint32_t value) {
    memcpy(gMockRam + (pa - MOCK_RAM_BASE), &value, sizeof(value));
}

static void setup_page_tables(uint32_t headerMagic) {
    memset(gMockRam, 0, sizeof(gMockRam));
    uint64_t pointerMask = UINT64_MAX << (64 - T1SZ_VALUE);
    uint64_t l1IndexMask = ~pointerMask & ~((1ULL << ARM_16K_TT_L1_SHIFT) - 1);

    uint64_t l1Idx = (KERNEL_BASE & l1IndexMask) >> ARM_16K_TT_L1_SHIFT;
    uint64_t l2Idx = (KERNEL_BASE & ARM_16K_TT_L2_INDEX_MASK) >> ARM_16K_TT_L2_SHIFT;
    uint64_t l3Idx = (KERNEL_BASE & ARM_16K_TT_L3_INDEX_MASK) >> ARM_16K_TT_L3_SHIFT;

    write_u64_pa(L1_PA + l1Idx * sizeof(uint64_t), L2_PA | ARM_TTE_VALID | ARM_TTE_TYPE_TABLE);
    write_u64_pa(L2_PA + l2Idx * sizeof(uint64_t), L3_PA | ARM_TTE_VALID | ARM_TTE_TYPE_TABLE);
    write_u64_pa(L3_PA + l3Idx * sizeof(uint64_t), KERNEL_HEADER_PA | ARM_TTE_VALID | ARM_TTE_TYPE_L3BLOCK);

    uint64_t pageOffset = KERNEL_BASE & (PAGE_SIZE_16K - 1);
    write_u32_pa(KERNEL_HEADER_PA + pageOffset, headerMagic);
}

static xpc_object_t make_found(void) {
    xpc_object_t found = xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(found, jbinfo_name(kernelConstant.staticBase), STATIC_BASE);
    xpc_dictionary_set_uint64(found, jbinfo_name(kernelConstant.T1SZ_BOOT), T1SZ_VALUE);
    return found;
}

static struct kernel_access_source make_source(void) {
    return (struct kernel_access_source){
        .kernelBase = KERNEL_BASE,
        /* Include non-zero ASID and CnP bits to verify TTBR1_EL1 masking. */
        .kernelTTEP = L1_PA | (0x1234ULL << 48) | 1ULL,
        .kernelSlide = SLIDE,
        .physreadbuf = mock_physreadbuf,
        .physwritebuf = mock_physwritebuf,
        .close = mock_close,
    };
}

int main(void) {
    xpc_object_t found = make_found();
    const char *field = NULL;

    /* 1. NULL source fails with EINVAL and leaves gPrimitives empty. */
    int status = kernel_access_init(NULL, found, &field);
    expect(status == EINVAL && !field && primitives_are_empty(), "null source", status, field);

    /* 2. Wrong slide fails with EPROTO at kernelConstant.slide, closes source, clears gPrimitives, no writes. */
    setup_page_tables(MH_MAGIC_64);
    gCloseCount = 0;
    gWriteCount = 0;
    struct kernel_access_source wrongSlide = make_source();
    wrongSlide.kernelSlide = SLIDE + 0x4000ULL;
    status = kernel_access_init(&wrongSlide, found, &field);
    expect(status == EPROTO && field && strcmp(field, jbinfo_name(kernelConstant.slide)) == 0 && gCloseCount == 1
               && gWriteCount == 0 && primitives_are_empty(),
           "wrong slide",
           status,
           field);

    /* 3. Wrong Mach-O magic fails with EPROTO, closes source, clears gPrimitives, no writes. */
    setup_page_tables(0xDEADBEEFU);
    gCloseCount = 0;
    gWriteCount = 0;
    struct kernel_access_source badMagic = make_source();
    status = kernel_access_init(&badMagic, found, &field);
    expect(status == EPROTO && !field && gCloseCount == 1 && gWriteCount == 0 && primitives_are_empty(),
           "wrong magic",
           status,
           field);

    /* 4. Valid open after prior failures succeeds without writing, supports read/write, rejects duplicate open. */
    setup_page_tables(MH_MAGIC_64);
    gCloseCount = 0;
    gSecondaryCloseCount = 0;
    gWriteCount = 0;
    struct kernel_access_source valid = make_source();
    status = kernel_access_init(&valid, found, &field);
    expect(status == 0 && !field && gCloseCount == 0 && gWriteCount == 0 && !primitives_are_empty()
               && kconstant(cpuTTEP) == L1_PA && kconstant(slide) == SLIDE,
           "valid open",
           status,
           field);

    uint32_t magic = 0;
    status = kreadbuf(KERNEL_BASE, &magic, sizeof(magic));
    expect(status == 0 && magic == MH_MAGIC_64, "kreadbuf magic", status, NULL);

    /* Duplicate open returns EBUSY, closes only the second source, and preserves the active primitives. */
    struct kernel_access_source duplicate = make_source();
    duplicate.close = mock_secondary_close;
    status = kernel_access_init(&duplicate, found, &field);
    expect(status == EBUSY && !field && gSecondaryCloseCount == 1 && gCloseCount == 0 && !primitives_are_empty(),
           "duplicate open",
           status,
           field);

    uint64_t pattern = 0x1122334455667788ULL;
    uint64_t observed = 0;
    status = kwritebuf(KERNEL_BASE + 0x100, &pattern, sizeof(pattern));
    expect(status == 0 && gWriteCount == 1, "kwritebuf", status, NULL);
    status = kreadbuf(KERNEL_BASE + 0x100, &observed, sizeof(observed));
    expect(status == 0 && observed == pattern, "kreadbuf after write", status, NULL);

    expect(gPrimitives.protectedKwrite32(KERNEL_BASE + 0x101, 1) == EINVAL, "unaligned protectedKwrite32", 0, NULL);
    expect(gPrimitives.protectedKwrite32(KERNEL_BASE + 0x108, 0xCAFEBABEU) == 0
               && kread32(KERNEL_BASE + 0x108) == 0xCAFEBABEU,
           "aligned protectedKwrite32",
           0,
           NULL);

    kernel_access_deinit();
    expect(gCloseCount == 1 && primitives_are_empty(), "deinit clears gPrimitives", 0, NULL);

    /* 5. Zero kernelSlide (unknown slide) skips the cross-check and opens cleanly. */
    setup_page_tables(MH_MAGIC_64);
    gCloseCount = 0;
    gWriteCount = 0;
    struct kernel_access_source unknownSlide = make_source();
    unknownSlide.kernelSlide = 0;
    status = kernel_access_init(&unknownSlide, found, &field);
    expect(status == 0 && !field && gWriteCount == 0 && !primitives_are_empty(), "zero slide open", status, field);
    kernel_access_deinit();
    expect(gCloseCount == 1 && primitives_are_empty(), "zero slide deinit", 0, NULL);

    xpc_release(found);
    return gFailures != 0;
}
