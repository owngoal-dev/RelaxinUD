/* Runs libjailbreak's info.c and info_profile.c against a made-up kernel. See check-kernel-info.py. */
#include "info_internal.h"
#include "machine_info.h"
#include "primitives.h"

#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>

#define STATIC_BASE 0xfffffff007004000ULL
#define KERNEL_BASE (STATIC_BASE + 0x4000)
#define KERNEL_TTEP 0x800004000ULL
#define LIVE_VALUE 0x4000ULL
#define LIVE_FIRMWARE_BASE 0xfffffff020000000ULL

struct kernel_primitives gPrimitives;

static bool gKernelIsDead;
static uint64_t gLiveSptmBase = LIVE_FIRMWARE_BASE;
static uint64_t gLiveTxmBase = LIVE_FIRMWARE_BASE;
static int gFailures;
static int gUnameStatus;
static uint32_t gCpuFamily;
static const char *gUnameRelease = "23.2.0";
static const char *gUnameVersion = "Darwin Kernel Version 23.2.0: root:xnu-10002.62.3~1/RELEASE_ARM64_T8120";

static const struct {
    const char *name;
    const char *origin;
    bool needed;
    size_t offset;
    size_t size;
} fields[] = {

#define NEEDED true
#define OPTIONAL false
#define KFIELD(type, group, name, origin, need, alignment) \
    {#group "." #name, #origin, need, offsetof(struct system_info, group.name), sizeof(type)},
#include "info_fields.h"
};
static const size_t fieldCount = sizeof(fields) / sizeof(fields[0]);

int uname(struct utsname *name) {
    memset(name, 0, sizeof(*name));
    if (gUnameStatus != 0)
        return gUnameStatus;
    strcpy(name->release, gUnameRelease);
    strcpy(name->version, gUnameVersion);
    return 0;
}

int sysctlbyname(const char *name, void *value, size_t *size, void *newValue, size_t newSize) {
    (void)newValue, (void)newSize;
    memset(value, 0, *size);
    if (strcmp(name, "hw.cpufamily") == 0 && *size == sizeof(gCpuFamily))
        memcpy(value, &gCpuFamily, sizeof(gCpuFamily));
    return 0;
}

/* Every pointer and size in this kernel is the same, except firmware bases read from sptm_args debugHeader. */
int kreadbuf(uint64_t address, void *output, size_t size) {
    uint64_t value = 0;
    if (address && !gKernelIsDead) {
        if (address == LIVE_VALUE + 0x10)
            value = gLiveSptmBase;
        else if (address == LIVE_VALUE + 0x20)
            value = gLiveTxmBase;
        else
            value = LIVE_VALUE;
    }
    memset(output, 0, size);
    memcpy(output, &value, size < sizeof(value) ? size : sizeof(value));
    return gKernelIsDead ? EFAULT : 0;
}

uint64_t kread64(uint64_t address) {
    uint64_t value = 0;
    kreadbuf(address, &value, sizeof(value));
    return value;
}

static void expect(bool ok, const char *what, int status, const char *field) {
    if (ok)
        return;
    printf("error: %s: got status %d, field %s\n", what, status, field ?: "none");
    gFailures++;
}

static xpc_object_t found_values(bool sptm) {
    xpc_object_t found = xpc_dictionary_create_empty();
    for (size_t index = 0; index < fieldCount; index++) {
        const char *name = fields[index].name;
        if (strcmp(fields[index].origin, "FOUND") != 0
            || (!sptm && (strcasestr(name, "sptm") || strcasestr(name, "txm"))))
            continue;
        xpc_dictionary_set_uint64(found, name, (strstr(name, "Symbol.") ? STATIC_BASE : 0) + 0x40 + index * 8);
    }
    xpc_dictionary_set_uint64(found, jbinfo_name(kernelConstant.staticBase), STATIC_BASE);
    xpc_dictionary_set_uint64(found, jbinfo_name(kernelConstant.T1SZ_BOOT), 25);
    if (sptm) {
        xpc_dictionary_set_uint64(found, jbinfo_name(kernelConstant.staticSptmBase), LIVE_FIRMWARE_BASE - 0x4000);
        xpc_dictionary_set_uint64(found, jbinfo_name(kernelConstant.staticTxmBase), LIVE_FIRMWARE_BASE - 0x8000);
    }
    return found;
}

static int build(xpc_object_t found, const char **field) {
    int status = jbinfo_begin(found, KERNEL_BASE, KERNEL_TTEP, field);
    return status ?: jbinfo_build(found, field);
}

/* Fails with this status at this field, or at none if it is NULL. */
static void expect_failure(const char *what, xpc_object_t found, int wanted, const char *wantedField) {
    const char *field = NULL;
    int status = build(found, &field);
    expect(status == wanted && (wantedField ? field && strcmp(field, wantedField) == 0 : !field), what, status, field);
}

static const char *const neededWithoutSPTM[] = {"kernelSymbol.ppl_trust_cache_rt", NULL};
static const char *const neededWithSPTM[] = {
    "kernelSymbol.sptm_args",
    "kernelSymbol.txm_trustcache_root",
    "kernelConstant.staticSptmBase",
    "kernelConstant.staticTxmBase",
    NULL,
};

static void test_missing_fields(bool sptm) {
    xpc_object_t whole = found_values(sptm);
    for (size_t index = 0; index < fieldCount; index++) {
        const char *name = fields[index].name;
        if (!xpc_dictionary_get_value(whole, name))
            continue;
        xpc_object_t found = xpc_copy(whole);
        xpc_dictionary_set_value(found, name, NULL);

        bool needed = fields[index].needed;
        for (const char *const *extra = sptm ? neededWithSPTM : neededWithoutSPTM; *extra; extra++)
            needed = needed || strcmp(name, *extra) == 0;
        const char *field = NULL;
        int status = build(found, &field);
        if (needed)
            expect(status == ENOTSUP && field && strcmp(field, name) == 0, name, status, field);
        else
            expect(status == 0 && !field, name, status, field);
        xpc_release(found);
    }
    xpc_release(whole);
}

static void test_wrong_values(void) {
    xpc_object_t found = found_values(true);
    expect_failure("no dictionary", NULL, EINVAL, NULL);

    xpc_dictionary_set_uint64(found, jbinfo_name(kernelStruct.vm_map.pmap), 0x41);
    expect_failure("misaligned", found, ERANGE, "kernelStruct.vm_map.pmap");
    xpc_dictionary_set_uint64(found, jbinfo_name(kernelStruct.vm_map.pmap), 0x2000);
    expect_failure("too large for a structure", found, ERANGE, "kernelStruct.vm_map.pmap");
    xpc_dictionary_set_uint64(found, jbinfo_name(kernelStruct.vm_map.pmap), 0x100000040);
    expect_failure("too large for the field", found, ERANGE, "kernelStruct.vm_map.pmap");
    xpc_release(found);

    found = found_values(true);
    xpc_dictionary_set_uint64(found, jbinfo_name(kernelConstant.T1SZ_BOOT), 28);
    expect_failure("no bits for a level 1 table", found, ERANGE, "kernelConstant.T1SZ_BOOT");
    xpc_release(found);

    found = found_values(true);
    xpc_dictionary_set_uint64(found, jbinfo_name(kernelConstant.staticTxmBase), LIVE_FIRMWARE_BASE - 0x1000);
    expect_failure("TXM unaligned slide", found, ERANGE, "kernelConstant.txmBase");
    xpc_release(found);

    found = found_values(true);
    xpc_dictionary_set_uint64(found, jbinfo_name(kernelConstant.staticTxmBase), LIVE_FIRMWARE_BASE + 0x4000000ULL);
    const char *negField = NULL;
    int negStatus = build(found, &negField);
    expect(negStatus == 0 && !negField, "negative TXM slide (A13 iOS 27)", negStatus, negField);
    xpc_release(found);

    found = found_values(true);
    xpc_dictionary_set_uint64(found, jbinfo_name(kernelConstant.staticSptmBase), LIVE_FIRMWARE_BASE + 0x4000000ULL);
    negField = NULL;
    negStatus = build(found, &negField);
    expect(negStatus == 0 && !negField, "negative SPTM slide (A13 iOS 27)", negStatus, negField);
    xpc_release(found);

    found = found_values(true);
    xpc_dictionary_set_uint64(found, jbinfo_name(kernelConstant.staticTxmBase), LIVE_FIRMWARE_BASE - 0x200004000ULL);
    expect_failure("TXM slide above +8 GiB", found, ERANGE, "kernelConstant.txmBase");
    xpc_release(found);

    found = found_values(true);
    xpc_dictionary_set_uint64(found, jbinfo_name(kernelConstant.staticSptmBase), LIVE_FIRMWARE_BASE + 0x200004000ULL);
    expect_failure("SPTM slide below -8 GiB", found, ERANGE, "kernelConstant.sptmBase");
    xpc_release(found);

    found = found_values(true);
    xpc_dictionary_set_uint64(found, jbinfo_name(kernelConstant.staticTxmBase), 0x4000ULL);
    expect_failure("non-canonical static TXM base", found, ERANGE, "kernelConstant.txmBase");
    xpc_release(found);

    found = found_values(true);
    gLiveSptmBase = 0x4000ULL;
    expect_failure("non-canonical live SPTM base", found, ERANGE, "kernelConstant.sptmBase");
    gLiveSptmBase = 0;
    expect_failure("missing live SPTM base with static base", found, ERANGE, "kernelConstant.sptmBase");
    gLiveSptmBase = LIVE_FIRMWARE_BASE;
    xpc_release(found);

    found = found_values(false);
    gLiveSptmBase = 0;
    gLiveTxmBase = 0;
    negField = NULL;
    negStatus = build(found, &negField);
    expect(negStatus == 0 && !negField, "missing SPTM/TXM on PPL target", negStatus, negField);
    gLiveSptmBase = LIVE_FIRMWARE_BASE;
    gLiveTxmBase = LIVE_FIRMWARE_BASE;
    xpc_release(found);

    const char *field = NULL;
    found = found_values(false);
    int status = jbinfo_begin(found, STATIC_BASE - 1, KERNEL_TTEP, &field);
    expect(status == ERANGE && field, "kernel below its static base", status, field);

    status = jbinfo_begin(found, KERNEL_BASE, KERNEL_TTEP, &field);
    xpc_dictionary_set_uint64(found, jbinfo_name(kernelConstant.staticBase), STATIC_BASE - 0x4000);
    status = status ?: jbinfo_build(found, &field);
    expect(status == ERANGE && field, "values of another kernelcache", status, field);
    xpc_release(found);

    found = found_values(false);
    gKernelIsDead = true;
    expect_failure("unreadable kernel", found, ENOTSUP, "kernelConstant.virtBase");
    gKernelIsDead = false;

    struct system_info before = gSystemInfo;
    gPrimitives.kreadbuf = NULL;
    status = jbinfo_build(found, &field);
    gPrimitives.kreadbuf = kreadbuf;
    expect(status == ENXIO && memcmp(&before, &gSystemInfo, sizeof(before)) == 0, "no access", status, field);
    xpc_release(found);
}

/* The values by version stay out of the fields that something else sets. */
static void test_fixed_fields(void) {
    struct system_info info;
    memset(&info, 0xa5, sizeof(info));
    struct system_info before = info;
    jbinfo_set_fixed_fields(&info);
    for (size_t index = 0; index < fieldCount; index++) {
        size_t offset = fields[index].offset;
        bool changed = memcmp((char *)&info + offset, (char *)&before + offset, fields[index].size) != 0;
        if (strcmp(fields[index].origin, "FIXED") != 0)
            expect(!changed, "set in info.c, but not FIXED", 0, fields[index].name);
    }
}

/*
 * Read from the kernelcaches of iPad8,9 (A12Z), iPhone12,1 (A13) and iPhone14,4 (A15), on both sides
 * of each version where one of these fields moves.
 */
static void test_measured_layouts(void) {
    static const struct {
        const char *release;
        const char *version;
        uint32_t ucred, syscallFilter, machTrapFilter, machKobjFilter, taskFlags;
        uint32_t procFlag, textvp, memstatState;
        uint32_t memoryOwnership, memoryOwnershipWithJitbox;
    } layouts[] = {
        {"24.3.0", "xnu-11215.82.4~20", 0x20, 0x28, 0x68, 0x70, 0x78, 0x454, 0x548, 0x6B4, 0x568, 0x580},
        {"24.4.0", "xnu-11417.102.9~20", 0x28, 0x30, 0x70, 0x78, 0x80, 0x454, 0x548, 0x6B4, 0x588, 0x5A8},
        {"25.4.0", "xnu-12377.102.10~3", 0x28, 0x30, 0x70, 0x78, 0x80, 0x454, 0x548, 0x6BC, 0x560, 0x580},
        {"25.5.0", "xnu-12377.122.8~1", 0x28, 0x30, 0x48, 0x50, 0x58, 0x454, 0x548, 0x6C4, 0x568, 0x588},
        {"25.6.0", "xnu-12377.162.14~4", 0x28, 0x30, 0x48, 0x50, 0x58, 0x454, 0x548, 0x6C4, 0x568, 0x588},
        {"27.0.0", "xnu-13432.2.10~2", 0x30, 0x38, 0x50, 0x58, 0x60, 0x444, 0x538, 0x6D0, 0x578, 0x598},
        {"27.3.0", "xnu-13432.62.1~10", 0x30, 0x38, 0x50, 0x58, 0x60, 0x444, 0x538, 0x6D0, 0x578, 0x598},
    };

    static const uint32_t families[] = {
        CPUFAMILY_ARM_VORTEX_TEMPEST,
        CPUFAMILY_ARM_LIGHTNING_THUNDER,
        CPUFAMILY_ARM_BLIZZARD_AVALANCHE,
    };

    const char *savedRelease = gUnameRelease;
    const char *savedVersion = gUnameVersion;
    for (size_t index = 0; index < sizeof(layouts) / sizeof(layouts[0]); index++) {
        for (size_t family = 0; family < sizeof(families) / sizeof(families[0]); family++) {
            struct system_info info = {0};
            gUnameRelease = layouts[index].release;
            gUnameVersion = layouts[index].version;
            gCpuFamily = families[family];
            jbinfo_set_fixed_fields(&info);

#define EXPECT_OFFSET(field, wanted) \
    expect(info.kernelStruct.field == (wanted), layouts[index].release, (int)info.kernelStruct.field, #field)
            EXPECT_OFFSET(proc_ro.ucred, layouts[index].ucred);
            EXPECT_OFFSET(proc_ro.syscall_filter_mask, layouts[index].syscallFilter);
            EXPECT_OFFSET(proc_ro.mach_trap_filter_mask, layouts[index].machTrapFilter);
            EXPECT_OFFSET(proc_ro.mach_kobj_filter_mask, layouts[index].machKobjFilter);
            EXPECT_OFFSET(proc_ro.t_flags_ro, layouts[index].taskFlags);
            EXPECT_OFFSET(proc.flag, layouts[index].procFlag);
            EXPECT_OFFSET(proc.textvp, layouts[index].textvp);
            EXPECT_OFFSET(proc.memstat_state, layouts[index].memstatState);
#ifdef __arm64e__
            EXPECT_OFFSET(task.task_can_transfer_memory_ownership,
                          gCpuFamily == CPUFAMILY_ARM_BLIZZARD_AVALANCHE ? layouts[index].memoryOwnershipWithJitbox
                                                                         : layouts[index].memoryOwnership);
#endif
#undef EXPECT_OFFSET
        }
    }
    gUnameRelease = savedRelease;
    gUnameVersion = savedVersion;
    gCpuFamily = 0;
}

/* The check of a complete system_info turns down a NEEDED field that is zero, so an offset that is zero is OPTIONAL. */
static void expect_needed_fixed_fields(const struct system_info *info, const char *release) {
    for (size_t index = 0; index < fieldCount; index++) {
        if (!fields[index].needed || strcmp(fields[index].origin, "FIXED") != 0)
            continue;
        uint64_t value = 0;
        memcpy(&value, (const char *)info + fields[index].offset, fields[index].size);
        expect(value != 0, release, 0, fields[index].name);
    }
}

/* The same, for the map of a task and its entries. */
static void test_measured_map_layouts(void) {
    static const struct {
        const char *release;
        const char *version;
        uint32_t first, next, count, flags, switchProtect, csDebugged;
        uint32_t entryFlags, protection, maxProtection, userDebug;
    } layouts[] = {
        {"24.3.0", "xnu-11215.82.4~20", 0x18, 0x8, 0x30, 0xD8, 4, 15, 0x48, 7, 11, 28},
        {"24.4.0", "xnu-11417.102.9~20", 0x18, 0x8, 0x30, 0xD8, 4, 15, 0x48, 7, 11, 28},
        {"25.3.0", "xnu-12377.82.2~13", 0x18, 0x8, 0x30, 0xD8, 4, 15, 0x48, 7, 11, 27},
        {"25.4.0", "xnu-12377.102.10~3", 0x18, 0x0, 0x40, 0xE8, 3, 13, 0x38, 7, 11, 27},
        {"25.6.0", "xnu-12377.162.14~4", 0x18, 0x0, 0x40, 0xE8, 3, 13, 0x38, 7, 11, 27},
        {"27.0.0", "xnu-13432.2.10~2", 0x0, 0x8, 0x28, 0xF8, 2, 11, 0x38, 4, 8, 23},
        {"27.3.0", "xnu-13432.62.1~10", 0x0, 0x8, 0x28, 0xF8, 2, 11, 0x38, 4, 8, 23},
    };

    const char *savedRelease = gUnameRelease;
    const char *savedVersion = gUnameVersion;
    for (size_t index = 0; index < sizeof(layouts) / sizeof(layouts[0]); index++) {
        struct system_info info = {0};
        gUnameRelease = layouts[index].release;
        gUnameVersion = layouts[index].version;
        jbinfo_set_fixed_fields(&info);

        uint32_t header = info.kernelStruct.vm_map.hdr;
#define EXPECT_VALUE(value, wanted) expect((value) == (wanted), layouts[index].release, (int)(value), #value)
        EXPECT_VALUE(header + info.kernelStruct.vm_map_header.first, layouts[index].first);
        EXPECT_VALUE(info.kernelStruct.vm_map_entry.links + info.kernelStruct.vm_map_links.next, layouts[index].next);
        EXPECT_VALUE(header + info.kernelStruct.vm_map_header.nentries, layouts[index].count);
        EXPECT_VALUE(info.kernelStruct.vm_map.flags, layouts[index].flags);
        EXPECT_VALUE(info.kernelStruct.vm_map.flags_switch_protect, layouts[index].switchProtect);
        EXPECT_VALUE(info.kernelStruct.vm_map.flags_cs_debugged, layouts[index].csDebugged);
        EXPECT_VALUE(info.kernelStruct.vm_map_entry.flags, layouts[index].entryFlags);
        EXPECT_VALUE(info.kernelStruct.vm_map_entry.flags_prot, layouts[index].protection);
        EXPECT_VALUE(info.kernelStruct.vm_map_entry.flags_maxprot, layouts[index].maxProtection);
        EXPECT_VALUE(info.kernelStruct.vm_map_entry.flags_xnu_user_debug, layouts[index].userDebug);
#undef EXPECT_VALUE
        expect_needed_fixed_fields(&info, layouts[index].release);
    }
    gUnameRelease = savedRelease;
    gUnameVersion = savedVersion;
}

/*
 * The same, for what TXM keeps of a process. Read from both sides: the kernel that passes the address space, and the
 * TXM that sets the flag. Only kernels with SPTM have it: A15 and later on every version, A13 and A14 from iOS 27.
 */
static void test_measured_txm_layouts(void) {
    static const struct {
        const char *release;
        const char *version;
        uint32_t cpuFamily;
        uint32_t addressSpace, trustLevel, allowsInvalidCode;
        uint32_t regionTreeRoot, trustPair;
    } layouts[] = {
        {"23.0.0", "xnu-10002.2.13~1", CPUFAMILY_ARM_BLIZZARD_AVALANCHE, 0xB0, 0xB8, 0x20, 0x30, 0xC8},
        {"23.6.0", "xnu-10063.142.1~1", CPUFAMILY_ARM_BLIZZARD_AVALANCHE, 0xB0, 0xB8, 0x20, 0x30, 0xC8},
        {"24.0.0", "xnu-11215.2.14~1", CPUFAMILY_ARM_BLIZZARD_AVALANCHE, 0xA8, 0xB0, 0x20, 0x30, 0xC8},
        {"24.3.0", "xnu-11215.82.4~20", CPUFAMILY_ARM_BLIZZARD_AVALANCHE, 0xA8, 0xB0, 0x20, 0x30, 0xC8},
        {"24.4.0", "xnu-11417.102.9~20", CPUFAMILY_ARM_BLIZZARD_AVALANCHE, 0xA8, 0xB0, 0x20, 0x30, 0xC9},
        {"24.6.0", "xnu-11417.140.69~1", CPUFAMILY_ARM_BLIZZARD_AVALANCHE, 0xA8, 0xB0, 0x20, 0x30, 0xC9},
        {"25.0.0", "xnu-12377.2.8~1", CPUFAMILY_ARM_BLIZZARD_AVALANCHE, 0x98, 0xA0, 0x30, 0x28, 0xC9},
        {"25.3.0", "xnu-12377.82.2~13", CPUFAMILY_ARM_BLIZZARD_AVALANCHE, 0x98, 0xA0, 0x30, 0x28, 0xC9},
        {"25.4.0", "xnu-12377.102.10~3", CPUFAMILY_ARM_BLIZZARD_AVALANCHE, 0x88, 0x90, 0x30, 0x28, 0x129},
        {"25.6.0", "xnu-12377.162.14~4", CPUFAMILY_ARM_BLIZZARD_AVALANCHE, 0x88, 0x90, 0x30, 0x28, 0x129},
        {"27.0.0", "xnu-13432.2.10~2", CPUFAMILY_ARM_BLIZZARD_AVALANCHE, 0x88, 0x90, 0x30, 0x28, 0x139},
        {"27.0.0", "xnu-13432.2.10~2", CPUFAMILY_ARM_FIRESTORM_ICESTORM, 0x88, 0x90, 0x30, 0x28, 0x139},
        {"27.0.0", "xnu-13432.2.10~2", CPUFAMILY_ARM_LIGHTNING_THUNDER, 0x80, 0x88, 0x30, 0x28, 0x139},
        {"27.3.0", "xnu-13432.62.1~10", CPUFAMILY_ARM_BLIZZARD_AVALANCHE, 0x88, 0x90, 0x30, 0x28, 0x139},
        {"27.3.0", "xnu-13432.62.1~10", CPUFAMILY_ARM_FIRESTORM_ICESTORM, 0x88, 0x90, 0x30, 0x28, 0x139},
        {"27.3.0", "xnu-13432.62.1~10", CPUFAMILY_ARM_LIGHTNING_THUNDER, 0x80, 0x88, 0x30, 0x28, 0x139},
    };

    const char *savedRelease = gUnameRelease;
    const char *savedVersion = gUnameVersion;
    for (size_t index = 0; index < sizeof(layouts) / sizeof(layouts[0]); index++) {
        struct system_info info = {0};
        gUnameRelease = layouts[index].release;
        gUnameVersion = layouts[index].version;
        gCpuFamily = layouts[index].cpuFamily;
        jbinfo_set_fixed_fields(&info);

#define EXPECT_OFFSET(field, wanted) \
    expect(info.kernelStruct.field == (wanted), layouts[index].release, (int)info.kernelStruct.field, #field)
        EXPECT_OFFSET(pmap.txm_addr_space, layouts[index].addressSpace);
        EXPECT_OFFSET(pmap.txm_trust_level, layouts[index].trustLevel);
        EXPECT_OFFSET(txm_address_space.allows_invalid_code, layouts[index].allowsInvalidCode);
        EXPECT_OFFSET(txm_address_space.region_tree_root, layouts[index].regionTreeRoot);
        EXPECT_OFFSET(txm_address_space.main_region, 0x40);
        EXPECT_OFFSET(txm_region.code_signature, 0x20);
        EXPECT_OFFSET(txm_region.left, 0x38);
        EXPECT_OFFSET(txm_region.right, 0x40);
        EXPECT_OFFSET(txm_code_signature.code_directory_bytes, 0x58);
        EXPECT_OFFSET(txm_code_signature.fork_trust_pair, layouts[index].trustPair);
#undef EXPECT_OFFSET
    }
    gUnameRelease = savedRelease;
    gUnameVersion = savedVersion;
    gCpuFamily = 0;
}

#ifdef __arm64e__
/* The same, for what PPL keeps of a process and its code. Only kernels without SPTM have it. */
static void test_measured_ppl_layouts(void) {
    static const struct {
        const char *release;
        const char *version;
        uint32_t signingIdentifier, teamIdentifier, mainBinary, trust;
    } layouts[] = {
        {"23.2.0", "xnu-10002.62.3~1", 0x180, 0x188, 0x190, 0x1EC},
        {"24.6.0", "xnu-11417.140.69~1", 0x180, 0x188, 0x190, 0x1EC},
        {"25.3.0", "xnu-12377.82.2~13", 0x180, 0x188, 0x190, 0x1EC},
        {"25.4.0", "xnu-12377.102.10~3", 0x180, 0x188, 0x190, 0x234},
        {"25.6.0", "xnu-12377.162.14~4", 0x180, 0x188, 0x190, 0x234},
        {"27.0.0", "xnu-13432.2.10~2", 0x190, 0x198, 0x1A0, 0x244},
        {"27.3.0", "xnu-13432.62.1~10", 0x190, 0x198, 0x1A0, 0x244},
    };

    const char *savedRelease = gUnameRelease;
    const char *savedVersion = gUnameVersion;
    for (size_t index = 0; index < sizeof(layouts) / sizeof(layouts[0]); index++) {
        for (uint32_t kernelLevel = 1; kernelLevel <= 2; kernelLevel++) {
            struct system_info info = {0};
            uint32_t shift = kernelLevel == 2 ? 8 : 0;
            info.kernelConstant.kernel_el = kernelLevel;
            gUnameRelease = layouts[index].release;
            gUnameVersion = layouts[index].version;
            jbinfo_set_fixed_fields(&info);

#define EXPECT_OFFSET(field, wanted) \
    expect(info.kernelStruct.field == (wanted), layouts[index].release, (int)info.kernelStruct.field, #field)
            EXPECT_OFFSET(pmap.pmap_cs_main, 0x90 + shift);
            EXPECT_OFFSET(pmap.sw_asid, 0xBE + shift);
            EXPECT_OFFSET(pmap.wx_allowed, 0xC2 + shift);
            EXPECT_OFFSET(pmap_cs_region.cd_entry, 0x28);
            EXPECT_OFFSET(pmap_cs_code_directory.signing_identifier, layouts[index].signingIdentifier);
            EXPECT_OFFSET(pmap_cs_code_directory.team_identifier, layouts[index].teamIdentifier);
            EXPECT_OFFSET(pmap_cs_code_directory.main_binary, layouts[index].mainBinary);
            EXPECT_OFFSET(pmap_cs_code_directory.trust, layouts[index].trust);
#undef EXPECT_OFFSET
        }
    }
    gUnameRelease = savedRelease;
    gUnameVersion = savedVersion;
}
#endif

/* The way from a vnode to its signature in TXM. Only read on iOS 17, by the lease for exec. */
static void test_measured_signature_path(void) {
    static const char *const versions[][2] = {
        {"23.0.0", "xnu-10002.2.13~1"},
        {"23.3.0", "xnu-10002.82.4~3"},
        {"23.4.0", "xnu-10063.102.14~67"},
        {"23.6.0", "xnu-10063.142.1~1"},
    };

    const char *savedRelease = gUnameRelease;
    const char *savedVersion = gUnameVersion;
    for (size_t index = 0; index < sizeof(versions) / sizeof(versions[0]); index++) {
        struct system_info info = {0};
        gUnameRelease = versions[index][0];
        gUnameVersion = versions[index][1];
        jbinfo_set_fixed_fields(&info);

#define EXPECT_OFFSET(field, wanted) \
    expect(info.kernelStruct.field == (wanted), versions[index][0], (int)info.kernelStruct.field, #field)
        EXPECT_OFFSET(vnode.ubc_info, 0x78);
        EXPECT_OFFSET(ubc_info.cs_blobs, 0x50);
        EXPECT_OFFSET(cs_blob.base_offset, 0x28);
        EXPECT_OFFSET(cs_blob.csm_obj, 0xB8);
#undef EXPECT_OFFSET
    }
    gUnameRelease = savedRelease;
    gUnameVersion = savedVersion;
}

/*
 * What a page table's entry in pv_head_table and its frame in SPTM look like. The flags are the
 * mask in the kernel, the types are from the table in SPTM, see pagetable_sptm_refcount_offset.
 */
static void test_measured_page_table_facts(void) {
    static const struct {
        const char *release;
        const char *version;
        uint64_t flags, flagsWithSPTM;
        uint8_t userRootTable, sharedRootTable, pageTable, sharedPageTable, stage2RootTable, stage2PageTable;
    } facts[] = {
        {"23.0.0", "xnu-10002.2.13~1", 0x7F40, 0x7400, 17, 18, 19, 20, 31, 32},
        {"23.3.0", "xnu-10002.82.4~3", 0x7F40, 0x7400, 17, 18, 19, 20, 31, 32},
        {"23.4.0", "xnu-10063.102.14~67", 0x7F40, 0x7440, 17, 18, 19, 20, 31, 32},
        {"23.6.0", "xnu-10063.142.1~1", 0x7F40, 0x7440, 17, 18, 19, 20, 31, 32},
        {"24.0.0", "xnu-11215.2.5~62", 0x7F10, 0x7440, 17, 18, 19, 20, 31, 32},
        {"24.3.0", "xnu-11215.82.4~20", 0x7F10, 0x7440, 17, 18, 19, 20, 31, 32},
        {"24.4.0", "xnu-11417.102.9~20", 0x7F90, 0x74C0, 17, 18, 19, 20, 31, 32},
        {"24.6.0", "xnu-11417.140.69~1", 0x7F90, 0x74C0, 17, 18, 19, 20, 31, 32},
        {"25.0.0", "xnu-12377.2.8~1", 0x7FC0, 0x74C0, 17, 18, 19, 20, 31, 32},
        {"25.3.0", "xnu-12377.82.2~13", 0x7FC0, 0x74C0, 17, 18, 19, 20, 31, 32},
        {"25.4.0", "xnu-12377.102.10~3", 0x7FC0, 0x74C0, 18, 19, 20, 21, 33, 34},
        {"25.6.0", "xnu-12377.162.14~4", 0x7FC0, 0x74C0, 18, 19, 20, 21, 33, 34},
        {"27.0.0", "xnu-13432.2.10~2", 0x7FC0, 0x64C0, 18, 19, 20, 21, 33, 34},
        {"27.3.0", "xnu-13432.62.1~10", 0x7FC0, 0x64C0, 18, 19, 20, 21, 33, 34},
    };

    const char *savedRelease = gUnameRelease;
    const char *savedVersion = gUnameVersion;
    for (size_t index = 0; index < sizeof(facts) / sizeof(facts[0]); index++) {
        gUnameRelease = facts[index].release;
        gUnameVersion = facts[index].version;

        struct system_info info = {0};
        jbinfo_set_fixed_fields(&info);
        uint64_t flags = info.kernelConstant.PVH_HIGH_FLAGS >> 48;
        expect(flags == facts[index].flags, facts[index].release, (int)flags, "PVH_HIGH_FLAGS");
        expect(!info.kernelConstant.SPTM_NESTED_TYPES && !info.kernelConstant.SPTM_MAPPING_TYPES,
               facts[index].release,
               0,
               "SPTM types without SPTM");

        memset(&info, 0, sizeof(info));
        info.kernelSymbol.libsptm_frame_table = STATIC_BASE;
        jbinfo_set_fixed_fields(&info);
        flags = info.kernelConstant.PVH_HIGH_FLAGS >> 48;
        expect(flags == facts[index].flagsWithSPTM, facts[index].release, (int)flags, "PVH_HIGH_FLAGS with SPTM");
        uint64_t nested = 1ULL << 8 | 1ULL << facts[index].userRootTable | 1ULL << facts[index].sharedRootTable
            | 1ULL << facts[index].stage2RootTable;
        uint64_t mapping = 1ULL << 9 | 1ULL << facts[index].pageTable | 1ULL << facts[index].sharedPageTable
            | 1ULL << facts[index].stage2PageTable;
        expect(info.kernelConstant.SPTM_NESTED_TYPES == nested, facts[index].release, 0, "SPTM_NESTED_TYPES");
        expect(info.kernelConstant.SPTM_MAPPING_TYPES == mapping, facts[index].release, 0, "SPTM_MAPPING_TYPES");
        expect(info.kernelStruct.pt_desc.pmap == 0 && info.kernelStruct.pt_desc.va == 0x8,
               facts[index].release,
               (int)info.kernelStruct.pt_desc.va,
               "pt_desc with SPTM");
    }
    gUnameRelease = savedRelease;
    gUnameVersion = savedVersion;
}

/* A node of the list of trust caches. The code that reads it is the same in PPL and in TXM. */
static void test_measured_trust_cache_node(void) {
    static const struct {
        const char *release;
        const char *version;
        uint32_t previous, type, size, module, nodeSize;
    } layouts[] = {
        {"23.0.0", "xnu-10002.2.13~1", 0x8, 0x10, 0x18, 0x20, 0x28},
        {"23.6.0", "xnu-10063.142.1~1", 0x8, 0x10, 0x18, 0x20, 0x28},
        {"24.0.0", "xnu-11215.2.5~62", 0x8, 0x10, 0x18, 0x20, 0x28},
        {"24.1.0", "xnu-11215.42.1~1", 0, 0x8, 0x10, 0x18, 0x20},
        {"24.3.0", "xnu-11215.82.4~20", 0, 0x8, 0x10, 0x18, 0x20},
        {"24.4.0", "xnu-11417.102.9~20", 0, 0x8, 0x10, 0x18, 0x20},
        {"25.0.0", "xnu-12377.2.8~1", 0, 0x8, 0x10, 0x18, 0x20},
        {"25.6.0", "xnu-12377.162.14~4", 0, 0x8, 0x10, 0x18, 0x20},
        {"27.0.0", "xnu-13432.2.10~2", 0, 0x8, 0x10, 0x18, 0x20},
        {"27.3.0", "xnu-13432.62.1~10", 0, 0x8, 0x10, 0x18, 0x20},
    };

    const char *savedRelease = gUnameRelease;
    const char *savedVersion = gUnameVersion;
    for (size_t index = 0; index < sizeof(layouts) / sizeof(layouts[0]); index++) {
        struct system_info info = {0};
        gUnameRelease = layouts[index].release;
        gUnameVersion = layouts[index].version;
        jbinfo_set_fixed_fields(&info);

#define EXPECT_OFFSET(field, wanted) \
    expect(info.kernelStruct.trustcache.field == (wanted), \
           layouts[index].release, \
           (int)info.kernelStruct.trustcache.field, \
           "trustcache." #field)
        EXPECT_OFFSET(nextptr, 0);
        EXPECT_OFFSET(prevptr, layouts[index].previous);
        EXPECT_OFFSET(type, layouts[index].type);
        EXPECT_OFFSET(size, layouts[index].size);
        EXPECT_OFFSET(fileptr, layouts[index].module);
        EXPECT_OFFSET(struct_size, layouts[index].nodeSize);
#undef EXPECT_OFFSET
    }
    gUnameRelease = savedRelease;
    gUnameVersion = savedVersion;
}

static void expect_darwin_parse(const char *input, bool wantValid, uint64_t major, uint64_t minor, uint64_t patch) {
    struct darwin_version_info parsed = {0};
    bool ok = jbinfo_parse_darwin_version(input, &parsed);
    bool match = ok == wantValid
        && (!wantValid || (parsed.major == major && parsed.minor == minor && parsed.patch == patch));
    expect(match, input ?: "(null)", ok ? 1 : 0, NULL);
}

static void test_darwin_version_handling(void) {
    expect_darwin_parse("25.4.0", true, 25, 4, 0);
    expect_darwin_parse("24.10.0", true, 24, 10, 0);
    expect_darwin_parse("27.3", true, 27, 3, 0);
    expect_darwin_parse("100.0.0", true, 100, 0, 0);
    expect_darwin_parse(NULL, false, 0, 0, 0);
    expect_darwin_parse("", false, 0, 0, 0);
    expect_darwin_parse("25", false, 0, 0, 0);
    expect_darwin_parse("25.4.", false, 0, 0, 0);
    expect_darwin_parse("25.4.0.1", false, 0, 0, 0);
    expect_darwin_parse("-25.4.0", false, 0, 0, 0);
    expect_darwin_parse("+25.4.0", false, 0, 0, 0);
    expect_darwin_parse(" 25.4.0", false, 0, 0, 0);
    expect_darwin_parse("25.4.0b1", false, 0, 0, 0);
    expect_darwin_parse("99999999999999999999999999.0.0", false, 0, 0, 0);

    const char *savedRelease = gUnameRelease;
    const char *savedVersion = gUnameVersion;
    int savedStatus = gUnameStatus;

    /* Multi-digit minor (24.10.0) must sort after 24.4.0 (iOS 18.4+), not before as strcmp did. */
    struct system_info info = {0};
    gUnameRelease = "24.10.0";
    gUnameVersion = "Darwin Kernel Version 24.10.0: root:xnu-11417.160.1~1/RELEASE_ARM64_T8120";
    jbinfo_set_fixed_fields(&info);
    expect(info.kernelStruct.proc_ro.csflags == 0x24 && info.kernelStruct.proc_ro.ucred == 0x28
               && info.kernelStruct.proc.svuid == 0x38 && info.kernelStruct.trustcache.prevptr == 0,
           "24.10.0 numeric comparison >= 24.4.0",
           0,
           NULL);

    /* iOS 26.4 (Darwin 25.4.0) still carries proc_ro->task_tokens (removed in 26.5 / Darwin 25.5.0). */
    memset(&info, 0, sizeof(info));
    gUnameRelease = "25.4.0";
    gUnameVersion = "Darwin Kernel Version 25.4.0: root:xnu-12377.102.10~3/RELEASE_ARM64_T8110";
    jbinfo_set_fixed_fields(&info);
    expect(info.kernelStruct.proc_ro.task_tokens == 0x48 && info.kernelStruct.proc_ro.mach_trap_filter_mask == 0x70
               && info.kernelStruct.proc_ro.mach_kobj_filter_mask == 0x78
               && info.kernelStruct.proc_ro.t_flags_ro == 0x80 && info.kernelStruct.task.task_tokens == 0,
           "25.4.0 retains task_tokens",
           0,
           NULL);

    /* iOS 26.5 (Darwin 25.5.0) moves proc_ro->task_tokens to task->task_tokens and shifts what followed it by -0x28. */
    memset(&info, 0, sizeof(info));
    gUnameRelease = "25.5.0";
    gUnameVersion = "Darwin Kernel Version 25.5.0: root:xnu-12377.122.8~1/RELEASE_ARM64_T8132";
    jbinfo_set_fixed_fields(&info);
    expect(info.kernelStruct.proc_ro.task_tokens == 0 && info.kernelStruct.proc_ro.mach_trap_filter_mask == 0x48
               && info.kernelStruct.proc_ro.mach_kobj_filter_mask == 0x50
               && info.kernelStruct.proc_ro.t_flags_ro == 0x58 && info.kernelStruct.task.task_tokens == 0x318,
           "25.5.0 moves task_tokens",
           0,
           NULL);

    /* Multi-digit major (100.0.0) must sort after 25.5.0, not before 21.0.0 as strcmp did. */
    memset(&info, 0, sizeof(info));
    gUnameRelease = "100.0.0";
    gUnameVersion = "Darwin Kernel Version 100.0.0: root:xnu-99999.1.1~1/RELEASE_ARM64_T8150";
    jbinfo_set_fixed_fields(&info);
    expect(info.kernelStruct.proc_ro.exists && info.kernelStruct.proc_ro.task_tokens == 0
               && info.kernelStruct.task.task_tokens == 0x318 && info.kernelConstant.TFRO_PLATFORM == 0x80,
           "100.0.0 numeric comparison >= 25.5.0",
           0,
           NULL);

    /* Failed uname must not apply newer version gates or read uninitialized buffers. */
    memset(&info, 0, sizeof(info));
    gUnameStatus = -1;
    jbinfo_set_fixed_fields(&info);
    expect(!info.kernelStruct.proc_ro.exists && info.kernelStruct.proc.pid == 0x68,
           "failed uname stays at baseline",
           0,
           NULL);

    gUnameRelease = savedRelease;
    gUnameVersion = savedVersion;
    gUnameStatus = savedStatus;
}

static void test_hand_over(const char *requirements, size_t requirementsSize) {
    const char *field = NULL;
    xpc_object_t found = found_values(true);
    int status = build(found, &field);
    expect(status == 0, "build", status, field);
    expect(kernel_base() == KERNEL_BASE && kernel_pointer_mask() == 0xffffff8000000000, "computed values", 0, NULL);

    gSystemInfo.jailbreakInfo.rootPath = strdup("/root");
    gSystemInfo.jailbreakInfo.jbrand = 7;
    gSystemInfo.jailbreakSettings.jetsamMultiplier = 2.5;
    xpc_object_t profile = jbinfo_get_serialized();
    free(gSystemInfo.jailbreakInfo.rootPath);
    memset(&gSystemInfo, 0, sizeof(gSystemInfo));

    char *invalidField = NULL;
    status = jbinfo_initialize_migrated_profile(profile, &invalidField);
    xpc_object_t copy = jbinfo_get_serialized();
    expect(status == 0 && xpc_equal(profile, copy), "hand-over", status, invalidField);
    status = jbinfo_validate_profile_requirements(profile, requirements, requirementsSize, &invalidField);
    expect(status == 0, "requirements", status, invalidField);

    /* A launchd that lacks a value cannot hand over, whether it was found or read. */
    const char *carried[] = {jbinfo_name(kernelSymbol.allproc), jbinfo_name(kernelConstant.physBase)};
    for (size_t index = 0; index < sizeof(carried) / sizeof(carried[0]); index++) {
        xpc_object_t old = xpc_copy(profile);
        xpc_dictionary_set_value(old, carried[index], NULL);
        status = jbinfo_validate_profile_requirements(old, requirements, requirementsSize, &invalidField);
        expect(status != 0 && invalidField && strcmp(invalidField, carried[index]) == 0,
               "requirements of a newer BaseBin",
               status,
               invalidField);
        free(invalidField);
        status = jbinfo_initialize_migrated_profile(old, &invalidField);
        expect(status != 0 && invalidField && strcmp(invalidField, carried[index]) == 0,
               "hand-over from an older launchd",
               status,
               invalidField);
        free(invalidField);
        xpc_release(old);
    }
    free(gSystemInfo.jailbreakInfo.rootPath);
    xpc_release(copy);
    xpc_release(profile);
    xpc_release(found);
}

int main(int argc, char *argv[]) {
    char requirements[0x4000];
    FILE *file = argc == 2 ? fopen(argv[1], "r") : NULL;
    size_t requirementsSize = file ? fread(requirements, 1, sizeof(requirements), file) : 0;
    if (file)
        fclose(file);

    gPrimitives.kreadbuf = kreadbuf;
    test_missing_fields(false);
    test_missing_fields(true);
    test_wrong_values();
    test_fixed_fields();
    test_measured_layouts();
    test_measured_map_layouts();
    test_measured_txm_layouts();
    test_measured_signature_path();
    test_measured_page_table_facts();
    test_measured_trust_cache_node();
#ifdef __arm64e__
    test_measured_ppl_layouts();
#endif
    test_darwin_version_handling();
    test_hand_over(requirements, requirementsSize);
    return gFailures != 0;
}
