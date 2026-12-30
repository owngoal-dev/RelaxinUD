/* Runs libjailbreak's info.c and info_profile.c against a made-up kernel. See check-kernel-info.py. */
#include "info_internal.h"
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

struct kernel_primitives gPrimitives;

static bool gKernelIsDead;
static int gFailures;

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
    strcpy(name->release, "23.2.0");
    strcpy(name->version, "Darwin Kernel Version 23.2.0: root:xnu-10002.62.3~1/RELEASE_ARM64_T8120");
    return 0;
}

int sysctlbyname(const char *name, void *value, size_t *size, void *newValue, size_t newSize) {
    (void)name, (void)newValue, (void)newSize;
    memset(value, 0, *size);
    return 0;
}

/* Every pointer and size in this kernel is the same. That is enough to tell read from not read. */
int kreadbuf(uint64_t address, void *output, size_t size) {
    uint64_t value = address && !gKernelIsDead ? LIVE_VALUE : 0;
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
        xpc_dictionary_set_uint64(found, jbinfo_name(kernelConstant.staticSptmBase), LIVE_VALUE - 0x1000);
        xpc_dictionary_set_uint64(found, jbinfo_name(kernelConstant.staticTxmBase), LIVE_VALUE - 0x2000);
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
    xpc_dictionary_set_uint64(found, jbinfo_name(kernelConstant.staticTxmBase), LIVE_VALUE + 0x4000);
    expect_failure("TXM below its static base", found, ERANGE, "kernelConstant.txmBase");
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
    test_hand_over(requirements, requirementsSize);
    return gFailures != 0;
}
