#include "info.h"
#include "info_profile_fields.h"
#include "primitives.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

struct system_info gSystemInfo = {0};

static int jbinfo_validate_profile_field(xpc_object_t profile,
                                         const char *field,
                                         size_t fieldLength,
                                         char **invalidFieldOut) {
    char *fieldCopy = strndup(field, fieldLength);
    if (!fieldCopy)
        return ENOMEM;

    xpc_object_t value = xpc_dictionary_get_value(profile, fieldCopy);
    int status = value && xpc_get_type(value) == XPC_TYPE_UINT64 ? 0 : ENOTSUP;
    if (status != 0 && invalidFieldOut) {
        *invalidFieldOut = fieldCopy;
    } else {
        free(fieldCopy);
    }
    return status;
}

static int jbinfo_validate_serialized_profile(xpc_object_t profile, char **invalidFieldOut) {
    if (invalidFieldOut)
        *invalidFieldOut = NULL;
    if (!profile || xpc_get_type(profile) != XPC_TYPE_DICTIONARY)
        return EINVAL;

#define JBINFO_VALIDATE_COMPILED_FIELD(name) \
    do { \
        int status = jbinfo_validate_profile_field(profile, #name, sizeof(#name) - 1, invalidFieldOut); \
        if (status != 0) \
            return status; \
    } while (0);
    JBINFO_MIGRATION_PROFILE_FIELDS(JBINFO_VALIDATE_COMPILED_FIELD)
#undef JBINFO_VALIDATE_COMPILED_FIELD
    return 0;
}

int jbinfo_validate_profile_requirements(xpc_object_t profile,
                                         const void *requirements,
                                         size_t requirementsSize,
                                         char **invalidFieldOut) {
    if (invalidFieldOut)
        *invalidFieldOut = NULL;
    if (!profile || xpc_get_type(profile) != XPC_TYPE_DICTIONARY || !requirements)
        return EINVAL;

    static const char header[] = JBINFO_PROFILE_REQUIREMENTS_HEADER "\n";
    if (requirementsSize < sizeof(header) - 1 || memcmp(requirements, header, sizeof(header) - 1) != 0)
        return EPROTO;

    const char *bytes = requirements;
    size_t offset = sizeof(header) - 1;
    if (offset == requirementsSize)
        return EPROTO;
    while (offset < requirementsSize) {
        const char *line = bytes + offset;
        const char *newline = memchr(line, '\n', requirementsSize - offset);
        if (!newline)
            return EPROTO;

        size_t lineLength = (size_t)(newline - line);
        static const char typePrefix[] = "uint64 ";
        if (lineLength <= sizeof(typePrefix) - 1 || memcmp(line, typePrefix, sizeof(typePrefix) - 1) != 0)
            return EPROTO;

        const char *field = line + sizeof(typePrefix) - 1;
        size_t fieldLength = lineLength - (sizeof(typePrefix) - 1);
        if (memchr(field, '\0', fieldLength))
            return EPROTO;

        int status = jbinfo_validate_profile_field(profile, field, fieldLength, invalidFieldOut);
        if (status != 0)
            return status;
        offset += lineLength + 1;
    }
    return 0;
}

void jbinfo_initialize_dynamic_offsets(xpc_object_t xoffsetDict) {
    SYSTEM_INFO_DESERIALIZE(xoffsetDict);
}

static void jbinfo_initialize_derived_constants(void) {
    gSystemInfo.kernelConstant.base = kconstant(staticBase) + kconstant(slide);
    gSystemInfo.kernelConstant.sptmSlide = kconstant(sptmBase) >= kconstant(staticSptmBase)
        ? kconstant(sptmBase) - kconstant(staticSptmBase)
        : 0;
    gSystemInfo.kernelConstant.txmSlide = kconstant(txmBase) >= kconstant(staticTxmBase)
        ? kconstant(txmBase) - kconstant(staticTxmBase)
        : 0;
}

void jbinfo_initialize_boot_constants(void) {
    gSystemInfo.kernelConstant.virtBase = kread64(ksymbol(gVirtBase));
    //gSystemInfo.kernelConstant.virtSize = ...;
    gSystemInfo.kernelConstant.physBase = kread64(ksymbol(gPhysBase));
    gSystemInfo.kernelConstant.physSize = kread64(ksymbol(gPhysSize));
    gSystemInfo.kernelConstant.cpuTTEP = kread64(ksymbol(cpu_ttep));

    uint64_t sptmArgsSymbol = ksymbol(sptm_args);
    if (sptmArgsSymbol) {
        uint64_t sptmArgs = kread64(sptmArgsSymbol);
        uint64_t debugHeader = sptmArgs ? kread64(sptmArgs + 0x60) : 0;
        gSystemInfo.kernelConstant.sptmBase = debugHeader ? kread64(debugHeader + 0x10) : 0;
        gSystemInfo.kernelConstant.txmBase = debugHeader ? kread64(debugHeader + 0x20) : 0;
    }
    jbinfo_initialize_derived_constants();
}

int jbinfo_initialize_migrated_profile(xpc_object_t profile, char **invalidFieldOut) {
    int status = jbinfo_validate_serialized_profile(profile, invalidFieldOut);
    if (status != 0)
        return status;

    SYSTEM_INFO_DESERIALIZE(profile);
    jbinfo_initialize_derived_constants();
    jbinfo_initialize_hardcoded_offsets();
    return 0;
}

xpc_object_t jbinfo_get_serialized(void) {
    xpc_object_t systemInfo = xpc_dictionary_create_empty();
    SYSTEM_INFO_SERIALIZE(systemInfo);
    return systemInfo;
}
