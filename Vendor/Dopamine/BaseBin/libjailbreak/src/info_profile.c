#include "info_profile.h"
#include "info_internal.h"
#include "primitives.h"
#include "pte.h"

#include <errno.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Offsets into a kernel structure are smaller than this. */
#define STRUCT_OFFSET_LIMIT 0x2000

struct system_info gSystemInfo = {0};

enum field_type { TYPE_UINT64, TYPE_UINT32, TYPE_BOOL, TYPE_DOUBLE, TYPE_STRING };

enum field_origin { ORIGIN_FOUND = 1, ORIGIN_LIVE = 2, ORIGIN_FIXED = 4, ORIGIN_SETTING = 8 };

enum field_need { OPTIONAL, NEEDED };

struct field {
    const char *name;
    uint16_t offset;
    uint8_t type;
    uint8_t origin;
    uint8_t need;
    uint8_t alignment;
    bool handedOver;
};

#define FIELD_TYPE(path) \
    _Generic(((struct system_info *)0)->path, \
        uint64_t: TYPE_UINT64, \
        uint32_t: TYPE_UINT32, \
        bool: TYPE_BOOL, \
        double: TYPE_DOUBLE, \
        char *: TYPE_STRING)

static const struct field gFields[] = {
#define KVERSION(name, need) \
    {"xnuVersion." #name, offsetof(struct system_info, xnuVersion.name), TYPE_UINT64, ORIGIN_FIXED, need, 1, false},
#define KFIELD(type, group, name, origin, need, alignment) \
    {#group "." #name, \
     offsetof(struct system_info, group.name), \
     FIELD_TYPE(group.name), \
     ORIGIN_##origin, \
     need, \
     alignment, \
     JBINFO_IS_HANDED_OVER_##origin},
#include "info_fields.h"
};

#define FOR_EACH_FIELD(field) \
    for (const struct field *field = gFields; field < gFields + sizeof(gFields) / sizeof(gFields[0]); field++)

static uint64_t field_value(const struct system_info *info, const struct field *field) {
    const void *value = (const char *)info + field->offset;
    switch ((enum field_type)field->type) {
        case TYPE_UINT64:
            return *(const uint64_t *)value;
        case TYPE_UINT32:
            return *(const uint32_t *)value;
        case TYPE_BOOL:
            return *(const bool *)value;
        case TYPE_DOUBLE:
            return *(const double *)value != 0;
        case TYPE_STRING:
            return *(char *const *)value != NULL;
    }
}

static void field_save(const struct system_info *info, const struct field *field, xpc_object_t profile) {
    const void *value = (const char *)info + field->offset;
    switch ((enum field_type)field->type) {
        case TYPE_UINT64:
        case TYPE_UINT32:
            xpc_dictionary_set_uint64(profile, field->name, field_value(info, field));
            break;
        case TYPE_BOOL:
            xpc_dictionary_set_bool(profile, field->name, *(const bool *)value);
            break;
        case TYPE_DOUBLE:
            xpc_dictionary_set_double(profile, field->name, *(const double *)value);
            break;
        case TYPE_STRING:
            if (*(char *const *)value)
                xpc_dictionary_set_string(profile, field->name, *(char *const *)value);
            break;
    }
}

/* A value that is missing is zero. Returns 0, or ERANGE for one that does not fit. */
static int field_load(struct system_info *info, const struct field *field, xpc_object_t profile) {
    void *value = (char *)info + field->offset;
    switch ((enum field_type)field->type) {
        case TYPE_UINT64:
            *(uint64_t *)value = xpc_dictionary_get_uint64(profile, field->name);
            return 0;
        case TYPE_UINT32: {
            uint64_t number = xpc_dictionary_get_uint64(profile, field->name);
            *(uint32_t *)value = (uint32_t)number;
            return number <= UINT32_MAX ? 0 : ERANGE;
        }
        case TYPE_BOOL:
            *(bool *)value = xpc_dictionary_get_bool(profile, field->name);
            return 0;
        case TYPE_DOUBLE:
            *(double *)value = xpc_dictionary_get_double(profile, field->name);
            return 0;
        case TYPE_STRING: {
            const char *string = xpc_dictionary_get_string(profile, field->name);
            if (!string)
                return 0;
            char *copy = strdup(string);
            if (!copy)
                return ENOMEM;
            free(*(char **)value);
            *(char **)value = copy;
            return 0;
        }
    }
}

static int fail(int status, const char *name, const char **fieldOut) {
    if (fieldOut)
        *fieldOut = name;
    return status;
}

/* Checks each field of these origins by what the table says about it. */
static int check_fields(const struct system_info *info, unsigned origins, const char **fieldOut) {
    FOR_EACH_FIELD(field) {
        if (!(field->origin & origins))
            continue;
        uint64_t value = field_value(info, field);
        if (field->need == NEEDED && value == 0)
            return fail(ENOTSUP, field->name, fieldOut);
        if (value % field->alignment != 0)
            return fail(ERANGE, field->name, fieldOut);
        if (strncmp(field->name, "kernelStruct.", strlen("kernelStruct.")) == 0 && value >= STRUCT_OFFSET_LIMIT)
            return fail(ERANGE, field->name, fieldOut);
    }
    return 0;
}

/* The rules that involve more than one field. */
static int check_layout(const struct system_info *info, const char **fieldOut) {
    if (info->kernelSymbol.sptm_args) {
        if (!info->kernelConstant.staticSptmBase)
            return fail(ENOTSUP, jbinfo_name(kernelConstant.staticSptmBase), fieldOut);
        if (!info->kernelConstant.staticTxmBase)
            return fail(ENOTSUP, jbinfo_name(kernelConstant.staticTxmBase), fieldOut);
        if (!info->kernelSymbol.txm_trustcache_root)
            return fail(ENOTSUP, jbinfo_name(kernelSymbol.txm_trustcache_root), fieldOut);
    } else {
        if (info->kernelConstant.staticSptmBase || info->kernelConstant.staticTxmBase)
            return fail(ENOTSUP, jbinfo_name(kernelSymbol.sptm_args), fieldOut);
        if (!info->kernelSymbol.ppl_trust_cache_rt)
            return fail(ENOTSUP, jbinfo_name(kernelSymbol.ppl_trust_cache_rt), fieldOut);
    }

    if (!info->kernelStruct.proc_ro.t_flags_ro && !info->kernelStruct.task.flags)
        return fail(ENOTSUP, jbinfo_name(kernelStruct.task.flags), fieldOut);

    uint32_t size = info->kernelStruct.trustcache.struct_size;
    if (info->kernelStruct.trustcache.prevptr && info->kernelStruct.trustcache.prevptr + sizeof(uint64_t) > size)
        return fail(ERANGE, jbinfo_name(kernelStruct.trustcache.prevptr), fieldOut);
    if (info->kernelStruct.trustcache.type + sizeof(uint8_t) > size)
        return fail(ERANGE, jbinfo_name(kernelStruct.trustcache.type), fieldOut);
    if (info->kernelStruct.trustcache.size && info->kernelStruct.trustcache.size + sizeof(uint64_t) > size)
        return fail(ERANGE, jbinfo_name(kernelStruct.trustcache.size), fieldOut);
    if (info->kernelStruct.trustcache.fileptr + sizeof(uint64_t) > size)
        return fail(ERANGE, jbinfo_name(kernelStruct.trustcache.fileptr), fieldOut);
    return 0;
}

static int load_found_fields(struct system_info *info, xpc_object_t found, const char **fieldOut) {
    if (fieldOut)
        *fieldOut = NULL;
    if (!found || xpc_get_type(found) != XPC_TYPE_DICTIONARY)
        return EINVAL;
    FOR_EACH_FIELD(field) {
        if (field->origin != ORIGIN_FOUND)
            continue;
        int status = field_load(info, field, found);
        if (status != 0)
            return fail(status, field->name, fieldOut);
    }
    return 0;
}

/* What it takes to translate an address. T1SZ_BOOT has to leave bits for a level 1 table. */
static int check_translation(const struct system_info *info, const char **fieldOut) {
    if (!info->kernelConstant.staticBase)
        return fail(ENOTSUP, jbinfo_name(kernelConstant.staticBase), fieldOut);
    if (!info->kernelConstant.T1SZ_BOOT)
        return fail(ENOTSUP, jbinfo_name(kernelConstant.T1SZ_BOOT), fieldOut);
    if (info->kernelConstant.T1SZ_BOOT >= 64 - ARM_16K_TT_L1_SHIFT)
        return fail(ERANGE, jbinfo_name(kernelConstant.T1SZ_BOOT), fieldOut);
    return 0;
}

int jbinfo_begin(xpc_object_t found, uint64_t kernelBase, uint64_t kernelTTEP, const char **fieldOut) {
    struct system_info info = gSystemInfo;
    int status = load_found_fields(&info, found, fieldOut);
    if (status == 0)
        status = check_translation(&info, fieldOut);
    if (status != 0)
        return status;
    if (kernelBase < info.kernelConstant.staticBase)
        return fail(ERANGE, jbinfo_name(kernelConstant.slide), fieldOut);
    info.kernelConstant.slide = kernelBase - info.kernelConstant.staticBase;
    info.kernelConstant.cpuTTEP = kernelTTEP;
    gSystemInfo = info;
    return 0;
}

int jbinfo_read_firmware_bases(uint64_t sptmArguments, uint64_t *sptmBaseOut, uint64_t *txmBaseOut) {
    uint64_t arguments = 0;
    uint64_t debugHeader = 0;
    int status = kreadbuf(kconstant(slide) + sptmArguments, &arguments, sizeof(arguments));
    if (status == 0)
        status = arguments ? kreadbuf(arguments + 0x60, &debugHeader, sizeof(debugHeader)) : EPROTO;
    if (status == 0)
        status = debugHeader ? kreadbuf(debugHeader + 0x10, sptmBaseOut, sizeof(*sptmBaseOut)) : EPROTO;
    if (status == 0)
        status = kreadbuf(debugHeader + 0x20, txmBaseOut, sizeof(*txmBaseOut));
    return status;
}

/* SPTM/TXM slides are not guaranteed to be positive: on A13 iOS 27 they are
 * loaded below their static Mach-O base. Verify the live and static bases are
 * canonical, page-aligned kernel addresses with a sane signed slide. */
static int firmware_slide_valid(uint64_t liveBase, uint64_t staticBase) {
    if (!liveBase && !staticBase)
        return 1; /* PPL/APRR targets have no SPTM/TXM image. */
    if (!liveBase || !staticBase)
        return 0;
    if ((liveBase >> 48) != 0xffffULL || (staticBase >> 48) != 0xffffULL)
        return 0;
    uint64_t delta = liveBase - staticBase;
    if ((delta & 0x3fffULL) != 0)
        return 0;
    int64_t signedDelta = (int64_t)delta;
    if (signedDelta < -0x200000000LL || signedDelta > 0x200000000LL)
        return 0;
    return 1;
}

static int read_live_fields(struct system_info *info, const char **fieldOut) {
    uint64_t slide = info->kernelConstant.slide;
    info->kernelConstant.virtBase = kread64(slide + info->kernelSymbol.gVirtBase);
    info->kernelConstant.physBase = kread64(slide + info->kernelSymbol.gPhysBase);
    info->kernelConstant.physSize = kread64(slide + info->kernelSymbol.gPhysSize);
    if (info->kernelConstant.physBase > UINT64_MAX - info->kernelConstant.physSize)
        return fail(ERANGE, jbinfo_name(kernelConstant.physSize), fieldOut);

    if (info->kernelSymbol.sptm_args) {
        int status = jbinfo_read_firmware_bases(info->kernelSymbol.sptm_args,
                                                &info->kernelConstant.sptmBase,
                                                &info->kernelConstant.txmBase);
        if (status != 0)
            return fail(status, jbinfo_name(kernelSymbol.sptm_args), fieldOut);
    }
    if (!firmware_slide_valid(info->kernelConstant.sptmBase,
                              info->kernelConstant.staticSptmBase))
        return fail(ERANGE, jbinfo_name(kernelConstant.sptmBase), fieldOut);
    if (!firmware_slide_valid(info->kernelConstant.txmBase,
                              info->kernelConstant.staticTxmBase))
        return fail(ERANGE, jbinfo_name(kernelConstant.txmBase), fieldOut);
    return check_fields(info, ORIGIN_LIVE, fieldOut);
}

int jbinfo_build(xpc_object_t found, const char **fieldOut) {
    struct system_info info = {
        .jailbreakInfo = gSystemInfo.jailbreakInfo,
        .jailbreakSettings = gSystemInfo.jailbreakSettings,
        .kernelConstant.slide = kconstant(slide),
        .kernelConstant.cpuTTEP = kconstant(cpuTTEP),
    };
    int status = load_found_fields(&info, found, fieldOut);
    if (status != 0)
        return status;
    if (!gPrimitives.kreadbuf || !kconstant(cpuTTEP))
        return ENXIO;
    if (info.kernelConstant.staticBase != kconstant(staticBase))
        return fail(ERANGE, jbinfo_name(kernelConstant.staticBase), fieldOut);
    jbinfo_set_fixed_fields(&info);

    status = check_translation(&info, fieldOut);
    if (status == 0)
        status = check_fields(&info, ORIGIN_FOUND | ORIGIN_FIXED, fieldOut);
    if (status == 0)
        status = check_layout(&info, fieldOut);
    if (status == 0)
        status = read_live_fields(&info, fieldOut);
    if (status == 0)
        gSystemInfo = info;
    return status;
}

xpc_object_t jbinfo_get_serialized(void) {
    xpc_object_t profile = xpc_dictionary_create_empty();
    FOR_EACH_FIELD(field) field_save(&gSystemInfo, field, profile);
    return profile;
}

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

int jbinfo_initialize_migrated_profile(xpc_object_t profile, char **invalidFieldOut) {
    if (invalidFieldOut)
        *invalidFieldOut = NULL;
    if (!profile || xpc_get_type(profile) != XPC_TYPE_DICTIONARY)
        return EINVAL;

    FOR_EACH_FIELD(field) {
        if (!field->handedOver)
            continue;
        int status = jbinfo_validate_profile_field(profile, field->name, strlen(field->name), invalidFieldOut);
        if (status != 0)
            return status;
    }

    FOR_EACH_FIELD(field) {
        int status = field_load(&gSystemInfo, field, profile);
        if (status != 0) {
            if (invalidFieldOut)
                *invalidFieldOut = strdup(field->name);
            return status;
        }
    }
    jbinfo_set_fixed_fields(&gSystemInfo);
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

    static const char header[] = JBINFO_PROFILE_HEADER "\n";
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
