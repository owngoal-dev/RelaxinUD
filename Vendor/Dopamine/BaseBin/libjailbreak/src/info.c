#include "info_internal.h"
#include "machine_info.h"

#include <errno.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <xpc/xpc.h>

static bool parse_decimal_component(const char *cursor, uint64_t *valueOut, const char **nextOut) {
    if (!cursor || !valueOut || !nextOut || *cursor < '0' || *cursor > '9')
        return false;

    errno = 0;
    char *end = NULL;
    unsigned long long value = strtoull(cursor, &end, 10);
    if (errno != 0 || end == cursor)
        return false;

    *valueOut = (uint64_t)value;
    *nextOut = end;
    return true;
}

bool jbinfo_parse_darwin_version(const char *release, struct darwin_version_info *versionOut) {
    if (!release || !versionOut)
        return false;

    struct darwin_version_info parsed = {0};
    const char *cursor = release;
    if (!parse_decimal_component(cursor, &parsed.major, &cursor) || *cursor != '.')
        return false;
    cursor++;

    if (!parse_decimal_component(cursor, &parsed.minor, &cursor))
        return false;

    if (*cursor == '.') {
        cursor++;
        if (!parse_decimal_component(cursor, &parsed.patch, &cursor))
            return false;
    }

    if (*cursor != '\0')
        return false;

    *versionOut = parsed;
    return true;
}

static int darwin_version_compare(struct darwin_version_info version, uint64_t major, uint64_t minor, uint64_t patch) {
    if (version.major != major)
        return version.major < major ? -1 : 1;
    if (version.minor != minor)
        return version.minor < minor ? -1 : 1;
    if (version.patch != patch)
        return version.patch < patch ? -1 : 1;
    return 0;
}

static bool darwin_version_at_least(bool valid,
                                    struct darwin_version_info version,
                                    uint64_t major,
                                    uint64_t minor,
                                    uint64_t patch) {
    return valid && darwin_version_compare(version, major, minor, patch) >= 0;
}

static bool darwin_version_equals(bool valid,
                                  struct darwin_version_info version,
                                  uint64_t major,
                                  uint64_t minor,
                                  uint64_t patch) {
    return valid && darwin_version_compare(version, major, minor, patch) == 0;
}

bool jbinfo_parse_xnu_version(const char *kernelVersion, struct xnu_version_info *versionOut) {
    if (!kernelVersion || !versionOut)
        return false;

    const char *cursor = strstr(kernelVersion, "xnu-");
    if (!cursor)
        return false;
    cursor += sizeof("xnu-") - 1;

    struct xnu_version_info parsed = {0};
    while (parsed.componentCount < 5) {
        char *end = NULL;
        uint64_t component = strtoull(cursor, &end, 10);
        if (end == cursor)
            return false;
        parsed.components[parsed.componentCount++] = component;
        if (*end != '.') {
            cursor = end;
            break;
        }
        cursor = end + 1;
    }

    if ((parsed.componentCount != 3 && parsed.componentCount != 5) || (*cursor != '~' && *cursor != '/'))
        return false;

    if (*cursor == '~') {
        char *end = NULL;
        parsed.revision = strtoull(cursor + 1, &end, 10);
        if (end == cursor + 1)
            return false;
    }

    // Legacy three-component builds historically place the tilde revision in
    // the fourth comparison component. Five-component builds retain all five
    // explicit components and keep the tilde revision separate.
    if (parsed.componentCount == 3)
        parsed.components[3] = parsed.revision;

    *versionOut = parsed;
    return true;
}

void jbinfo_set_fixed_fields(struct system_info *info) {
    struct utsname name = {0};
    struct darwin_version_info darwinVersion = {0};
    bool hasDarwinVersion = false;
    struct xnu_version_info xnuVersion = {0};
    if (uname(&name) == 0) {
        hasDarwinVersion = jbinfo_parse_darwin_version(name.release, &darwinVersion);
        jbinfo_parse_xnu_version(name.version, &xnuVersion);
    }
    info->xnuVersion = xnuVersion;
    uint64_t xnuMajor = xnuVersion.components[0];
    uint64_t xnuMinor = xnuVersion.components[1];
    uint64_t xnuPatch = xnuVersion.components[2];

    uint32_t cpuFamily = 0;
    size_t cpuFamilySize = sizeof(cpuFamily);
    sysctlbyname("hw.cpufamily", &cpuFamily, &cpuFamilySize, NULL, 0);

    bool hasJitbox = (cpuFamily == CPUFAMILY_ARM_BLIZZARD_AVALANCHE || // A15
                      cpuFamily == CPUFAMILY_ARM_EVEREST_SAWTOOTH ||   // A16
                      cpuFamily == CPUFAMILY_ARM_COLL);                // A17

    uint32_t taskJitboxAdjust = 0x0;
    if (hasJitbox) {
        taskJitboxAdjust = 0x10;
        if (darwin_version_at_least(hasDarwinVersion, darwinVersion, 22, 0, 0)) {
            // In iOS 16, there is a new jitbox related attribute
            taskJitboxAdjust = 0x18;
        }
    }

    uint32_t pmapEl2Adjust = ((info->kernelConstant.kernel_el == 2) ? 8 : 0);

    info->kernelConstant.PVH_HIGH_FLAGS = 0x7F40000000000000LL;
    info->kernelConstant.TFRO_PLATFORM = 0x400;

    info->kernelStruct.IOSurface.memoryDescriptor = 0x38;
    info->kernelStruct.IOMachPort.object = 0;

    // proc
    info->kernelStruct.proc.list_next = 0x0;
    info->kernelStruct.proc.task = 0x10;
    info->kernelStruct.proc.pptr = 0x18;
    info->kernelStruct.proc.pid = 0x68;

    // filedesc
    info->kernelStruct.filedesc.ofiles_start = 0x20;

    // fileproc / fileglob
    info->kernelStruct.fileproc.glob = 0x10;
    info->kernelStruct.fileglob.data = 0x38;

    // task
    info->kernelStruct.task.map = 0x28;

    // ipc_space
    info->kernelStruct.ipc_space.table = 0x20;
    info->kernelStruct.ipc_space.table_uses_smr = false;

    // ipc_entry
    info->kernelStruct.ipc_entry.object = 0x0;
    info->kernelStruct.ipc_entry.struct_size = 0x18;

    // vm_map
    info->kernelStruct.vm_map.hdr = 0x10;
    info->kernelStruct.vm_map.flags_switch_protect = 4;
    info->kernelStruct.vm_map.flags_cs_debugged = 15;

    // pmap
    info->kernelStruct.pmap.tte = 0x0;
    info->kernelStruct.pmap.ttep = 0x8;
#ifdef __arm64e__
    info->kernelStruct.pmap.pmap_cs_main = 0x90 + pmapEl2Adjust;
    info->kernelStruct.pmap.txm_addr_space = 0;
    info->kernelStruct.pmap.sw_asid = 0xBE + pmapEl2Adjust;
    info->kernelStruct.pmap.wx_allowed = 0xC2 + pmapEl2Adjust;
#else
    info->kernelStruct.pmap.sw_asid = 0x96;
    info->kernelStruct.pmap.wx_allowed = 0;
#endif

#ifdef __arm64e__
    // pmap_cs_region
    info->kernelStruct.pmap_cs_region.pmap_cs_region_next = 0x0;
    info->kernelStruct.pmap_cs_region.pmap_cs_region_right = 0x8;
    info->kernelStruct.pmap_cs_region.cd_entry = 0x28;

    // pmap_cs_code_directory
    info->kernelStruct.pmap_cs_code_directory.pmap_cs_code_directory_next = 0x0;
    info->kernelStruct.pmap_cs_code_directory.signing_identifier = 0x0;
    info->kernelStruct.pmap_cs_code_directory.team_identifier = 0x0;
    info->kernelStruct.pmap_cs_code_directory.main_binary = 0x50;
    info->kernelStruct.pmap_cs_code_directory.trust = 0x9C;
#endif

    // pt_desc
    info->kernelStruct.pt_desc.pmap = 0x10;
    info->kernelStruct.pt_desc.va = 0x18;
    info->kernelStruct.pt_desc.ptd_info = info->kernelStruct.pt_desc.va
        + (info->kernelConstant.PT_INDEX_MAX * sizeof(uint64_t));

    // vm_map_header
    info->kernelStruct.vm_map_header.first = 0x8;
    info->kernelStruct.vm_map_header.nentries = 0x20;

    // vm_map_entry
    info->kernelStruct.vm_map_entry.links = 0x0;
    info->kernelStruct.vm_map_entry.flags = 0x48;
    info->kernelStruct.vm_map_entry.flags_prot = 7;
    info->kernelStruct.vm_map_entry.flags_maxprot = 11;

    // vm_map_links
    info->kernelStruct.vm_map_links.next = 0x8;
    info->kernelStruct.vm_map_links.min = 0x10;
    info->kernelStruct.vm_map_links.max = 0x18;

    // ucred
    info->kernelStruct.ucred.rw = 0x0;
    info->kernelStruct.ucred.ref = 0x10;
    uint32_t ucred_cr_posix = 0x18;
    info->kernelStruct.ucred.uid = ucred_cr_posix + 0x0;
    info->kernelStruct.ucred.ruid = ucred_cr_posix + 0x4;
    info->kernelStruct.ucred.svuid = ucred_cr_posix + 0x8;
    info->kernelStruct.ucred.groups = ucred_cr_posix + 0x10;
    info->kernelStruct.ucred.rgid = ucred_cr_posix + 0x50;
    info->kernelStruct.ucred.svgid = ucred_cr_posix + 0x54;
    info->kernelStruct.ucred.label = 0x78;
    info->kernelStruct.ucred.audit_session = 0x80;

    if (!darwin_version_at_least(hasDarwinVersion, darwinVersion, 21, 0, 0))
        return;

    // iOS 15+
    // proc
    info->kernelStruct.proc.svuid = 0x3C;
    info->kernelStruct.proc.svgid = 0x40;
    info->kernelStruct.proc.ucred = 0xD8;
    info->kernelStruct.proc.fd = 0xE0;
    info->kernelStruct.proc.flag = 0x1BC;
    info->kernelStruct.proc.textvp = 0x2A8;
    info->kernelStruct.proc.csflags = 0x300;

    // task
#ifdef __arm64e__
    info->kernelStruct.task.task_can_transfer_memory_ownership = 0x5B0 + taskJitboxAdjust;
#else
    info->kernelStruct.task.task_can_transfer_memory_ownership = 0x590;
#endif

    // ipc_port
    info->kernelStruct.ipc_port.kobject = 0x58;

    // vm_map
    info->kernelStruct.vm_map.flags = 0x11C;

    // trustcache
    info->kernelStruct.trustcache.nextptr = 0x0;
    info->kernelStruct.trustcache.fileptr = 0x8;
    info->kernelStruct.trustcache.struct_size = 0x10;

    if (!darwin_version_at_least(hasDarwinVersion, darwinVersion, 21, 2, 0))
        return;

    // iOS 15.2+
    // proc
    info->kernelStruct.proc.ucred = 0x0;   // Moved to proc_ro
    info->kernelStruct.proc.csflags = 0x0; // Moved to proc_ro
    info->kernelStruct.proc.proc_ro = 0x20;
    info->kernelStruct.proc.svuid = 0x44;
    info->kernelStruct.proc.svgid = 0x48;
    info->kernelStruct.proc.fd = 0xD8;
    info->kernelStruct.proc.flag = 0x264;
    info->kernelStruct.proc.textvp = 0x358;

    // proc_ro
    info->kernelStruct.proc_ro.exists = true;
    info->kernelStruct.proc_ro.csflags = 0x1C;
    info->kernelStruct.proc_ro.ucred = 0x20;
    info->kernelStruct.proc_ro.task_tokens = 0x40;

    // task_token_ro_data
    info->kernelStruct.task_token_ro_data.audit_token = 0x8;

    // ucred_rw
    info->kernelStruct.ucred_rw.exists = true;
    info->kernelStruct.ucred_rw.weak_ref = 0x18;

    // task
#ifdef __arm64e__
    info->kernelStruct.task.task_can_transfer_memory_ownership = 0x580 + taskJitboxAdjust;
#else
    info->kernelStruct.task.task_can_transfer_memory_ownership = 0x560;
#endif

    if (!darwin_version_at_least(hasDarwinVersion, darwinVersion, 21, 4, 0))
        return;

    // iOS 15.4+
    // proc
    info->kernelStruct.proc.textvp = 0x350;

    // vm_map
    info->kernelStruct.vm_map.flags = 0x94;

    // ipc_port
    info->kernelStruct.ipc_port.kobject = 0x48;

    if (!darwin_version_at_least(hasDarwinVersion, darwinVersion, 22, 0, 0))
        return;

    // iOS 16+
    info->kernelConstant.smrBase = 3;

    // proc
    info->kernelStruct.proc.task = 0x0; // Removed, task is now at (proc + sizeof(proc))
    info->kernelStruct.proc.pptr = 0x10;
    info->kernelStruct.proc.proc_ro = 0x18;
    info->kernelStruct.proc.svuid = 0x3C;
    info->kernelStruct.proc.svgid = 0x40;
    info->kernelStruct.proc.pid = 0x60;
    info->kernelStruct.proc.fd = 0xD0;
    info->kernelStruct.proc.flag = 0x25C;
    info->kernelStruct.proc.textvp = 0x350;
    // Layout changes begin with the XNU 10063 and 12377 families.
    info->kernelStruct.proc.memstat_state = xnuMajor >= 12377 ? 0x6BC : (xnuMajor >= 10063 ? 0x6B4 : 0x6A4);

    // proc_ro
    info->kernelStruct.proc_ro.syscall_filter_mask = 0x28;
    info->kernelStruct.proc_ro.mach_trap_filter_mask = 0x68;
    info->kernelStruct.proc_ro.mach_kobj_filter_mask = 0x70;

    // filedesc
    info->kernelStruct.filedesc.ofiles_start = 0x28;

    // task
#ifdef __arm64e__
    info->kernelStruct.task.task_can_transfer_memory_ownership = 0x548 + taskJitboxAdjust;
    info->kernelStruct.task.flags = 0x3b8 + taskJitboxAdjust;
#else
    info->kernelStruct.task.task_can_transfer_memory_ownership = 0x528;
    info->kernelStruct.task.flags = 0x3a0;
#endif

    // vm_map
    info->kernelStruct.vm_map.flags = 0xB4;

    // vm_map_entry
    info->kernelStruct.vm_map_entry.flags_xnu_user_debug = 28;

    // trustcache
    info->kernelStruct.trustcache.nextptr = 0x0;
    info->kernelStruct.trustcache.prevptr = 0x8;
    info->kernelStruct.trustcache.type = 0x10;
    info->kernelStruct.trustcache.size = 0x18;
    info->kernelStruct.trustcache.fileptr = 0x20;
    info->kernelStruct.trustcache.struct_size = 0x28;

    // pmap
#ifdef __arm64e__
    info->kernelStruct.pmap.sw_asid = 0xB6 + pmapEl2Adjust;
    info->kernelStruct.pmap.wx_allowed = 0xBA + pmapEl2Adjust;
#else
    info->kernelStruct.pmap.sw_asid = 0x8e;
    info->kernelStruct.pmap.wx_allowed = 0;
#endif

#ifdef __arm64e__
    // pmap_cs_code_directory
    info->kernelStruct.pmap_cs_code_directory.signing_identifier = 0x180;
    info->kernelStruct.pmap_cs_code_directory.team_identifier = 0x188;
    info->kernelStruct.pmap_cs_code_directory.main_binary = 0x190;
    info->kernelStruct.pmap_cs_code_directory.trust = 0x1DC;
#endif

    bool hasSmrIpcTable = darwin_version_at_least(hasDarwinVersion, darwinVersion, 22, 1, 0)
        && (xnuMajor > 8792 || (xnuMajor == 8792 && xnuMinor >= 42));
    if (!hasSmrIpcTable)
        return;

    // iOS 16.1+ (Excluding 16.1b1 - 16.1b3 on iOS and 16.1b1 - 16.1b4 on iPadOS)
    info->kernelStruct.ipc_space.table_uses_smr = true;

    // proc_ro
    info->kernelStruct.proc_ro.t_flags_ro = 0x78;

    if (!darwin_version_at_least(hasDarwinVersion, darwinVersion, 22, 3, 0))
        return;

    // iOS 16.3+
    info->kernelConstant.smrBase = 2;

    if (!darwin_version_at_least(hasDarwinVersion, darwinVersion, 22, 4, 0))
        return;

    // iOS 16.4+
    // proc
    info->kernelStruct.proc.flag = 0x454;
    info->kernelStruct.proc.textvp = 0x548;

#ifdef __arm64e__
    // pmap_cs_code_directory
    info->kernelStruct.pmap_cs_code_directory.trust = 0x1EC;
#endif

    if (darwin_version_equals(hasDarwinVersion, darwinVersion, 22, 4, 0)
        && info->kernelStruct.proc.struct_size != 0x730) { // iOS 16.4 beta 1-3
        info->kernelStruct.proc.flag = 0x25C;
        info->kernelStruct.proc.textvp = 0x350;
    }

    if (!darwin_version_at_least(hasDarwinVersion, darwinVersion, 23, 0, 0))
        return;

    // iOS 17+
    info->kernelStruct.IOSurface.memoryDescriptor = 0x40;
    info->kernelStruct.IOMachPort.object = 0x30;

    bool usesSPTM = info->kernelSymbol.libsptm_frame_table != 0;
    if (usesSPTM) {
        info->kernelConstant.PVH_HIGH_FLAGS = 0x7400000000000000ULL;
        // The types of the root tables, and of the other page tables, that the kernel counts
        info->kernelConstant.SPTM_NESTED_TYPES = 1ULL << 8 | 1ULL << 17 | 1ULL << 18 | 1ULL << 31;
        info->kernelConstant.SPTM_MAPPING_TYPES = 1ULL << 9 | 1ULL << 19 | 1ULL << 20 | 1ULL << 32;
        info->kernelStruct.sptm_frame.type = 0x2;
        info->kernelStruct.sptm_frame.level = 0x4;
        info->kernelStruct.sptm_frame.nested_refcnt = 0x6;
        info->kernelStruct.sptm_frame.mapping_refcnt = 0x8;
        info->kernelStruct.pt_desc.pmap = 0x0;
        info->kernelStruct.pt_desc.va = 0x8;
    }

    // pmap
    info->kernelStruct.pmap.sw_asid = 0xBE + pmapEl2Adjust;
    info->kernelStruct.pmap.wx_allowed = 0xC2 + pmapEl2Adjust;
    if (xnuMajor == 10002 || xnuMajor == 10063) {
        info->kernelStruct.pmap.txm_addr_space = 0xB0;
        info->kernelStruct.pmap.txm_trust_level = 0xB8;
        info->kernelStruct.txm_address_space.allows_invalid_code = 0x20;
        info->kernelStruct.txm_address_space.region_tree_root = 0x30;
        info->kernelStruct.txm_address_space.main_region = 0x40;
        info->kernelStruct.txm_region.code_signature = 0x20;
        info->kernelStruct.txm_region.left = 0x38;
        info->kernelStruct.txm_region.right = 0x40;
        info->kernelStruct.txm_code_signature.code_directory_bytes = 0x58;
        info->kernelStruct.txm_code_signature.fork_trust_pair = 0xC8;
        info->kernelStruct.vnode.ubc_info = 0x78;
        info->kernelStruct.ubc_info.cs_blobs = 0x50;
        info->kernelStruct.cs_blob.next = 0x0;
        info->kernelStruct.cs_blob.base_offset = 0x28;
        info->kernelStruct.cs_blob.csm_obj = 0xB8;
    }

    // vm_map
    info->kernelStruct.vm_map.flags = 0xC8;

    // ucred_rw
    info->kernelStruct.ucred_rw.weak_ref = 0x0;

    if (!darwin_version_at_least(hasDarwinVersion, darwinVersion, 23, 1, 0))
        return;

    // iOS 17.1+

    if (!darwin_version_at_least(hasDarwinVersion, darwinVersion, 23, 4, 0))
        return;

    // iOS 17.4+
    info->kernelStruct.IOSurface.memoryDescriptor = 0x30;
    if (usesSPTM)
        info->kernelConstant.PVH_HIGH_FLAGS = 0x7440000000000000ULL;

    if (!darwin_version_at_least(hasDarwinVersion, darwinVersion, 24, 0, 0))
        return;

    // iOS 18+
    info->kernelConstant.PVH_HIGH_FLAGS = usesSPTM ? 0x7440000000000000ULL : 0x7F10000000000000ULL;

    // pmap / txm_* (only used with SPTM)
    info->kernelStruct.pmap.txm_addr_space = 0xA8;
    info->kernelStruct.pmap.txm_trust_level = 0xB0;
    info->kernelStruct.txm_address_space.allows_invalid_code = 0x20;
    info->kernelStruct.txm_address_space.region_tree_root = 0x30;
    info->kernelStruct.txm_address_space.main_region = 0x40;
    info->kernelStruct.txm_region.code_signature = 0x20;
    info->kernelStruct.txm_region.left = 0x38;
    info->kernelStruct.txm_region.right = 0x40;
    info->kernelStruct.txm_code_signature.code_directory_bytes = 0x58;
    info->kernelStruct.txm_code_signature.fork_trust_pair = 0xC8;

    // vm_map
    info->kernelStruct.vm_map.flags = 0xD8;

    // task
#ifdef __arm64e__
    info->kernelStruct.task.task_can_transfer_memory_ownership = 0x568 + taskJitboxAdjust;
#else
    info->kernelStruct.task.task_can_transfer_memory_ownership = 0x548;
#endif

    bool hasNewTrustCacheLayout = xnuMajor > 11215
        || (xnuMajor == 11215 && (xnuMinor > 40 || (xnuMinor == 40 && xnuPatch >= 59)));
    if (!darwin_version_at_least(hasDarwinVersion, darwinVersion, 24, 1, 0) || !hasNewTrustCacheLayout)
        return;

    // iOS 18.1 beta 5+
    // No more prev, so everything after it shifted by 0x8
    info->kernelStruct.trustcache.prevptr = 0x0;
    info->kernelStruct.trustcache.type = 0x8;
    info->kernelStruct.trustcache.size = 0x10;
    info->kernelStruct.trustcache.fileptr = 0x18;
    info->kernelStruct.trustcache.struct_size = 0x20;

    if (!darwin_version_at_least(hasDarwinVersion, darwinVersion, 24, 4, 0))
        return;

    // iOS 18.4+
    info->kernelConstant.PVH_HIGH_FLAGS = usesSPTM ? 0x74C0000000000000ULL : 0x7F90000000000000ULL;

    // txm_code_signature
    info->kernelStruct.txm_code_signature.fork_trust_pair = 0xC9;

    // task
    if (hasJitbox) {
        // The jitbox part of task grew by another 0x8
        taskJitboxAdjust = 0x20;
    }
#ifdef __arm64e__
    info->kernelStruct.task.task_can_transfer_memory_ownership = 0x588 + taskJitboxAdjust;
#else
    info->kernelStruct.task.task_can_transfer_memory_ownership = 0x568;
#endif

    // p_original_ppid was removed from proc
    info->kernelStruct.proc.svuid = 0x38;
    info->kernelStruct.proc.svgid = 0x3C;
    // starting at p_puniqueid, everything is the same as before again

    // pid_t p_orig_ppid;
    // int p_orig_ppidversion;
    // ^ Was added right before csflags, so everything after it shifted by 0x8
    info->kernelStruct.proc_ro.csflags += 0x8;
    info->kernelStruct.proc_ro.ucred += 0x8;
    info->kernelStruct.proc_ro.syscall_filter_mask += 0x8;
    info->kernelStruct.proc_ro.mach_trap_filter_mask += 0x8;
    info->kernelStruct.proc_ro.mach_kobj_filter_mask += 0x8;
    info->kernelStruct.proc_ro.t_flags_ro += 0x8;
    info->kernelStruct.proc_ro.task_tokens += 0x8;

    if (!darwin_version_at_least(hasDarwinVersion, darwinVersion, 25, 0, 0))
        return;

    // iOS 26.0+
    info->kernelConstant.TFRO_PLATFORM = 0x80;

    // task
    info->kernelStruct.task.task_can_transfer_memory_ownership = 0x560 + taskJitboxAdjust;

    info->kernelConstant.PVH_HIGH_FLAGS = usesSPTM ? 0x74C0000000000000ULL : 0x7FC0000000000000ULL;

    // pmap / txm_address_space
    info->kernelStruct.pmap.txm_addr_space = 0x98;
    info->kernelStruct.pmap.txm_trust_level = 0xA0;
    info->kernelStruct.txm_address_space.allows_invalid_code = 0x30;
    info->kernelStruct.txm_address_space.region_tree_root = 0x28;

    // ipc_space / ipc_port
    info->kernelStruct.ipc_space.table = 0x48;
    info->kernelStruct.ipc_port.kobject = 0x50;

    // vm_map_entry / IOMachPort
    info->kernelStruct.vm_map_entry.flags_xnu_user_debug = 27;
    info->kernelStruct.IOMachPort.object = 0x20;

    if (!darwin_version_at_least(hasDarwinVersion, darwinVersion, 25, 4, 0))
        return;

    // iOS 26.4+
    if (usesSPTM) {
        // XNU_USER_TPRO and XNU_TAG_STORAGE are new, so the types behind them moved
        info->kernelConstant.SPTM_NESTED_TYPES = 1ULL << 8 | 1ULL << 18 | 1ULL << 19 | 1ULL << 33;
        info->kernelConstant.SPTM_MAPPING_TYPES = 1ULL << 9 | 1ULL << 20 | 1ULL << 21 | 1ULL << 34;
    }

    // pmap / txm_code_signature
    info->kernelStruct.pmap.txm_addr_space = 0x88;
    info->kernelStruct.pmap.txm_trust_level = 0x90;
    info->kernelStruct.txm_code_signature.fork_trust_pair = 0x129;

#ifdef __arm64e__
    // pmap_cs_code_directory
    info->kernelStruct.pmap_cs_code_directory.trust = 0x234;
#endif

    // vm_map
    info->kernelStruct.vm_map.hdr = 0x18;
    info->kernelStruct.vm_map.flags = 0xE8;
    info->kernelStruct.vm_map.flags_switch_protect = 3;
    info->kernelStruct.vm_map.flags_cs_debugged = 13;

    // vm_map_header / vm_map_links / vm_map_entry
    // next comes before prev now, so the first entry is the first pointer of the header
    info->kernelStruct.vm_map_header.first = 0x0;
    info->kernelStruct.vm_map_header.nentries = 0x28;
    info->kernelStruct.vm_map_links.next = 0x0;
    info->kernelStruct.vm_map_entry.flags = 0x38;

    if (!darwin_version_at_least(hasDarwinVersion, darwinVersion, 25, 5, 0))
        return;

    // iOS 26.5+ (Darwin 25.5.0+, xnu-12377.121.6+)
    // The tokens moved from proc_ro to an allocation of their own that the task points to
    info->kernelStruct.proc_ro.task_tokens = 0;
    info->kernelStruct.task.task_tokens = 0x318;
    info->kernelStruct.proc_ro.mach_trap_filter_mask -= 0x28;
    info->kernelStruct.proc_ro.mach_kobj_filter_mask -= 0x28;
    info->kernelStruct.proc_ro.t_flags_ro -= 0x28;

    // proc
    info->kernelStruct.proc.memstat_state = 0x6C4;

    // task
    info->kernelStruct.task.task_can_transfer_memory_ownership = 0x568 + taskJitboxAdjust;

    if (!darwin_version_at_least(hasDarwinVersion, darwinVersion, 27, 0, 0))
        return;

    // iOS 27.0+ (Darwin 27.0.0+, xnu-13432.2.10+)
    if (usesSPTM)
        info->kernelConstant.PVH_HIGH_FLAGS = 0x64C0000000000000ULL;

    // proc
    info->kernelStruct.proc.flag = 0x444;
    info->kernelStruct.proc.textvp = 0x538;
    info->kernelStruct.proc.memstat_state = 0x6D0;

    // A new 32-bit field was added right after csflags, so everything after it shifted by 0x8
    info->kernelStruct.proc_ro.ucred += 0x8;
    info->kernelStruct.proc_ro.syscall_filter_mask += 0x8;
    info->kernelStruct.proc_ro.mach_trap_filter_mask += 0x8;
    info->kernelStruct.proc_ro.mach_kobj_filter_mask += 0x8;
    info->kernelStruct.proc_ro.t_flags_ro += 0x8;

    // task
    info->kernelStruct.task.task_can_transfer_memory_ownership = 0x578 + taskJitboxAdjust;

    // pmap
    if (cpuFamily == CPUFAMILY_ARM_LIGHTNING_THUNDER) {
        // A13 has SPTM from here on. These two are 0x8 lower in its pmap than on A14 and later
        info->kernelStruct.pmap.txm_addr_space = 0x80;
        info->kernelStruct.pmap.txm_trust_level = 0x88;
    }

    // txm_code_signature
    info->kernelStruct.txm_code_signature.fork_trust_pair = 0x139;

#ifdef __arm64e__
    // pmap_cs_code_directory
    info->kernelStruct.pmap_cs_code_directory.signing_identifier = 0x190;
    info->kernelStruct.pmap_cs_code_directory.team_identifier = 0x198;
    info->kernelStruct.pmap_cs_code_directory.main_binary = 0x1A0;
    info->kernelStruct.pmap_cs_code_directory.trust = 0x244;
#endif

    // vm_map
    // The entries are a list that ends with NULL. The map starts with its first and its last entry
    info->kernelStruct.vm_map.hdr = 0x0;
    info->kernelStruct.vm_map.flags = 0xF8;
    info->kernelStruct.vm_map.flags_switch_protect = 2;
    info->kernelStruct.vm_map.flags_cs_debugged = 11;
    info->kernelStruct.vm_map_links.next = 0x8;

    // vm_map_entry
    info->kernelStruct.vm_map_entry.flags_prot = 4;
    info->kernelStruct.vm_map_entry.flags_maxprot = 8;
    info->kernelStruct.vm_map_entry.flags_xnu_user_debug = 23;
}

uint64_t get_vm_real_kernel_page_size(void) {
    return vm_kernel_page_size;
}

uint64_t get_vm_real_kernel_page_shift(void) {
    return vm_kernel_page_shift;
}

uint64_t get_l1_block_size(void) {
    return vm_real_kernel_page_size == 0x4000 ? 0x1000000000 : 0;
}

uint64_t get_l1_block_mask(void) {
    uint64_t size = get_l1_block_size();
    return size ? size - 1 : 0;
}

uint64_t get_l1_block_count(void) {
    return vm_real_kernel_page_size == 0x4000 ? 8 : 0;
}

uint64_t get_l2_block_size(void) {
    return vm_real_kernel_page_size == 0x4000 ? 0x2000000 : 0;
}

uint64_t get_l2_block_mask(void) {
    uint64_t size = get_l2_block_size();
    return size ? size - 1 : 0;
}

uint64_t get_l2_block_count(void) {
    return vm_real_kernel_page_size == 0x4000 ? 2048 : 0;
}
