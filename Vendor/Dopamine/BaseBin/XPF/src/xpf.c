#include "xpf.h"
#include "decompress.h"

#include <choma/BufferedStream.h>
#include <choma/Fat.h>
#include <choma/MachO.h>
#include <choma/MachOByteOrder.h>
#include <choma/PatchFinder.h>
#include <errno.h>
#include <mach/machine.h>

#include "common.h"
#include "non_ppl.h"
#include "ppl.h"
#include "txm.h"

enum {
    XPF_ARM_THREAD_STATE64 = 6,
};

typedef struct {
    uint64_t x[29];
    uint64_t fp;
    uint64_t lr;
    uint64_t sp;
    uint64_t pc;
    uint32_t cpsr;
    uint32_t flags;
} XPFARMThreadState64;

static char *xpf_prelink_version_for_key(const char *versionKey, bool sdkName) {
    if (!gXPF.kernelPrelinkInfoSection)
        return NULL;

    PFPatternMetric *metric = pfmetric_pattern_init((void *)versionKey, NULL, strlen(versionKey), sizeof(uint8_t));
    __block char *version = NULL;
    pfmetric_run(gXPF.kernelPrelinkInfoSection, metric, ^(uint64_t vmaddr, bool *stop) {
        char snippet[256] = {0};
        uint64_t sectionEnd = gXPF.kernelPrelinkInfoSection->info.vmaddr + gXPF.kernelPrelinkInfoSection->info.size;
        size_t length = sizeof(snippet) - 1;
        if (vmaddr + length > sectionEnd)
            length = (size_t)(sectionEnd - vmaddr);
        if (pfsec_read_at_address(gXPF.kernelPrelinkInfoSection, vmaddr, snippet, length) != 0)
            return;

        char *stringTag = strstr(snippet, "<string");
        char *value = stringTag ? strchr(stringTag, '>') : NULL;
        char *end = value ? strstr(value + 1, "</string>") : NULL;
        if (!value || !end || end == value + 1)
            return;

        const char *versionStart = value + 1;
        size_t versionLength = (size_t)(end - versionStart);
        if (!sdkName) {
            if (versionLength >= 100 || strspn(versionStart, "0123456789.") != versionLength)
                return;
        } else {
            while (versionStart < end && (*versionStart < '0' || *versionStart > '9'))
                versionStart++;
            versionLength = strspn(versionStart, "0123456789.");
            while (versionLength > 0 && versionStart[versionLength - 1] == '.')
                versionLength--;
            if (!versionLength || versionLength >= 100)
                return;
        }

        version = strndup(versionStart, versionLength);
        *stop = true;
    });
    pfmetric_free(metric);
    return version;
}

static char *xpf_prelink_os_version(void) {
    char *version = xpf_prelink_version_for_key("<key>DTPlatformVersion</key>", false);
    if (version)
        return version;
    return xpf_prelink_version_for_key("<key>DTSDKName</key>", true);
}

static char *xpf_info_plist_string(const char *plist, const char *key) {
    if (!plist || !key)
        return NULL;

    char marker[128];
    int markerLength = snprintf(marker, sizeof(marker), "<key>%s</key>", key);
    if (markerLength <= 0 || (size_t)markerLength >= sizeof(marker))
        return NULL;

    const char *entry = strstr(plist, marker);
    if (!entry)
        return NULL;
    const char *value = entry + markerLength;
    value += strspn(value, " \t\r\n");
    if (strncmp(value, "<string>", strlen("<string>")) != 0)
        return NULL;
    value += strlen("<string>");

    const char *end = strchr(value, '<');
    return end && strncmp(end, "</string>", strlen("</string>")) == 0 ? strndup(value, (size_t)(end - value)) : NULL;
}

static char *xpf_platform_version_from_info_plist(const char *plist) {
    char *platformVersion = xpf_info_plist_string(plist, "DTPlatformVersion");
    if (platformVersion && platformVersion[0])
        return platformVersion;
    free(platformVersion);

    char *sdkName = xpf_info_plist_string(plist, "DTSDKName");
    if (!sdkName)
        return NULL;

    const char *version = sdkName;
    while (*version && (*version < '0' || *version > '9'))
        version++;
    size_t length = strspn(version, "0123456789.");
    while (length > 0 && version[length - 1] == '.')
        length--;
    char *result = length > 0 ? strndup(version, length) : NULL;
    free(sdkName);
    return result;
}

static bool xpf_parse_decimal_component(const char *cursor, uint64_t *valueOut, const char **nextOut) {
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

bool xpf_darwin_version_at_least(uint64_t major, uint64_t minor, uint64_t patch) {
    if (!gXPF.darwinVersion)
        return false;

    uint64_t parsedMajor = 0;
    uint64_t parsedMinor = 0;
    uint64_t parsedPatch = 0;
    const char *cursor = gXPF.darwinVersion;
    if (!xpf_parse_decimal_component(cursor, &parsedMajor, &cursor) || *cursor != '.')
        return false;
    cursor++;

    if (!xpf_parse_decimal_component(cursor, &parsedMinor, &cursor))
        return false;

    if (*cursor == '.') {
        cursor++;
        if (!xpf_parse_decimal_component(cursor, &parsedPatch, &cursor))
            return false;
    }

    if (*cursor != '\0')
        return false;

    if (parsedMajor != major)
        return parsedMajor > major;
    if (parsedMinor != minor)
        return parsedMinor > minor;
    return parsedPatch >= patch;
}

bool xpf_supported_always(void) {
    return true;
}

// iOS 15 and above
bool xpf_supported_15up(void) {
    return xpf_darwin_version_at_least(21, 0, 0);
}

// iOS 15 and below
bool xpf_supported_15down(void) {
    return !xpf_darwin_version_at_least(22, 0, 0);
}

// iOS 16 and above
bool xpf_supported_16up(void) {
    return xpf_darwin_version_at_least(22, 0, 0);
}

// iOS 16 and below
bool xpf_supported_16down(void) {
    return !xpf_darwin_version_at_least(23, 0, 0);
}

// iOS 17 and above
bool xpf_supported_17up(void) {
    return xpf_darwin_version_at_least(24, 0, 0);
}

static bool xpf_task_uses_legacy_layout(void) {
    return (gXPF.xnuBuild && strcmp(gXPF.xnuBuild, "12377.0.81.0.3~311") == 0)
        || !xpf_darwin_version_at_least(25, 0, 0);
}

static bool xpf_task_has_security_config(void) {
    return !xpf_task_uses_legacy_layout();
}

// iOS 15.x and 16.x
bool xpf_supported_1516(void) {
    return xpf_supported_15up() && xpf_supported_16down();
}

bool xpf_sptm_supported(void) {
    return gXPF.isSPTMDevice;
}

bool xpf_ppl_trustcache_supported(void) {
    return xpf_supported_16up() && !gXPF.isSPTMDevice;
}

bool xpf_txm_trustcache_supported(void) {
    return xpf_supported_16up() && gXPF.isSPTMDevice && gXPF.txm != NULL;
}

XPFSet gBaseSet = {.name = "base",
                   .supported = xpf_supported_always,
                   .metrics = {"kernelConstant.kernel_el", "kernelSymbol.allproc", NULL}};

XPFSet gTranslationSet = {.name = "translation",
                          .supported = xpf_supported_always,
                          .metrics = {"kernelSymbol.gVirtBase",
                                      "kernelSymbol.gPhysBase",
                                      "kernelSymbol.gPhysSize",
                                      "kernelSymbol.ptov_table",
                                      "kernelConstant.T1SZ_BOOT",
                                      NULL}};

XPFSet gPhysmapSet = {.name = "physmap",
                      .supported = xpf_supported_always,
                      .metrics = {"kernelSymbol.vm_first_phys",
                                  "kernelSymbol.vm_last_phys",
                                  "kernelSymbol.pv_head_table",
                                  "kernelSymbol.ptov_table",
                                  "kernelConstant.PT_INDEX_MAX",
                                  NULL}};

XPFSet gSPTMPhysmapSet = {
    .name = "sptm_physmap",
    .supported = xpf_sptm_supported,
    .metrics = {"kernelSymbol.libsptm_frame_table", NULL},
};

XPFSet gSPTMSet = {
    .name = "sptm",
    .supported = xpf_sptm_supported,
    .metrics = {"kernelSymbol.sptm_args", NULL},
};

XPFSet gStructLegacySet = {.name = "struct",
                           .supported = xpf_task_uses_legacy_layout,
                           .metrics = {"kernelStruct.proc.struct_size",
                                       "kernelStruct.task.itk_space",
                                       "kernelStruct.vm_map.pmap",
                                       NULL}};

XPFSet gStructSecurityConfigSet = {.name = "struct",
                                   .supported = xpf_task_has_security_config,
                                   .metrics = {"kernelStruct.proc.struct_size",
                                               "kernelStruct.task.itk_space",
                                               "kernelStruct.task.security_config",
                                               "kernelStruct.vm_map.pmap",
                                               NULL}};

XPFSet gTrustcache16Set = {.name = "trustcache",
                           xpf_ppl_trustcache_supported,
                           .metrics = {"kernelSymbol.ppl_trust_cache_rt",
                                       "kernelSymbol.boot_os_tc_loaded",
                                       "kernelSymbol.boot_app_tc_loaded",
                                       NULL}};

XPFSet gTrustcacheSPTMSet = {.name = "trustcache",
                             xpf_txm_trustcache_supported,
                             .metrics = {"kernelSymbol.txm_trustcache_root",
                                         "kernelSymbol.boot_os_tc_loaded",
                                         "kernelSymbol.boot_app_tc_loaded",
                                         NULL}};

XPFSet gSandboxSet = {.name = "sandbox",
                      .supported = xpf_supported_15up,
                      .metrics = {
                          "kernelConstant.nsysent",
                          "kernelConstant.mach_trap_count",
                          "kernelSymbol.mach_kobj_count",
                          NULL,
                      }};

XPFSet gPhysRWSet = {.name = "physrw",
                     .supported = xpf_supported_always,
                     .metrics = {
                         NULL,
                     }};

XPFSet gDevModeSet = {
    .name = "devmode",
    .supported = xpf_supported_16up,
    .metrics = {"kernelSymbol.developer_mode_enabled", NULL},
};

XPFSet gIOSurfaceSet = {
    .name = "IOSurface",
    .supported = xpf_supported_always,
    .metrics = {"kernelStruct.IOSurface.ranges", "kernelStruct.IOSurface.rangeCount", NULL},
};

XPFSet gNameCacheSet = {
    .name = "namecache",
    .supported = xpf_supported_always,
    .metrics = {"kernelSymbol.nchashtbl", "kernelSymbol.nchashmask", NULL},
};

XPFSet *gSets[] = {
    &gNameCacheSet,
    &gBaseSet,
    &gTranslationSet,
    &gSandboxSet,
    &gPhysmapSet,
    &gSPTMPhysmapSet,
    &gSPTMSet,
    &gStructLegacySet,
    &gStructSecurityConfigSet,
    &gTrustcache16Set,
    &gTrustcacheSPTMSet,
    &gPhysRWSet,
    &gDevModeSet,
    &gIOSurfaceSet,
};

XPF gXPF = {0};

PFSection *xpf_pfsec_init(const char *filesetEntryId, const char *segName, const char *sectName) {
    PFSection *section = pfsec_init_from_macho(gXPF.kernel,
                                               gXPF.kernelIsFileset ? filesetEntryId : NULL,
                                               segName,
                                               sectName);
    if (section) {
        pfsec_set_cached(section, true);
        pfsec_set_pointer_decoder(section, xpfsec_decode_pointer);
    }
    return section;
}

static PFSection *xpf_txm_pfsec_init(const char *segName, const char *sectName) {
    if (!gXPF.txm)
        return NULL;
    PFSection *section = pfsec_init_from_macho(gXPF.txm, NULL, segName, sectName);
    if (section) {
        pfsec_set_cached(section, true);
        pfsec_set_pointer_decoder(section, xpfsec_decode_pointer);
    }
    return section;
}

static int xpf_load_firmware_image(const char *path,
                                   int *descriptorOut,
                                   void **mappingOut,
                                   size_t *sizeOut,
                                   Fat **containerOut,
                                   MachO **machoOut,
                                   uint64_t *baseOut) {
    if (!path || !descriptorOut || !mappingOut || !sizeOut || !containerOut || !machoOut || !baseOut)
        return -1;

    int descriptor = open(path, O_RDONLY);
    if (descriptor < 0)
        return -1;
    struct stat attributes = {0};
    if (fstat(descriptor, &attributes) != 0 || attributes.st_size <= 0) {
        close(descriptor);
        return -1;
    }

    size_t size = (size_t)attributes.st_size;
    void *mapping = mmap(NULL, size, PROT_READ, MAP_PRIVATE, descriptor, 0);
    if (mapping == MAP_FAILED) {
        close(descriptor);
        return -1;
    }
    MemoryStream *stream = buffered_stream_init_from_buffer_nocopy(mapping, size, 0);
    Fat *container = stream ? fat_init_from_memory_stream(stream) : NULL;
    MachO *macho = container ? fat_get_single_slice(container) : NULL;
    uint64_t base = macho ? macho_get_base_address(macho) : UINT64_MAX;
    if (!macho || base == UINT64_MAX) {
        if (container)
            fat_free(container);
        munmap(mapping, size);
        close(descriptor);
        return -1;
    }

    *descriptorOut = descriptor;
    *mappingOut = mapping;
    *sizeOut = size;
    *containerOut = container;
    *machoOut = macho;
    *baseOut = base;
    return 0;
}

int xpf_start_with_kernel_path(const char *kernelPath) {
    return xpf_start_with_image_paths(kernelPath, NULL, NULL);
}

int xpf_start_with_image_paths(const char *kernelPath, const char *optSptmPath, const char *optTxmPath) {
    xpf_clear_error();
    gXPF.kernelFd = -1;
    gXPF.sptmFd = -1;
    gXPF.txmFd = -1;
    gXPF.kernelFd = open(kernelPath, O_RDONLY);
    if (gXPF.kernelFd < 0) {
        xpf_set_error("Failed to open kernelcache");
        return -1;
    }

    struct stat s;
    fstat(gXPF.kernelFd, &s);
    gXPF.kernelSize = s.st_size;
    gXPF.mappedKernel = mmap(NULL, gXPF.kernelSize, PROT_READ, MAP_PRIVATE, gXPF.kernelFd, 0);
    if (gXPF.mappedKernel == MAP_FAILED) {
        xpf_set_error("Failed to map kernelcache");
        return -1;
    }

    MemoryStream *stream = NULL;
    if (LITTLE_TO_HOST(*(uint32_t *)(gXPF.mappedKernel)) == MH_MAGIC_64
        || (*(uint32_t *)(gXPF.mappedKernel)) == FAT_CIGAM) {
        stream = buffered_stream_init_from_buffer_nocopy(gXPF.mappedKernel, gXPF.kernelSize, 0);
    } else {
        gXPF.decompressedKernel = kdecompress(gXPF.mappedKernel, gXPF.kernelSize, &gXPF.decompressedKernelSize);
        if (gXPF.decompressedKernel) {
            stream = buffered_stream_init_from_buffer_nocopy(gXPF.decompressedKernel, gXPF.decompressedKernelSize, 0);
        }
    }

    Fat *candidate = fat_init_from_memory_stream(stream);
    if (!candidate) {
        xpf_set_error("Failed to load kernel macho");
        return -1;
    }

    MachO *machoCandidate = NULL;
    gXPF.kernelIsArm64e = false;
    machoCandidate = fat_find_slice(candidate, CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL);
    if (!machoCandidate) {
        gXPF.kernelIsArm64e = true;
        machoCandidate = fat_find_slice(candidate, CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E);
        if (!machoCandidate) {
            machoCandidate = fat_find_slice(candidate, CPU_TYPE_ARM64, 0xC0000002);
        }
        if (!machoCandidate) {
            // arm64e.x1 (A20 Pro)
            machoCandidate = fat_find_slice(candidate, CPU_TYPE_ARM64, 0xC000000C);
        }
    }
    if (!machoCandidate) {
        xpf_set_error("Failed to load kernel macho");
        return -1;
    }

    // check if SPTM devices or not

    gXPF.kernelContainer = candidate;
    gXPF.kernel = machoCandidate;
    gXPF.kernelIsFileset = macho_get_filetype(gXPF.kernel) == MH_FILESET;

    gXPF.kernelTextSection = xpf_pfsec_init("com.apple.kernel", "__TEXT_EXEC", "__text");
    gXPF.kernelPinstSection = xpf_pfsec_init("com.apple.kernel", "__LAST", "__pinst");

    // check if SPTM devices or not
    gXPF.kernelPPLTextSection = xpf_pfsec_init("com.apple.kernel", "__PPLTEXT", "__text");
    if (gXPF.kernelIsArm64e == true && gXPF.kernelPPLTextSection == NULL)
        gXPF.isSPTMDevice = true;

    gXPF.kernelStringSection = xpf_pfsec_init("com.apple.kernel", "__TEXT", "__cstring");
    gXPF.kernelConstSection = xpf_pfsec_init("com.apple.kernel", "__TEXT", "__const");
    gXPF.kernelDataConstSection = xpf_pfsec_init("com.apple.kernel", "__DATA_CONST", "__const");
    gXPF.kernelDataSection = xpf_pfsec_init("com.apple.kernel", "__DATA", "__data");
    gXPF.kernelOSLogSection = xpf_pfsec_init("com.apple.kernel", "__TEXT", "__os_log");
    gXPF.kernelBootdataInit = xpf_pfsec_init("com.apple.kernel", "__BOOTDATA", "__init");

    if (gXPF.kernelIsFileset) {
        gXPF.kernelAMFITextSection = xpf_pfsec_init("com.apple.driver.AppleMobileFileIntegrity",
                                                    "__TEXT_EXEC",
                                                    "__text");
        gXPF.kernelAMFIStringSection = xpf_pfsec_init("com.apple.driver.AppleMobileFileIntegrity",
                                                      "__TEXT",
                                                      "__cstring");
        gXPF.kernelAMFIDataSection = xpf_pfsec_init("com.apple.driver.AppleMobileFileIntegrity", "__DATA", "__data");
        gXPF.kernelSandboxTextSection = xpf_pfsec_init("com.apple.security.sandbox", "__TEXT_EXEC", "__text");
        gXPF.kernelSandboxStringSection = xpf_pfsec_init("com.apple.security.sandbox", "__TEXT", "__cstring");
        gXPF.kernelSandboxOSLogSection = xpf_pfsec_init("com.apple.security.sandbox", "__TEXT", "__os_log");
        gXPF.kernelIOSurfaceTextSection = xpf_pfsec_init("com.apple.iokit.IOSurface", "__TEXT_EXEC", "__text");
        gXPF.kernelIOSurfaceStringSection = xpf_pfsec_init("com.apple.iokit.IOSurface", "__TEXT", "__cstring");
        gXPF.kernelIOSurfaceOSLogSection = xpf_pfsec_init("com.apple.iokit.IOSurface", "__TEXT", "__os_log");
        gXPF.kernelInfoPlistSection = xpf_pfsec_init("com.apple.security.AppleImage4", "__TEXT", "__info_plist");
    } else {
        gXPF.kernelPrelinkDataSection = xpf_pfsec_init(NULL, "__PRELINK_DATA", "__data");
        gXPF.kernelPrelinkTextSection = xpf_pfsec_init(NULL, "__PRELINK_TEXT", "__text");
        gXPF.kernelPLKTextSection = xpf_pfsec_init(NULL, "__PLK_TEXT_EXEC", "__text");
        gXPF.kernelKmodInfoSection = xpf_pfsec_init(NULL, "__PRELINK_INFO", "__kmod_info");
        gXPF.kernelPrelinkInfoSection = xpf_pfsec_init(NULL, "__PRELINK_INFO", "__info");
    }

    gXPF.kernelBase = macho_get_base_address(gXPF.kernel);
    gXPF.kernelEntry = 0;
    macho_enumerate_load_commands(gXPF.kernel,
                                  ^(struct load_command loadCommand, uint64_t offset, void *cmd, bool *stop) {
                                      if (loadCommand.cmd == LC_UNIXTHREAD) {
                                          uint8_t *cmdData = ((uint8_t *)cmd + sizeof(struct thread_command));
                                          uint8_t *cmdDataEnd = ((uint8_t *)cmd + loadCommand.cmdsize);

                                          while (cmdData < cmdDataEnd) {
                                              if ((size_t)(cmdDataEnd - cmdData) < 8) {
                                                  break;
                                              }
                                              uint32_t flavor = LITTLE_TO_HOST(*(uint32_t *)cmdData);
                                              uint32_t count = LITTLE_TO_HOST(*(uint32_t *)(cmdData + 4));
                                              size_t stateSize = (size_t)count * sizeof(uint32_t);
                                              if (stateSize > (size_t)(cmdDataEnd - cmdData - 8)) {
                                                  break;
                                              }
                                              if (flavor == XPF_ARM_THREAD_STATE64
                                                  && stateSize >= sizeof(XPFARMThreadState64)) {
                                                  XPFARMThreadState64 *threadState = (XPFARMThreadState64 *)(cmdData
                                                                                                             + 8);
                                                  gXPF.kernelEntry = LITTLE_TO_HOST(threadState->pc);
                                              }
                                              cmdData += 8 + stateSize;
                                          }
                                          *stop = true;
                                      }
                                  });

    if (gXPF.kernelBase == UINT64_MAX) {
        xpf_set_error("Failed to find kernel base");
        return -1;
    }
    if (!gXPF.kernelEntry) {
        xpf_set_error("Failed to find kernel entry point");
        return -1;
    }

    const char *versionSearchString = "Darwin Kernel Version ";
    PFPatternMetric *versionMetric = pfmetric_pattern_init((void *)versionSearchString,
                                                           NULL,
                                                           strlen(versionSearchString),
                                                           sizeof(uint8_t));
    pfmetric_run(gXPF.kernelConstSection, versionMetric, ^(uint64_t vmaddr, bool *stop) {
        (void)pfsec_read_string(gXPF.kernelConstSection, vmaddr, &gXPF.kernelVersionString);
        *stop = true;
    });
    pfmetric_free(versionMetric);

    if (gXPF.kernelInfoPlistSection) {
        const char *infoPlistString = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";
        PFPatternMetric *infoPlistMetric = pfmetric_pattern_init((void *)infoPlistString,
                                                                 NULL,
                                                                 strlen(infoPlistString),
                                                                 sizeof(uint8_t));
        pfmetric_run(gXPF.kernelInfoPlistSection, infoPlistMetric, ^(uint64_t vmaddr, bool *stop) {
            (void)pfsec_read_string(gXPF.kernelInfoPlistSection, vmaddr, &gXPF.kernelInfoPlist);
            *stop = true;
        });
        pfmetric_free(infoPlistMetric);
    }

    if (!gXPF.kernelVersionString) {
        xpf_set_error("Failed to find kernel version");
        return -1;
    } else {
        char darwinVersion[100] = {0};
        char xnuBuild[100] = {0};
        char xnuPlatform[100] = {0};
        if (sscanf(gXPF.kernelVersionString,
                   "Darwin Kernel Version %99[^:]: %*[^;]; root:xnu-%99[^/]/%99s",
                   darwinVersion,
                   xnuBuild,
                   xnuPlatform)
            != 3) {
            xpf_set_error("Failed to parse kernel version");
            return -1;
        }
        gXPF.darwinVersion = strdup(darwinVersion);
        gXPF.xnuBuild = strdup(xnuBuild);
        gXPF.xnuPlatform = strdup(xnuPlatform);

        if (gXPF.kernelInfoPlistSection) {
            gXPF.osVersion = xpf_platform_version_from_info_plist(gXPF.kernelInfoPlist);
        } else {
            gXPF.osVersion = xpf_prelink_os_version();
        }
        if (!gXPF.osVersion) {
            xpf_set_error("Failed to find OS version");
            return -1;
        }
    }

    if (optSptmPath
        && xpf_load_firmware_image(optSptmPath,
                                   &gXPF.sptmFd,
                                   &gXPF.mappedSptm,
                                   &gXPF.sptmSize,
                                   &gXPF.sptmContainer,
                                   &gXPF.sptm,
                                   &gXPF.sptmBase)
            != 0) {
        xpf_set_error("Failed to load SPTM Mach-O");
        return -1;
    }
    if (optTxmPath
        && xpf_load_firmware_image(optTxmPath,
                                   &gXPF.txmFd,
                                   &gXPF.mappedTxm,
                                   &gXPF.txmSize,
                                   &gXPF.txmContainer,
                                   &gXPF.txm,
                                   &gXPF.txmBase)
            != 0) {
        xpf_set_error("Failed to load TXM Mach-O");
        return -1;
    }
    if (gXPF.txm) {
        gXPF.txmTextSection = xpf_txm_pfsec_init("__TEXT_EXEC", "__text");
        gXPF.txmStringSection = xpf_txm_pfsec_init("__TEXT", "__cstring");
        if (!gXPF.txmTextSection || !gXPF.txmStringSection) {
            xpf_set_error("Failed to load TXM patchfinder sections");
            return -1;
        }
    }

    xpf_ppl_init();
    xpf_non_ppl_init();
    xpf_txm_init();
    xpf_common_init();

    return 0;
}

void xpf_item_register(const char *name, void *finder, void *ctx) {
    XPFItem *newItem = malloc(sizeof(XPFItem));
    memset(newItem, 0x0, sizeof(XPFItem));
    newItem->name = name;
    newItem->ctx = ctx;
    newItem->finder = finder;
    newItem->cache = 0;
    newItem->cached = false;

    XPFItem *lastItem = NULL;
    XPFItem *item = gXPF.firstItem;
    while (item) {
        lastItem = item;
        item = item->nextItem;
    }
    if (!lastItem) {
        gXPF.firstItem = newItem;
    } else {
        lastItem->nextItem = newItem;
    }
}

uint64_t xpf_item_resolve(const char *name) {
    XPFItem *item = gXPF.firstItem;
    while (item) {
        if (!strcmp(item->name, name)) {
            if (!item->cached) {
                item->cache = item->finder(item->ctx);
                item->cached = true;
            }
            return item->cache;
        }
        item = item->nextItem;
    }
    return 0;
}

void xpf_print_all_items(void) {
    XPFItem *item = gXPF.firstItem;
    while (item) {
        printf("0x%016llx <- %s\n", xpf_item_resolve(item->name), item->name);
        item = item->nextItem;
    }
}

uint64_t xpfsec_decode_pointer(PFSection *section, uint64_t vmaddr, uint64_t value) {
    if ((value & 0xffff000000000000) != 0xffff000000000000) {
        // Chained fixups, other stuff
        value &= 0x00000000ffffffff;
        value += gXPF.kernelBase;
    }
    return value;
}

XPFSet *xpf_find_set(const char *name, bool *foundUnsupported) {
    uint32_t setCount = (sizeof(gSets) / sizeof(XPFSet *));
    for (int i = 0; i < setCount; i++) {
        if (!strcmp(gSets[i]->name, name)) {
            if (!gSets[i]->supported()) {
                if (foundUnsupported)
                    *foundUnsupported = true;
                continue;
            }
            return gSets[i];
        }
    }
    return false;
}

bool xpf_set_is_supported(const char *name) {
    XPFSet *set = xpf_find_set(name, NULL);
    return set != NULL;
}

int xpf_offset_dictionary_add_set(xpc_object_t xdict, XPFSet *set) {
    if (!set->supported()) {
        return -1;
    }

    for (int i = 0; set->metrics[i]; i++) {
        xpf_clear_error();
        uint64_t resolved = xpf_item_resolve(set->metrics[i]);
        if (resolved) {
            xpc_dictionary_set_uint64(xdict, set->metrics[i], resolved);
        } else {
            const char *existingError = xpf_get_error();
            if (existingError) {
                xpf_set_error("Set \"%s\" failed on \"%s\" (%s)", set->name, set->metrics[i], existingError);
            } else {
                xpf_set_error("Set \"%s\" failed on \"%s\"", set->name, set->metrics[i]);
            }
            return -1;
        }
    }
    return 0;
}

xpc_object_t xpf_construct_offset_dictionary(const char *sets[]) {
    xpf_clear_error();
    xpc_object_t offsetDictionary = xpc_dictionary_create_empty();

    if (xpf_offset_dictionary_add_set(offsetDictionary, &gBaseSet) != 0) {
        xpc_release(offsetDictionary);
        return NULL;
    }

    for (int i = 0; sets[i]; i++) {
        bool foundUnsupported = false;
        XPFSet *set = xpf_find_set(sets[i], &foundUnsupported);
        if (set) {
            int r = xpf_offset_dictionary_add_set(offsetDictionary, set);
            if (r != 0) {
                xpc_release(offsetDictionary);
                return NULL;
            }
        } else if (foundUnsupported) {
            xpf_set_error("Set \"%s\" is unsupported by this device", sets[i]);
            xpc_release(offsetDictionary);
            return NULL;
        } else {
            xpf_set_error("Failed to find set \"%s\"", sets[i]);
            xpc_release(offsetDictionary);
            return NULL;
        }
    }

    return offsetDictionary;
}

static char *gXPFError;

void xpf_set_error(const char *error, ...) {
    char *newError = NULL;
    va_list va;
    va_start(va, error);
    vasprintf(&newError, error, va);
    va_end(va);

    if (gXPFError) {
        free(gXPFError);
    }
    gXPFError = newError;
}

void xpf_clear_error(void) {
    if (gXPFError) {
        free(gXPFError);
        gXPFError = NULL;
    }
}

const char *xpf_get_error(void) {
    return gXPFError;
}

void xpf_stop(void) {
    if (gXPF.mappedKernel) {
        munmap(gXPF.mappedKernel, gXPF.kernelSize);
    }
    if (gXPF.decompressedKernel) {
        free(gXPF.decompressedKernel);
    }
    if (gXPF.kernelFd >= 0) {
        close(gXPF.kernelFd);
    }
    if (gXPF.mappedSptm)
        munmap(gXPF.mappedSptm, gXPF.sptmSize);
    if (gXPF.sptmFd >= 0)
        close(gXPF.sptmFd);
    if (gXPF.mappedTxm)
        munmap(gXPF.mappedTxm, gXPF.txmSize);
    if (gXPF.txmFd >= 0)
        close(gXPF.txmFd);

    if (gXPF.kernelTextSection)
        pfsec_free(gXPF.kernelTextSection);
    if (gXPF.kernelPPLTextSection)
        pfsec_free(gXPF.kernelPPLTextSection);
    if (gXPF.kernelStringSection)
        pfsec_free(gXPF.kernelStringSection);
    if (gXPF.kernelConstSection)
        pfsec_free(gXPF.kernelConstSection);
    if (gXPF.kernelDataConstSection)
        pfsec_free(gXPF.kernelDataConstSection);
    if (gXPF.kernelDataSection)
        pfsec_free(gXPF.kernelDataSection);
    if (gXPF.kernelOSLogSection)
        pfsec_free(gXPF.kernelOSLogSection);
    if (gXPF.kernelAMFITextSection)
        pfsec_free(gXPF.kernelAMFITextSection);
    if (gXPF.kernelAMFIStringSection)
        pfsec_free(gXPF.kernelAMFIStringSection);
    if (gXPF.kernelAMFIDataSection)
        pfsec_free(gXPF.kernelAMFIDataSection);
    if (gXPF.kernelSandboxTextSection)
        pfsec_free(gXPF.kernelSandboxTextSection);
    if (gXPF.kernelSandboxStringSection)
        pfsec_free(gXPF.kernelSandboxStringSection);
    if (gXPF.kernelSandboxOSLogSection)
        pfsec_free(gXPF.kernelSandboxOSLogSection);
    if (gXPF.kernelIOSurfaceTextSection)
        pfsec_free(gXPF.kernelIOSurfaceTextSection);
    if (gXPF.kernelIOSurfaceStringSection)
        pfsec_free(gXPF.kernelIOSurfaceStringSection);
    if (gXPF.kernelIOSurfaceOSLogSection)
        pfsec_free(gXPF.kernelIOSurfaceOSLogSection);
    if (gXPF.kernelPrelinkTextSection)
        pfsec_free(gXPF.kernelPrelinkTextSection);
    if (gXPF.kernelPrelinkDataSection)
        pfsec_free(gXPF.kernelPrelinkDataSection);
    if (gXPF.kernelBootdataInit)
        pfsec_free(gXPF.kernelBootdataInit);
    if (gXPF.kernelPLKTextSection)
        pfsec_free(gXPF.kernelPLKTextSection);
    if (gXPF.kernelInfoPlistSection)
        pfsec_free(gXPF.kernelInfoPlistSection);
    if (gXPF.txmTextSection)
        pfsec_free(gXPF.txmTextSection);
    if (gXPF.txmStringSection)
        pfsec_free(gXPF.txmStringSection);
    if (gXPF.kernelContainer)
        fat_free(gXPF.kernelContainer);
    if (gXPF.sptmContainer)
        fat_free(gXPF.sptmContainer);
    if (gXPF.txmContainer)
        fat_free(gXPF.txmContainer);

    if (gXPF.kernelVersionString)
        free(gXPF.kernelVersionString);
    if (gXPF.darwinVersion)
        free(gXPF.darwinVersion);
    if (gXPF.xnuBuild)
        free(gXPF.xnuBuild);
    if (gXPF.xnuPlatform)
        free(gXPF.xnuPlatform);
    if (gXPF.osVersion)
        free(gXPF.osVersion);
    if (gXPF.kernelInfoPlist)
        free(gXPF.kernelInfoPlist);

    XPFItem *item = gXPF.firstItem;
    while (item) {
        XPFItem *curItem = item;
        item = item->nextItem;
        free(curItem);
    }

    gXPF = (struct s_XPF){0};
    xpf_clear_error();
}
