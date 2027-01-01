#include "trustcache_nokcall_kernel.h"

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "info.h"
#include "primitives.h"
#include "private/internal_scattered_read.h"
#include "translation.h"
#include "trustcache_diag.h"
#include "trustcache_nokcall_word32.h"

#ifndef DEBUG
#define DEBUG 0
#endif

#define TCNK_RUNTIME_CONFIG_MASK UINT64_C(0x00010101)
#define TCNK_POINTER_MINIMUM UINT64_C(0xFFFF000000000000)
#define TCNK_POINTER_SIGN_BIT UINT64_C(0x0080000000000000)
#define TCNK_SHARED_CARRIER_TYPE UINT8_C(2)
// The highest type that is loaded: 0x18 up to iOS 26.0, 0x19 from iOS 26.2, 0x1B from iOS 27.0
#define TCNK_NODE_TYPE_LAST UINT8_C(0x1B)

typedef tcnl_node_view tcnk_node;

typedef struct {
    uint32_t version;
    uint8_t uuid[TCNM_MARKER_SIZE];
    uint32_t length;
} __attribute__((packed)) tcnk_file_header;

struct tcnk_kernel {
    uint64_t listSlot;
    tcnl_layout layout;
    tcnk_reload_signed_source reload;
    void *reloadContext;
};

_Static_assert(sizeof(tcnk_file_header) == TCNM_FILE_HEADER_SIZE, "trust-cache file header layout changed");

static int tcnk_backend_read(void *context, uint64_t address, void *output, size_t size);
static int tcnk_backend_read_bulk(void *context, uint64_t address, void *output, size_t size);
static int tcnk_backend_protected_compare_replace32(void *context,
                                                    uint64_t address,
                                                    uint32_t expected,
                                                    uint32_t desired);
static int tcnk_backend_write_detached(void *context, uint64_t address, const void *bytes, size_t size);
static int tcnk_backend_reload_signed_source(void *context, uint8_t sourceKind);
static int tcnk_backend_random_bytes(void *context, void *output, size_t size);
static tcnl_layout tcnk_system_layout(void);
static int tcnk_validate_environment(const tcnl_layout *layout);
static bool tcnk_power_of_two(uint64_t value);
static int tcnk_status(int status);
static uint64_t tcnk_canonical_pointer(uint64_t rawPointer);
static bool tcnk_pointer(uint64_t rawPointer, size_t alignment, uint64_t *pointerOut);
static int tcnk_read_kernel(uint64_t address, void *output, size_t size);
static int tcnk_read_node(const tcnl_layout *layout, uint64_t address, tcnk_node *nodeOut, uint8_t **rawOut);
static int tcnk_validate_file(const char *role, uint64_t nodeAddress, uint64_t moduleAddress, uint64_t declaredSize);
static int tcnk_validate_node(const tcnl_layout *layout,
                              const char *role,
                              uint64_t nodeAddress,
                              uint8_t minimumType,
                              uint8_t maximumType);
static bool tcnk_runtime_shape_is_valid(const uint64_t runtime[5]);
static int tcnk_runtime_candidate(const tcnl_layout *layout, uint64_t runtimeAddress, uint64_t *listSlotOut);
static int tcnk_resolve_list_slot(const tcnl_layout *layout, uint64_t *listSlotOut);

static int tcnk_record_status(const char *phase, int status) {
    if (status != 0) {
        trustcache_diag_record_failure(phase, status, NULL);
    }
    return status;
}

static void tcnk_record_pointer_rejection(const char *phase, uint64_t rawPointer, size_t alignment) {
    trustcache_diag_record_failure(phase,
                                   EFAULT,
                                   "raw=0x%llx canonical=0x%llx mask=0x%llx min=0x%llx align=%zu",
                                   (unsigned long long)rawPointer,
                                   (unsigned long long)tcnk_canonical_pointer(rawPointer),
                                   (unsigned long long)kernel_pointer_mask(),
                                   (unsigned long long)TCNK_POINTER_MINIMUM,
                                   alignment);
}

int tcnk_kernel_create(tcnk_reload_signed_source reload, void *reloadContext, tcnk_kernel **kernelOut) {
    if (!kernelOut)
        return EINVAL;
    *kernelOut = NULL;

    tcnl_layout layout = tcnk_system_layout();
    int status = tcnk_validate_environment(&layout);
    if (status != 0)
        return tcnk_record_status("kernel.environment", status);

    tcnk_kernel *kernel = calloc(1, sizeof(*kernel));
    if (!kernel)
        return ENOMEM;
    kernel->layout = layout;
    kernel->reload = reload;
    kernel->reloadContext = reloadContext;

    status = tcnk_resolve_list_slot(&kernel->layout, &kernel->listSlot);
    if (status != 0) {
        tcnk_record_status("kernel.resolve_list_slot", status);
        tcnk_kernel_destroy(kernel);
        return status;
    }

    *kernelOut = kernel;
    return 0;
}

int tcnk_kernel_prepare(tcnk_kernel *kernel, tcnc_config *configOut, tcnc_backend *backendOut) {
    if (!configOut || !backendOut)
        return EINVAL;
    memset(configOut, 0, sizeof(*configOut));
    memset(backendOut, 0, sizeof(*backendOut));
    if (!kernel || !kernel->listSlot)
        return EINVAL;

    uint64_t pageSize = vm_real_kernel_page_size;
    uint64_t pointerMask = kernel_pointer_mask();
    if (!tcnk_power_of_two(pageSize) || !pointerMask) {
        trustcache_diag_record_failure("kernel.prepare.paging",
                                       EPROTO,
                                       "page_size=0x%llx ptr_mask=0x%llx",
                                       (unsigned long long)pageSize,
                                       (unsigned long long)pointerMask);
        return EPROTO;
    }

    *configOut = (tcnc_config){
        .listSlot = kernel->listSlot,
        .pointerMask = pointerMask,
        .pointerMinimum = TCNK_POINTER_MINIMUM,
        .pageSize = pageSize,
        .layout = kernel->layout,
        .sharedType = TCNK_SHARED_CARRIER_TYPE,
    };
    *backendOut = (tcnc_backend){
        .read = tcnk_backend_read,
        .read_bulk = tcnk_backend_read_bulk,
        .protected_compare_replace32 = tcnk_backend_protected_compare_replace32,
        .write_detached = tcnk_backend_write_detached,
        .reload_signed_source = kernel->reload ? tcnk_backend_reload_signed_source : NULL,
        .random_bytes = tcnk_backend_random_bytes,
        .context = kernel,
    };
    return 0;
}

void tcnk_kernel_destroy(tcnk_kernel *kernel) {
    free(kernel);
}

void tcnk_kernel_destroy_context(void *context) {
    tcnk_kernel_destroy(context);
}

static tcnl_layout tcnk_system_layout(void) {
    return (tcnl_layout){
        .nodeSize = ksizeof(trustcache),
        .nextOffset = koffsetof(trustcache, nextptr),
        .previousOffset = koffsetof(trustcache, prevptr),
        .typeOffset = koffsetof(trustcache, type),
        .moduleSizeOffset = koffsetof(trustcache, size),
        .moduleOffset = koffsetof(trustcache, fileptr),
    };
}

static int tcnk_validate_environment(const tcnl_layout *layout) {
    uint64_t pageSize = vm_real_kernel_page_size;
    uint64_t pointerMask = kernel_pointer_mask();
    trustcache_diag_append("tc_env",
                           "protection=%s page_size=0x%llx t1sz=%llu ptr_mask=0x%llx node_size=0x%x next=0x%x "
                           "prev=0x%x type=0x%x size=0x%x file=0x%x",
                           system_info_uses_sptm() ? "sptm" : "ppl",
                           (unsigned long long)pageSize,
                           (unsigned long long)kconstant(T1SZ_BOOT),
                           (unsigned long long)pointerMask,
                           layout ? layout->nodeSize : 0U,
                           layout ? layout->nextOffset : 0U,
                           layout ? layout->previousOffset : 0U,
                           layout ? layout->typeOffset : 0U,
                           layout ? layout->moduleSizeOffset : 0U,
                           layout ? layout->moduleOffset : 0U);
    if (!tcnk_power_of_two(pageSize) || pageSize < sizeof(uint64_t) || !pointerMask) {
        trustcache_diag_record_failure("kernel.environment.paging",
                                       EPROTO,
                                       "page_size=0x%llx t1sz=%llu ptr_mask=0x%llx",
                                       (unsigned long long)pageSize,
                                       (unsigned long long)kconstant(T1SZ_BOOT),
                                       (unsigned long long)pointerMask);
        return EPROTO;
    }
    int status = tcnl_layout_validate(layout);
    return status != 0 ? status : tcn_word32_environment_status();
}

static bool tcnk_power_of_two(uint64_t value) {
    return value && (value & (value - 1)) == 0;
}

static int tcnk_status(int status) {
    return status == 0 ? 0 : (status > 0 && status <= ELAST ? status : EIO);
}

static uint64_t tcnk_canonical_pointer(uint64_t rawPointer) {
    uint64_t pointerMask = kernel_pointer_mask();
    return (rawPointer & TCNK_POINTER_SIGN_BIT) ? rawPointer | pointerMask : rawPointer & ~pointerMask;
}

static bool tcnk_pointer(uint64_t rawPointer, size_t alignment, uint64_t *pointerOut) {
    if (!rawPointer || !alignment || (alignment & (alignment - 1)) != 0) {
        return false;
    }
    uint64_t pointer = tcnk_canonical_pointer(rawPointer);
    if (pointer < TCNK_POINTER_MINIMUM || (pointer & (alignment - 1)) != 0) {
        return false;
    }
    if (pointerOut)
        *pointerOut = pointer;
    return true;
}

static int tcnk_read_kernel(uint64_t address, void *output, size_t size) {
    if (!address || !output || !size)
        return EINVAL;
    if (address > UINT64_MAX - (size - 1))
        return EOVERFLOW;
    memset(output, 0, size);

    if (gPrimitives.kreadbuf) {
        int status = tcnk_status(gPrimitives.kreadbuf(address, output, size));
        if (status != 0) {
            trustcache_diag_record_failure("kernel.read.kreadbuf",
                                           status,
                                           "va=0x%llx size=0x%zx",
                                           (unsigned long long)address,
                                           size);
        }
        return status;
    }
    if (!gPrimitives.physreadbuf || (!gPrimitives.kvtophys && !gPrimitives.vtophys)) {
        trustcache_diag_record_failure("kernel.read.primitives",
                                       ENOTSUP,
                                       "va=0x%llx size=0x%zx physread=%d kvtophys=%d vtophys=%d",
                                       (unsigned long long)address,
                                       size,
                                       gPrimitives.physreadbuf != NULL,
                                       gPrimitives.kvtophys != NULL,
                                       gPrimitives.vtophys != NULL);
        return ENOTSUP;
    }

    uint64_t pageSize = vm_real_kernel_page_size;
    size_t completed = 0;
    while (completed < size) {
        uint64_t currentAddress = address + completed;
        size_t pageRemaining = (size_t)(pageSize - (currentAddress & (pageSize - 1)));
        size_t chunk = size - completed;
        if (chunk > pageRemaining)
            chunk = pageRemaining;

        errno = 0;
        uint64_t physicalAddress = kvtophys(currentAddress);
        if (!physicalAddress) {
            int status = errno ? errno : ENXIO;
            trustcache_diag_record_failure("kernel.read.kvtophys",
                                           status,
                                           "va=0x%llx offset=0x%zx size=0x%zx",
                                           (unsigned long long)currentAddress,
                                           completed,
                                           size);
            return status;
        }
        int status = tcnk_status(gPrimitives.physreadbuf(physicalAddress, (uint8_t *)output + completed, chunk));
        if (status != 0) {
            trustcache_diag_record_failure("kernel.read.physreadbuf",
                                           status,
                                           "va=0x%llx pa=0x%llx chunk=0x%zx",
                                           (unsigned long long)currentAddress,
                                           (unsigned long long)physicalAddress,
                                           chunk);
            return status;
        }
        completed += chunk;
    }
    return 0;
}

static int tcnk_read_node(const tcnl_layout *layout, uint64_t address, tcnk_node *nodeOut, uint8_t **rawOut) {
    if (!layout || !nodeOut)
        return EINVAL;
    if (rawOut)
        *rawOut = NULL;
    uint8_t *raw = malloc(layout->nodeSize);
    if (!raw)
        return ENOMEM;
    int status = tcnk_read_kernel(address, raw, layout->nodeSize);
    if (status == 0)
        status = tcnl_node_decode(layout, raw, layout->nodeSize, nodeOut);
    if (status == 0 && rawOut) {
        *rawOut = raw;
    } else {
        free(raw);
    }
    return status;
}

static int tcnk_validate_file(const char *role, uint64_t nodeAddress, uint64_t moduleAddress, uint64_t declaredSize) {
    tcnk_file_header file = {0};
    int status = tcnk_read_kernel(moduleAddress, &file, sizeof(file));
    if (status != 0) {
        trustcache_diag_record_failure("kernel.validate_file.read",
                                       status,
                                       "role=%s node=0x%llx module=0x%llx declared_size=0x%llx",
                                       role,
                                       (unsigned long long)nodeAddress,
                                       (unsigned long long)moduleAddress,
                                       (unsigned long long)declaredSize);
        return status;
    }

    size_t stride = tcnm_entry_stride(file.version);
    uint64_t moduleSize = 0;
    status = tcnl_resolve_module_size(declaredSize, file.length, stride, sizeof(file), &moduleSize);
    if (status != 0) {
        trustcache_diag_append_hex("tc_file_raw", &file, sizeof(file));
        trustcache_diag_record_failure("kernel.validate_file.size",
                                       status,
                                       "role=%s node=0x%llx module=0x%llx declared_size=0x%llx ver=%u len=%u stride=%zu",
                                       role,
                                       (unsigned long long)nodeAddress,
                                       (unsigned long long)moduleAddress,
                                       (unsigned long long)declaredSize,
                                       file.version,
                                       file.length,
                                       stride);
        return status;
    }
    if (moduleAddress > UINT64_MAX - (moduleSize - 1)) {
        trustcache_diag_record_failure("kernel.validate_file.overflow",
                                       EOVERFLOW,
                                       "role=%s node=0x%llx module=0x%llx module_size=0x%llx",
                                       role,
                                       (unsigned long long)nodeAddress,
                                       (unsigned long long)moduleAddress,
                                       (unsigned long long)moduleSize);
        return EOVERFLOW;
    }
    return 0;
}

static int tcnk_validate_node(const tcnl_layout *layout,
                              const char *role,
                              uint64_t nodeAddress,
                              uint8_t minimumType,
                              uint8_t maximumType) {
    tcnk_node node = {0};
    uint8_t *raw = NULL;
    int status = tcnk_read_node(layout, nodeAddress, &node, &raw);
    if (status != 0) {
        trustcache_diag_record_failure("kernel.validate_node.read",
                                       status,
                                       "role=%s node=0x%llx",
                                       role,
                                       (unsigned long long)nodeAddress);
        return status;
    }
    trustcache_diag_append("tc_node_check",
                           "role=%s node=0x%llx type=0x%x allowed=0x%x..0x%x next=0x%llx prev=0x%llx module=0x%llx "
                           "size=0x%llx",
                           role,
                           (unsigned long long)nodeAddress,
                           node.type,
                           minimumType,
                           maximumType,
                           (unsigned long long)node.next,
                           (unsigned long long)node.previous,
                           (unsigned long long)node.module,
                           (unsigned long long)node.moduleSize);
    if (node.type < minimumType || node.type > maximumType) {
        trustcache_diag_append_hex("tc_node_raw", raw, layout->nodeSize);
        trustcache_diag_record_failure("kernel.validate_node.type",
                                       EPROTO,
                                       "role=%s node=0x%llx observed_type=0x%x allowed=0x%x..0x%x type_off=0x%x",
                                       role,
                                       (unsigned long long)nodeAddress,
                                       node.type,
                                       minimumType,
                                       maximumType,
                                       layout->typeOffset);
        free(raw);
        return EPROTO;
    }

    uint64_t moduleAddress = 0;
    if (!tcnk_pointer(node.module, 1, &moduleAddress)) {
        trustcache_diag_append_hex("tc_node_raw", raw, layout->nodeSize);
        tcnk_record_pointer_rejection("kernel.node_module", node.module, 1);
        free(raw);
        return EFAULT;
    }
    free(raw);
    return tcnk_validate_file(role, nodeAddress, moduleAddress, node.moduleSize);
}

/*
 * runtime[3] is an optional engineering node, not a reserved zero field.
 * A populated slot is validated as a pointer in tcnk_runtime_candidate().
 */
static bool tcnk_runtime_shape_is_valid(const uint64_t runtime[5]) {
    return runtime && runtime[0] && (runtime[1] & ~TCNK_RUNTIME_CONFIG_MASK) == 0 && runtime[2] && runtime[4];
}

static int tcnk_runtime_candidate(const tcnl_layout *layout, uint64_t runtimeAddress, uint64_t *listSlotOut) {
    if (!runtimeAddress || !listSlotOut)
        return EINVAL;
    uint64_t runtime[5] = {0};
    int status = tcnk_read_kernel(runtimeAddress, runtime, sizeof(runtime));
    if (status != 0) {
        trustcache_diag_record_failure("kernel.runtime_read",
                                       status,
                                       "runtime_addr=0x%llx",
                                       (unsigned long long)runtimeAddress);
        return status;
    }
    trustcache_diag_append("tc_runtime",
                           "addr=0x%llx rt0=0x%llx rt1=0x%llx rt2_static=0x%llx rt3_eng=0x%llx rt4_list_slot=0x%llx",
                           (unsigned long long)runtimeAddress,
                           (unsigned long long)runtime[0],
                           (unsigned long long)runtime[1],
                           (unsigned long long)runtime[2],
                           (unsigned long long)runtime[3],
                           (unsigned long long)runtime[4]);
    if (!tcnk_runtime_shape_is_valid(runtime)) {
        trustcache_diag_record_failure("kernel.runtime_shape",
                                       ENOENT,
                                       "rt0=0x%llx rt1=0x%llx mask=0x%llx rt2=0x%llx rt4=0x%llx",
                                       (unsigned long long)runtime[0],
                                       (unsigned long long)runtime[1],
                                       (unsigned long long)TCNK_RUNTIME_CONFIG_MASK,
                                       (unsigned long long)runtime[2],
                                       (unsigned long long)runtime[4]);
        return ENOENT;
    }

    uint64_t staticNodeAddress = 0;
    uint64_t listSlot = 0;
    bool staticNodeValid = tcnk_pointer(runtime[2], sizeof(uint64_t), &staticNodeAddress);
    bool engineeringNodeValid = !runtime[3] || tcnk_pointer(runtime[3], sizeof(uint64_t), NULL);
    bool listSlotValid = tcnk_pointer(runtime[4], sizeof(uint64_t), &listSlot);
    if (!staticNodeValid || !engineeringNodeValid || !listSlotValid) {
        if (!staticNodeValid) {
            tcnk_record_pointer_rejection("kernel.runtime_static_node", runtime[2], sizeof(uint64_t));
        }
        if (!engineeringNodeValid) {
            tcnk_record_pointer_rejection("kernel.runtime_engineering_node", runtime[3], sizeof(uint64_t));
        }
        if (!listSlotValid) {
            tcnk_record_pointer_rejection("kernel.runtime_list_slot", runtime[4], sizeof(uint64_t));
        }
        return EFAULT;
    }

    status = tcnk_validate_node(layout, "static_node", staticNodeAddress, 0, 0);
    if (status != 0)
        return status;

    uint64_t headRaw = 0;
    status = tcnk_read_kernel(listSlot, &headRaw, sizeof(headRaw));
    if (status != 0) {
        trustcache_diag_record_failure("kernel.list_head.read",
                                       status,
                                       "list_slot=0x%llx",
                                       (unsigned long long)listSlot);
        return status;
    }
    trustcache_diag_append("tc_list_head",
                           "list_slot=0x%llx head_raw=0x%llx",
                           (unsigned long long)listSlot,
                           (unsigned long long)headRaw);
    if (headRaw) {
        uint64_t headAddress = 0;
        if (!tcnk_pointer(headRaw, sizeof(uint64_t), &headAddress)) {
            tcnk_record_pointer_rejection("kernel.list_head", headRaw, sizeof(uint64_t));
            return EFAULT;
        }
        status = tcnk_validate_node(layout, "list_head", headAddress, TCNK_SHARED_CARRIER_TYPE, TCNK_NODE_TYPE_LAST);
        if (status != 0)
            return status;
    }

    *listSlotOut = listSlot;
    return 0;
}

static int tcnk_resolve_list_slot(const tcnl_layout *layout, uint64_t *listSlotOut) {
    if (!listSlotOut)
        return EINVAL;
    *listSlotOut = 0;

    bool usesSptm = system_info_uses_sptm();
    uint64_t runtimeSymbol = usesSptm ? ksymbol_txm(txm_trustcache_root) : ksymbol(ppl_trust_cache_rt);
    if (usesSptm) {
        trustcache_diag_append("tc_anchor",
                               "source=txm_trustcache_root addr=0x%llx raw_sym=0x%llx txm_base=0x%llx "
                               "static_txm_base=0x%llx",
                               (unsigned long long)runtimeSymbol,
                               (unsigned long long)gSystemInfo.kernelSymbol.txm_trustcache_root,
                               (unsigned long long)kconstant(txmBase),
                               (unsigned long long)kconstant(staticTxmBase));
    } else {
        trustcache_diag_append("tc_anchor",
                               "source=ppl_trust_cache_rt addr=0x%llx raw_sym=0x%llx slide=0x%llx",
                               (unsigned long long)runtimeSymbol,
                               (unsigned long long)gSystemInfo.kernelSymbol.ppl_trust_cache_rt,
                               (unsigned long long)kconstant(slide));
    }
    if (!runtimeSymbol)
        return tcnk_record_status("kernel.runtime_anchor", ENOENT);

    /* Both finders resolve the runtime structure whose +0x20 word owns the list slot. */
    int status = tcnk_runtime_candidate(layout, runtimeSymbol, listSlotOut);
    return tcnk_record_status(usesSptm ? "kernel.txm_runtime_anchor" : "kernel.ppl_runtime_anchor", status);
}

static int tcnk_backend_read(void *context, uint64_t address, void *output, size_t size) {
    if (!context)
        return EINVAL;
    return tcnk_read_kernel(address, output, size);
}

static int tcnk_backend_read_bulk(void *context, uint64_t address, void *output, size_t size) {
    if (!context)
        return EINVAL;
    // Scatter Full-alias loads within pages, retaining the original bulk read
    // as the fallback for other transports or a failed scattered read.
    if (rlx_internal_scattered_read_enabled()) {
        int status = rlx_internal_scattered_kreadbuf(address, output, size);
        if (status == 0)
            return 0;
    }
    return tcnk_read_kernel(address, output, size);
}

static int tcnk_backend_protected_compare_replace32(void *context,
                                                    uint64_t address,
                                                    uint32_t expected,
                                                    uint32_t desired) {
    if (!context || !address) {
        return EINVAL;
    }
    if ((address & (sizeof(uint32_t) - 1)) != 0) {
        return EINVAL;
    }
    return tcn_word32_compare_replace(address, expected, desired);
}

static int tcnk_backend_write_detached(void *context, uint64_t address, const void *bytes, size_t size) {
    if (!context || !address || (!bytes && size) || address > UINT64_MAX - size)
        return EINVAL;
    if (!size)
        return 0;
    return tcnk_status(kwritebuf_protected(address, bytes, size));
}

static int tcnk_backend_reload_signed_source(void *context, uint8_t sourceKind) {
    tcnk_kernel *kernel = context;
    if (!kernel)
        return EINVAL;
    if (sourceKind != TCNM_SOURCE_APP && sourceKind != TCNM_SOURCE_OS) {
        return EINVAL;
    }
    if (!kernel->reload)
        return ENOTSUP;
    return tcnk_status(kernel->reload(kernel->reloadContext, sourceKind));
}

static int tcnk_backend_random_bytes(void *context, void *output, size_t size) {
    if (!context || !output || !size)
        return EINVAL;
    arc4random_buf(output, size);
    return 0;
}
