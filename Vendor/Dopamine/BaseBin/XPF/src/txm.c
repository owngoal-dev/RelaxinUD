#include <choma/PatchFinder.h>
#include <choma/PatchFinder_arm64.h>
#include <choma/arm64.h>

#include "txm.h"
#include "xpf.h"

/*
 * Ported from Dopamine 3.x XPF. The string anchors the exact TXM routine that
 * consumes the device-tree trust-cache range. Its setup caller initializes
 * txm_trustcache_root immediately before calling that routine.
 */
static uint64_t xpf_find_txm_device_tree_trust_cache_range(void) {
    __block uint64_t memoryMapString = 0;
    PFStringMetric *stringMetric = pfmetric_string_init("/chosen/memory-map");
    pfmetric_run(gXPF.txmStringSection, stringMetric, ^(uint64_t vmaddr, bool *stop) {
        memoryMapString = vmaddr;
        *stop = true;
    });
    pfmetric_free(stringMetric);
    XPF_ASSERT(memoryMapString);

    __block uint64_t function = 0;
    PFXrefMetric *xrefMetric = pfmetric_xref_init(memoryMapString, XREF_TYPE_MASK_REFERENCE);
    pfmetric_run(gXPF.txmTextSection, xrefMetric, ^(uint64_t vmaddr, bool *stop) {
        function = pfsec_find_function_start(gXPF.txmTextSection, vmaddr);
        *stop = true;
    });
    pfmetric_free(xrefMetric);
    XPF_ASSERT(function);
    return function;
}

static uint64_t xpf_find_txm_trustcache_root(void) {
    uint64_t rangeFunction = xpf_item_resolve("kernelSymbol.txm_deviceTreeTrustCacheRange");
    XPF_ASSERT(rangeFunction);

    __block uint64_t caller = 0;
    PFXrefMetric *xrefMetric = pfmetric_xref_init(rangeFunction, XREF_TYPE_MASK_CALL);
    pfmetric_run(gXPF.txmTextSection, xrefMetric, ^(uint64_t vmaddr, bool *stop) {
        caller = vmaddr;
        *stop = true;
    });
    pfmetric_free(xrefMetric);
    XPF_ASSERT(caller);

    uint32_t clearByteInstruction = 0;
    uint32_t clearByteMask = 0;
    arm64_gen_str_imm('b',
                      LDR_STR_TYPE_UNSIGNED,
                      ARM64_REG_W(ARM64_REG_NUM_ZR),
                      ARM64_REG_ANY,
                      OPT_UINT64_NONE,
                      &clearByteInstruction,
                      &clearByteMask);
    uint64_t clearByte = pfsec_find_prev_inst(gXPF.txmTextSection, caller, 100, clearByteInstruction, clearByteMask);
    XPF_ASSERT(clearByte);

    uint32_t storeInstruction = 0;
    uint32_t storeMask = 0;
    arm64_gen_str_imm(0,
                      LDR_STR_TYPE_UNSIGNED,
                      ARM64_REG_ANY,
                      ARM64_REG_ANY,
                      OPT_UINT64_NONE,
                      &storeInstruction,
                      &storeMask);
    uint64_t store = pfsec_find_next_inst(gXPF.txmTextSection,
                                          clearByte + sizeof(uint32_t),
                                          10,
                                          storeInstruction,
                                          storeMask);
    XPF_ASSERT(store);

    return pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.txmTextSection, store);
}

static uint64_t xpf_find_txm_developer_mode_storage(void) {
    __block uint64_t licenseString = 0;
    PFStringMetric *stringMetric = pfmetric_string_init("research.com.apple.license-to-operate");
    pfmetric_run(gXPF.txmStringSection, stringMetric, ^(uint64_t vmaddr, bool *stop) {
        licenseString = vmaddr;
        *stop = true;
    });
    pfmetric_free(stringMetric);
    XPF_ASSERT(licenseString);

    __block uint64_t licenseStringXref = 0;
    PFXrefMetric *xrefMetric = pfmetric_xref_init(licenseString, XREF_TYPE_MASK_REFERENCE);
    pfmetric_run(gXPF.txmTextSection, xrefMetric, ^(uint64_t vmaddr, bool *stop) {
        licenseStringXref = vmaddr;
        *stop = true;
    });
    pfmetric_free(xrefMetric);
    XPF_ASSERT(licenseStringXref);

    __block uint64_t afterLoad = licenseStringXref;
    PFXrefMetric *jumpMetric = pfmetric_xref_init(afterLoad, XREF_TYPE_MASK_JUMP);
    pfmetric_run(gXPF.txmTextSection, jumpMetric, ^(uint64_t vmaddr, bool *stop) {
        if (afterLoad == licenseStringXref) {
            afterLoad = vmaddr;
            return;
        }
        uint64_t currentDistance = vmaddr < licenseStringXref ? licenseStringXref - vmaddr : vmaddr - licenseStringXref;
        uint64_t previousDistance = afterLoad < licenseStringXref ? licenseStringXref - afterLoad
                                                                  : afterLoad - licenseStringXref;
        if (currentDistance < previousDistance)
            afterLoad = vmaddr;
    });
    pfmetric_free(jumpMetric);

    uint32_t loadByteInstruction = 0;
    uint32_t loadByteMask = 0;
    arm64_gen_ldr_imm('b',
                      LDR_STR_TYPE_UNSIGNED,
                      ARM64_REG_ANY,
                      ARM64_REG_ANY,
                      OPT_UINT64_NONE,
                      &loadByteInstruction,
                      &loadByteMask);
    uint64_t loadByte = pfsec_find_prev_inst(gXPF.txmTextSection, afterLoad, 20, loadByteInstruction, loadByteMask);
    XPF_ASSERT(loadByte);
    return pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.txmTextSection, loadByte);
}

void xpf_txm_init(void) {
    if (!gXPF.isSPTMDevice || !gXPF.txm || !gXPF.txmTextSection || !gXPF.txmStringSection)
        return;
    xpf_item_register("kernelSymbol.txm_deviceTreeTrustCacheRange", xpf_find_txm_device_tree_trust_cache_range, NULL);
    xpf_item_register("kernelSymbol.txm_trustcache_root", xpf_find_txm_trustcache_root, NULL);
    xpf_item_register("kernelSymbol.txm_developer_mode_storage", xpf_find_txm_developer_mode_storage, NULL);
}
