#import "ppl.h"
#import "xpf.h"

#include <choma/PatchFinder.h>
#include <choma/arm64.h>

static uint64_t xpf_find_ppl_dispatch_section(void) {
    uint32_t bAny = 0, bAnyMask = 0, movX15Any = 0, movX15AnyMask = 0;
    arm64_gen_b_l(OPT_BOOL(false), OPT_UINT64_NONE, OPT_UINT64_NONE, &bAny, &bAnyMask);
    arm64_gen_mov_imm('z', ARM64_REG_X(15), OPT_UINT64_NONE, OPT_UINT64(0), &movX15Any, &movX15AnyMask);

    uint32_t pplCallerInst[] = {
        movX15Any,
        bAny,
        movX15Any,
        bAny,
    };
    uint32_t pplCallerMask[] = {
        movX15AnyMask,
        bAnyMask,
        movX15AnyMask,
        bAnyMask,
    };

    __block uint64_t ppl_dispatch_section = 0;
    PFPatternMetric *metric = pfmetric_pattern_init(pplCallerInst,
                                                    pplCallerMask,
                                                    sizeof(pplCallerInst),
                                                    sizeof(uint32_t));
    pfmetric_run(gXPF.kernelTextSection, metric, ^(uint64_t vmaddr, bool *stop) {
        ppl_dispatch_section = vmaddr;
        *stop = true;
    });
    pfmetric_free(metric);
    return ppl_dispatch_section;
}

static uint64_t xpf_find_ppl_enter(void) {
    uint64_t ppl_dispatch_section = xpf_item_resolve("kernelSymbol.ppl_dispatch_section");
    XPF_ASSERT(ppl_dispatch_section);
    __block uint64_t ppl_enter = 0;
    arm64_dec_b_l(pfsec_read32(gXPF.kernelTextSection, ppl_dispatch_section + 4),
                  ppl_dispatch_section + 4,
                  &ppl_enter,
                  NULL);
    return ppl_enter;
}

static uint64_t xpf_find_ppl_bootstrap_dispatch(void) {
    uint64_t ppl_enter = xpf_item_resolve("kernelSymbol.ppl_enter");
    XPF_ASSERT(ppl_enter);

    uint32_t cbzAny = 0, cbzAnyMask = 0;
    arm64_gen_cb_n_z(OPT_BOOL(false), ARM64_REG_ANY, OPT_UINT64_NONE, &cbzAny, &cbzAnyMask);

    uint64_t cbzPPLDispatchAddr = pfsec_find_next_inst(gXPF.kernelTextSection, ppl_enter, 30, cbzAny, cbzAnyMask);
    if (cbzPPLDispatchAddr) {
        uint64_t ppl_bootstrap_dispatch = 0;
        arm64_dec_cb_n_z(pfsec_read32(gXPF.kernelTextSection, cbzPPLDispatchAddr),
                         cbzPPLDispatchAddr,
                         NULL,
                         NULL,
                         &ppl_bootstrap_dispatch);
        return ppl_bootstrap_dispatch;
    } else {
        uint32_t bCondAnyInst = 0, bCondAnyMask = 0;
        arm64_gen_b_c_cond(OPT_BOOL(false),
                           OPT_UINT64_NONE,
                           OPT_UINT64_NONE,
                           ARM64_COND_ANY,
                           &bCondAnyInst,
                           &bCondAnyMask);
        uint64_t bcondPPLDispatchAddr = pfsec_find_next_inst(gXPF.kernelTextSection,
                                                             ppl_enter,
                                                             30,
                                                             bCondAnyInst,
                                                             bCondAnyMask);
        XPF_ASSERT(bcondPPLDispatchAddr);

        uint64_t ppl_bootstrap_dispatch = 0;
        arm64_dec_b_c_cond(pfsec_read32(gXPF.kernelTextSection, bcondPPLDispatchAddr),
                           bcondPPLDispatchAddr,
                           &ppl_bootstrap_dispatch,
                           NULL,
                           NULL);
        return ppl_bootstrap_dispatch;
    }
}

static uint64_t xpf_find_ppl_handler_table(void) {
    uint64_t ppl_bootstrap_dispatch = xpf_item_resolve("kernelSymbol.ppl_bootstrap_dispatch");
    XPF_ASSERT(ppl_bootstrap_dispatch);

    uint32_t addAny = 0, addAnyMask = 0;
    arm64_gen_add_imm(ARM64_REG_ANY, ARM64_REG_ANY, OPT_UINT64_NONE, &addAny, &addAnyMask);

    uint64_t addAddr = pfsec_find_next_inst(gXPF.kernelTextSection, ppl_bootstrap_dispatch, 30, addAny, addAnyMask);
    return pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection, addAddr);
}

static uint64_t xpf_find_ppl_routine(uint32_t idx) {
    uint64_t ppl_handler_table = xpf_item_resolve("kernelSymbol.ppl_handler_table");
    XPF_ASSERT(ppl_handler_table);
    return pfsec_read_pointer(gXPF.kernelDataConstSection, ppl_handler_table + (sizeof(uint64_t) * idx));
}

static uint64_t xpf_find_pmap_query_trust_cache_safe(void) {
    uint64_t pmap_lookup_in_loaded_trust_caches_internal = xpf_item_resolve(
        "kernelSymbol.pmap_lookup_in_loaded_trust_caches_internal");
    XPF_ASSERT(pmap_lookup_in_loaded_trust_caches_internal);

    uint32_t blAny = 0, blAnyMask = 0;
    arm64_gen_b_l(OPT_BOOL(true), OPT_UINT64_NONE, OPT_UINT64_NONE, &blAny, &blAnyMask);

    // Since iOS 27, a call of memcpy comes first. It is outside of the PPL, the function that we look for is not
    uint64_t pplStart = gXPF.kernelPPLTextSection->info.vmaddr;
    uint64_t pplEnd = pplStart + gXPF.kernelPPLTextSection->info.size;
    uint64_t searchStart = pmap_lookup_in_loaded_trust_caches_internal;
    uint64_t searchEnd = searchStart + (30 * sizeof(uint32_t));
    while (searchStart < searchEnd) {
        uint64_t blAddr = pfsec_find_next_inst(gXPF.kernelPPLTextSection,
                                               searchStart,
                                               (uint32_t)((searchEnd - searchStart) / sizeof(uint32_t)),
                                               blAny,
                                               blAnyMask);
        XPF_ASSERT(blAddr);

        uint64_t target = 0;
        arm64_dec_b_l(pfsec_read32(gXPF.kernelPPLTextSection, blAddr), blAddr, &target, NULL);
        if (target >= pplStart && target < pplEnd)
            return target;
        searchStart = blAddr + sizeof(uint32_t);
    }
    return 0;
}

static uint64_t xpf_find_ppl_trust_cache_rt(void) {
    uint64_t pmap_query_trust_cache_safe = xpf_item_resolve("kernelSymbol.pmap_query_trust_cache_safe");
    XPF_ASSERT(pmap_query_trust_cache_safe);

    uint32_t pacMovInst = 0, pacMovMask = 0;
    arm64_gen_mov_imm('z', ARM64_REG_ANY, OPT_UINT64(0x6653), OPT_UINT64(0), &pacMovInst, &pacMovMask);
    uint64_t pacMovAddr = pfsec_find_next_inst(gXPF.kernelPPLTextSection,
                                               pmap_query_trust_cache_safe,
                                               50,
                                               pacMovInst,
                                               pacMovMask);
    XPF_ASSERT(pacMovAddr);

    uint32_t addX0AnyInst = 0, addX0AnyMask = 0;
    arm64_gen_add_imm(ARM64_REG_X(0), ARM64_REG_ANY, OPT_UINT64_NONE, &addX0AnyInst, &addX0AnyMask);
    uint64_t ppl_trust_cache_rt_refAddr = pfsec_find_prev_inst(gXPF.kernelPPLTextSection,
                                                               pacMovAddr,
                                                               10,
                                                               addX0AnyInst,
                                                               addX0AnyMask);

    return pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelPPLTextSection, ppl_trust_cache_rt_refAddr);
}

static uint64_t xpf_find_load_static_trust_cache(void) {
    PFStringMetric *trustcacheSegmentIsZeroMetric = pfmetric_string_init(
        "trust cache segment is zero length but trust caches are available: %u @%s:%d");
    __block uint64_t trustcacheSegmentIsZeroAddr = 0;
    pfmetric_run(gXPF.kernelStringSection, trustcacheSegmentIsZeroMetric, ^(uint64_t vmaddr, bool *stop) {
        trustcacheSegmentIsZeroAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(trustcacheSegmentIsZeroMetric);
    XPF_ASSERT(trustcacheSegmentIsZeroAddr);

    __block uint64_t load_static_trust_cache_mid = 0;
    PFXrefMetric *trustcacheSegmentIsZeroXrefMetric = pfmetric_xref_init(trustcacheSegmentIsZeroAddr,
                                                                         XREF_TYPE_MASK_REFERENCE);
    pfmetric_run(gXPF.kernelTextSection, trustcacheSegmentIsZeroXrefMetric, ^(uint64_t vmaddr, bool *stop) {
        load_static_trust_cache_mid = vmaddr;
        *stop = true;
    });
    pfmetric_free(trustcacheSegmentIsZeroXrefMetric);
    XPF_ASSERT(load_static_trust_cache_mid);

    uint64_t ret = pfsec_find_function_start(gXPF.kernelTextSection, load_static_trust_cache_mid);
    return ret;
}

static uint64_t xpf_find_sptm_trust_cache_rt(void) {
    uint64_t load_static_trust_cache = xpf_item_resolve("kernelSymbol.load_static_trust_cache");
    XPF_ASSERT(load_static_trust_cache);

    // search ADRP xN, #_trust_cache_rt@PAGE;
    uint32_t inst[] = {
        0x90000000, // adrp xN, #0x...
        0xf9400000, // ldr xN, [xN, #0x...]
        0xB4000000, // cbz xN, loc_...
    };
    uint32_t mask[] = {
        0x9F000000,
        0xFFC00000,
        0xFF000000,
    };

    PFPatternMetric *metric = pfmetric_pattern_init(inst, mask, sizeof(inst), sizeof(uint32_t));
    __block uint64_t adrpAddr = 0;
    pfmetric_run_in_range(gXPF.kernelTextSection, load_static_trust_cache, -1, metric, ^(uint64_t vmaddr, bool *stop) {
        adrpAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(metric);

    uint64_t ret = pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection, adrpAddr + 4);
    return ret;
}

static uint64_t xpf_find_pmap_pin_kernel_pages(void) {
    PFStringMetric *stringMetric = pfmetric_string_init("pmap_pin_kernel_pages");
    __block uint64_t pmap_pin_kernel_pages_stringAddr = 0;
    pfmetric_run(gXPF.kernelStringSection, stringMetric, ^(uint64_t vmaddr, bool *stop) {
        pmap_pin_kernel_pages_stringAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(stringMetric);
    XPF_ASSERT(pmap_pin_kernel_pages_stringAddr);

    PFXrefMetric *xrefMetric = pfmetric_xref_init(pmap_pin_kernel_pages_stringAddr, XREF_TYPE_MASK_REFERENCE);
    __block uint64_t pmap_pin_kernel_pages = 0;
    pfmetric_run(gXPF.kernelTextSection, xrefMetric, ^(uint64_t vmaddr, bool *stop) {
        pmap_pin_kernel_pages = pfsec_find_function_start(gXPF.kernelTextSection, vmaddr);
        *stop = true;
    });
    pfmetric_free(xrefMetric);
    XPF_ASSERT(pmap_pin_kernel_pages);

    return pmap_pin_kernel_pages;
}

static uint64_t xpf_find_pmap_pin_kernel_pages_reference(uint32_t idx) {
    uint64_t pmap_pin_kernel_pages = xpf_item_resolve("kernelSymbol.pmap_pin_kernel_pages");
    XPF_ASSERT(pmap_pin_kernel_pages);

    uint32_t ldrAnyInst = 0, ldrAnyMask = 0;
    arm64_gen_ldr_imm(0,
                      LDR_STR_TYPE_UNSIGNED,
                      ARM64_REG_ANY,
                      ARM64_REG_ANY,
                      OPT_UINT64_NONE,
                      &ldrAnyInst,
                      &ldrAnyMask);

    __block uint64_t ref = 0;
    __block uint32_t f = 0;
    PFPatternMetric *metric = pfmetric_pattern_init(&ldrAnyInst, &ldrAnyMask, sizeof(ldrAnyInst), sizeof(uint32_t));
    pfmetric_run_in_range(gXPF.kernelTextSection, pmap_pin_kernel_pages, -1, metric, ^(uint64_t vmaddr, bool *stop) {
        arm64_register destinationReg;
        arm64_dec_ldr_imm(pfsec_read32(gXPF.kernelTextSection, vmaddr), &destinationReg, NULL, NULL, NULL, NULL);
        // On some kernels there is one additional ldr before the ones we're looking for
        // As this always loads into x0 and the other ones don't, we can filter it out based on that metric
        if (ARM64_REG_GET_NUM(destinationReg) != 0) {
            if (f == idx) {
                ref = pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection, vmaddr);
                *stop = true;
            }
            f++;
        }
    });

    return ref;
}

static uint64_t xpf_find_phys_attribute_clear_with_flush_range(void) {
    __block uint64_t phys_attribute_clear_stringAddr = 0;
    PFStringMetric *physAttributeMetric = pfmetric_string_init(
        "phys_attribute_clear(%#010x,%#010x,%#010x,%p,%p): invalid options @%s:%d");
    pfmetric_run(gXPF.kernelStringSection, physAttributeMetric, ^(uint64_t vmaddr, bool *stop) {
        phys_attribute_clear_stringAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(physAttributeMetric);
    XPF_ASSERT(phys_attribute_clear_stringAddr);

    __block uint64_t phys_attribute_clear_with_flush_range = 0;
    PFXrefMetric *physAttributeXrefMetric = pfmetric_xref_init(phys_attribute_clear_stringAddr,
                                                               XREF_TYPE_MASK_REFERENCE);
    pfmetric_run(gXPF.kernelTextSection, physAttributeXrefMetric, ^(uint64_t vmaddr, bool *stop) {
        phys_attribute_clear_with_flush_range = pfsec_find_function_start(gXPF.kernelTextSection, vmaddr);
        *stop = true;
    });
    pfmetric_free(physAttributeXrefMetric);
    return phys_attribute_clear_with_flush_range;
}

static uint64_t xpf_find_phys_attribute_clear_with_flush_range_reference(uint32_t idx) {
    uint64_t phys_attribute_clear_with_flush_range = xpf_item_resolve(
        "kernelSymbol.phys_attribute_clear_with_flush_range");
    XPF_ASSERT(phys_attribute_clear_with_flush_range);

    uint32_t inst[] = {
        0x90000000, // adrp xN, #0x...
        0xf9400000, // ldr xN, [xN, #0x...]
    };
    uint32_t mask[] = {
        0x9F000000,
        0xFFC00000,
    };

    // find vm_first_phys from 1st adrp
    uint64_t ret = 0;
    PFPatternMetric *metric = pfmetric_pattern_init(inst, mask, sizeof(inst), sizeof(uint32_t));
    __block uint64_t adrpAddr = 0;
    pfmetric_run_in_range(gXPF.kernelTextSection,
                          phys_attribute_clear_with_flush_range,
                          -1,
                          metric,
                          ^(uint64_t vmaddr, bool *stop) {
                              adrpAddr = vmaddr;
                              *stop = true;
                          });
    if (idx == 0) {
        ret = pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection, adrpAddr + 4);
    }

    // find vm_last_phys from 2nd adrp
    pfmetric_run_in_range(gXPF.kernelTextSection, adrpAddr + 8, -1, metric, ^(uint64_t vmaddr, bool *stop) {
        adrpAddr = vmaddr;
        *stop = true;
    });
    if (idx == 1) {
        ret = pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection, adrpAddr + 4);
    }

    // find pp_attr_table from 3rd adrp
    pfmetric_run_in_range(gXPF.kernelTextSection, adrpAddr + 8, -1, metric, ^(uint64_t vmaddr, bool *stop) {
        adrpAddr = vmaddr;
        *stop = true;
    });
    if (idx == 2) {
        ret = pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection, adrpAddr + 4);
    }

    pfmetric_free(metric);

    return ret;
}

static uint64_t xpf_find_pmap_enter_pv(void) {
    PFStringMetric *stringMetric = pfmetric_string_init("pmap_enter_pv");
    XPF_ASSERT(stringMetric);

    __block uint64_t pmap_enter_pv_stringAddr = 0;
    pfmetric_run(gXPF.kernelStringSection, stringMetric, ^(uint64_t vmaddr, bool *stop) {
        pmap_enter_pv_stringAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(stringMetric);
    XPF_ASSERT(pmap_enter_pv_stringAddr);

    PFXrefMetric *xrefMetric = pfmetric_xref_init(pmap_enter_pv_stringAddr, XREF_TYPE_MASK_REFERENCE);
    __block uint64_t pmap_enter_pv = 0;
    pfmetric_run(gXPF.kernelPPLTextSection, xrefMetric, ^(uint64_t vmaddr, bool *stop) {
        pmap_enter_pv = pfsec_find_function_start(gXPF.kernelPPLTextSection, vmaddr);
        *stop = true;
    });
    pfmetric_free(xrefMetric);

    return pmap_enter_pv;
}

static uint64_t xpf_sptm_find_get_page_table_refcnt(void) {
    PFStringMetric *stringMetric = pfmetric_string_init("sptm_get_page_table_refcnt");
    XPF_ASSERT(stringMetric);

    __block uint64_t stringAddress = 0;
    pfmetric_run(gXPF.kernelStringSection, stringMetric, ^(uint64_t vmaddr, bool *stop) {
        stringAddress = vmaddr;
        *stop = true;
    });
    pfmetric_free(stringMetric);
    XPF_ASSERT(stringAddress);

    PFXrefMetric *stringXrefMetric = pfmetric_xref_init(stringAddress, XREF_TYPE_MASK_REFERENCE);
    __block uint64_t stringXref = 0;
    pfmetric_run(gXPF.kernelTextSection, stringXrefMetric, ^(uint64_t vmaddr, bool *stop) {
        stringXref = vmaddr;
        *stop = true;
    });
    pfmetric_free(stringXrefMetric);
    XPF_ASSERT(stringXref);

    __block uint64_t callBoundary = stringXref;
    PFXrefMetric *jumpXrefMetric = pfmetric_xref_init(stringXref - 0x10, XREF_TYPE_MASK_JUMP);
    pfmetric_run(gXPF.kernelTextSection, jumpXrefMetric, ^(uint64_t vmaddr, bool *stop) {
        callBoundary = vmaddr;
        *stop = true;
    });
    pfmetric_free(jumpXrefMetric);

    uint32_t branchWithLink = 0;
    uint32_t branchWithLinkMask = 0;
    arm64_gen_b_l(OPT_BOOL(true), OPT_UINT64_NONE, OPT_UINT64_NONE, &branchWithLink, &branchWithLinkMask);
    uint64_t callAddress = pfsec_find_prev_inst(gXPF.kernelTextSection,
                                                callBoundary,
                                                10,
                                                branchWithLink,
                                                branchWithLinkMask);
    XPF_ASSERT(callAddress);

    uint64_t functionAddress = 0;
    arm64_dec_b_l(pfsec_read32(gXPF.kernelTextSection, callAddress), callAddress, &functionAddress, NULL);
    return functionAddress;
}

static uint64_t xpf_sptm_find_frame_table(void) {
    uint64_t getRefcount = xpf_item_resolve("kernelSymbol.sptm_get_page_table_refcnt");
    XPF_ASSERT(getRefcount);

    /*
     * libsptm indexes its 16-byte frame table as &frame_table[(pa - first_phys) >> 14].
     * iOS 17 and 26+ emit:
     *   lsr xIdx, xDiff, #0xa
     *   and xOff, xIdx, #0x3ffffffffffff0
     *   add xOut, xBase, xOff
     * iOS 18 emits:
     *   lsr xIdx, xDiff, #0xe
     *   add xOut, xBase, xIdx, lsl #0x4
     */
    uint32_t maskedInstructions[] = {
        0xd34afc00, // lsr x?, x?, #0xa
        0x927cc400, // and x?, x?, #0x3ffffffffffff0
        0x8b000000, // add x?, x?, x?
    };
    uint32_t maskedMasks[] = {
        0xfffffc00,
        0xfffffc00,
        0xffe0fc00,
    };

    __block uint64_t calculationAddress = 0;
    __block uint8_t baseRegNum = 0xff;
    PFPatternMetric *pattern = pfmetric_pattern_init(maskedInstructions,
                                                     maskedMasks,
                                                     sizeof(maskedInstructions),
                                                     sizeof(uint32_t));
    XPF_ASSERT(pattern);
    pfmetric_run_in_range(gXPF.kernelTextSection,
                          getRefcount,
                          getRefcount + 0x120,
                          pattern,
                          ^(uint64_t vmaddr, bool *stop) {
                              uint32_t lsrInst = pfsec_read32(gXPF.kernelTextSection, vmaddr);
                              uint32_t andInst = pfsec_read32(gXPF.kernelTextSection, vmaddr + 4);
                              uint32_t addInst = pfsec_read32(gXPF.kernelTextSection, vmaddr + 8);
                              uint8_t lsrRd = lsrInst & 0x1f;
                              uint8_t andRn = (andInst >> 5) & 0x1f;
                              uint8_t andRd = andInst & 0x1f;
                              uint8_t addRn = (addInst >> 5) & 0x1f;
                              uint8_t addRm = (addInst >> 16) & 0x1f;
                              if (andRn != lsrRd || (addRn == andRd) == (addRm == andRd)) {
                                  return;
                              }
                              calculationAddress = vmaddr;
                              baseRegNum = (addRn == andRd) ? addRm : addRn;
                              *stop = true;
                          });
    pfmetric_free(pattern);

    if (!calculationAddress) {
        uint32_t shiftedInstructions[] = {
            0xd34efc00, // lsr x?, x?, #0xe
            0x8b001000, // add x?, x?, x?, lsl #0x4
        };
        uint32_t shiftedMasks[] = {
            0xfffffc00,
            0xffe0fc00,
        };

        PFPatternMetric *shiftedPattern = pfmetric_pattern_init(shiftedInstructions,
                                                                shiftedMasks,
                                                                sizeof(shiftedInstructions),
                                                                sizeof(uint32_t));
        XPF_ASSERT(shiftedPattern);
        pfmetric_run_in_range(gXPF.kernelTextSection,
                              getRefcount,
                              getRefcount + 0x120,
                              shiftedPattern,
                              ^(uint64_t vmaddr, bool *stop) {
                                  uint32_t lsrInst = pfsec_read32(gXPF.kernelTextSection, vmaddr);
                                  uint32_t addInst = pfsec_read32(gXPF.kernelTextSection, vmaddr + 4);
                                  uint8_t lsrRd = lsrInst & 0x1f;
                                  uint8_t addRn = (addInst >> 5) & 0x1f;
                                  uint8_t addRm = (addInst >> 16) & 0x1f;
                                  if (addRm != lsrRd || addRn == lsrRd) {
                                      return;
                                  }
                                  calculationAddress = vmaddr;
                                  baseRegNum = addRn;
                                  *stop = true;
                              });
        pfmetric_free(shiftedPattern);
    }

    XPF_ASSERT(calculationAddress && baseRegNum < ARM64_REG_NUM_ZR);

    uint32_t load = 0;
    uint32_t loadMask = 0;
    XPF_ASSERT(arm64_gen_ldr_imm(0,
                                 LDR_STR_TYPE_UNSIGNED,
                                 ARM64_REG_X(baseRegNum),
                                 ARM64_REG_ANY,
                                 OPT_UINT64_NONE,
                                 &load,
                                 &loadMask)
               == 0);
    uint64_t loadAddress = pfsec_find_prev_inst(gXPF.kernelTextSection, calculationAddress, 10, load, loadMask);
    XPF_ASSERT(loadAddress);
    uint64_t frameTable = pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection, loadAddress);
    XPF_ASSERT(frameTable && (frameTable & 7) == 0);
    return frameTable;
}

static uint64_t xpf_sptm_find_pv_head_table(void) {
    //find `pte_update_wiredcnt` by xref "pmap %p (pte %p): wired count underflow @%s:%d"
    PFStringMetric *stringMetric = pfmetric_string_init("pmap %p (pte %p): wired count underflow @%s:%d");
    XPF_ASSERT(stringMetric);

    __block uint64_t wired_count_underflow_stringAddr = 0;
    pfmetric_run(gXPF.kernelStringSection, stringMetric, ^(uint64_t vmaddr, bool *stop) {
        wired_count_underflow_stringAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(stringMetric);
    XPF_ASSERT(wired_count_underflow_stringAddr);

    PFXrefMetric *xrefMetric = pfmetric_xref_init(wired_count_underflow_stringAddr, XREF_TYPE_MASK_REFERENCE);
    __block uint64_t pte_update_wiredcnt = 0;
    pfmetric_run(gXPF.kernelTextSection, xrefMetric, ^(uint64_t vmaddr, bool *stop) {
        pte_update_wiredcnt = pfsec_find_function_start(gXPF.kernelTextSection, vmaddr);
        *stop = true;
    });
    pfmetric_free(xrefMetric);

    // Find second adrp; first is vm_first_phys, second is pv_head_table
    uint32_t inst[] = {
        0x90000000, // adrp xN, #0x...
        0xf9400000, // ldr xN, [xN, #0x...]
    };
    uint32_t mask[] = {
        0x9F000000,
        0xFFC00000,
    };

    PFPatternMetric *metric = pfmetric_pattern_init(inst, mask, sizeof(inst), sizeof(uint32_t));
    __block uint64_t adrpAddr = 0;
    pfmetric_run_in_range(gXPF.kernelTextSection, pte_update_wiredcnt, -1, metric, ^(uint64_t vmaddr, bool *stop) {
        adrpAddr = vmaddr;
        *stop = true;
    });

    pfmetric_run_in_range(gXPF.kernelTextSection, adrpAddr + 8, -1, metric, ^(uint64_t vmaddr, bool *stop) {
        adrpAddr = vmaddr;
        *stop = true;
    });
    uint64_t ret = pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection, adrpAddr + 4);
    return ret;
}

/*
 * The kernel keeps a pointer to the arguments that SPTM started it with. The panic log prints the
 * load address of TXM from them: it loads that pointer, then the debug header at 0x60, and passes
 * the string. Only a single match counts, because the value is followed in the running kernel.
 */
static uint64_t xpf_sptm_find_args(void) {
    XPF_ASSERT(gXPF.kernelStringSection && gXPF.kernelTextSection && gXPF.kernelDataConstSection);

    PFStringMetric *stringMetric = pfmetric_string_init("TXM load address: %p\n");
    __block uint64_t stringAddr = 0;
    __block uint32_t stringCount = 0;
    pfmetric_run(gXPF.kernelStringSection, stringMetric, ^(uint64_t vmaddr, bool *stop) {
        stringAddr = vmaddr;
        stringCount++;
    });
    pfmetric_free(stringMetric);
    XPF_ASSERT(stringCount == 1);

    uint32_t headerLdrInst = 0, headerLdrMask = 0;
    arm64_gen_ldr_imm(0,
                      LDR_STR_TYPE_UNSIGNED,
                      ARM64_REG_ANY,
                      ARM64_REG_ANY,
                      OPT_UINT64(0x60),
                      &headerLdrInst,
                      &headerLdrMask);

    __block uint64_t args = 0;
    __block uint32_t argsCount = 0;
    PFXrefMetric *xrefMetric = pfmetric_xref_init(stringAddr, XREF_TYPE_MASK_REFERENCE);
    pfmetric_run(gXPF.kernelTextSection, xrefMetric, ^(uint64_t vmaddr, bool *stop) {
        uint64_t headerLdr = pfsec_find_prev_inst(gXPF.kernelTextSection, vmaddr, 32, headerLdrInst, headerLdrMask);
        if (!headerLdr)
            return;
        arm64_register argsReg;
        if (arm64_dec_ldr_imm(pfsec_read32(gXPF.kernelTextSection, headerLdr), NULL, &argsReg, NULL, NULL, NULL) != 0)
            return;

        uint32_t argsLdrInst = 0, argsLdrMask = 0;
        arm64_gen_ldr_imm(0,
                          LDR_STR_TYPE_UNSIGNED,
                          argsReg,
                          ARM64_REG_ANY,
                          OPT_UINT64_NONE,
                          &argsLdrInst,
                          &argsLdrMask);
        uint64_t argsLdr = pfsec_find_prev_inst(gXPF.kernelTextSection, headerLdr, 8, argsLdrInst, argsLdrMask);
        if (!argsLdr)
            return;
        uint64_t resolved = pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection, argsLdr);
        if (!resolved || !pfsec_contains_vmaddr(gXPF.kernelDataConstSection, resolved))
            return;
        args = resolved;
        argsCount++;
    });
    pfmetric_free(xrefMetric);
    XPF_ASSERT(argsCount == 1);
    return args;
}

static uint64_t xpf_find_pv_head_table(void) {
    uint64_t pmap_enter_pv = xpf_item_resolve("kernelSymbol.pmap_enter_pv");
    XPF_ASSERT(pmap_enter_pv);

    uint32_t ldrAnyInst = 0, ldrAnyMask = 0;
    arm64_gen_ldr_imm(0,
                      LDR_STR_TYPE_UNSIGNED,
                      ARM64_REG_ANY,
                      ARM64_REG_ANY,
                      OPT_UINT64_NONE,
                      &ldrAnyInst,
                      &ldrAnyMask);

    uint64_t ref = pfsec_find_next_inst(gXPF.kernelPPLTextSection, pmap_enter_pv, 0, ldrAnyInst, ldrAnyMask);
    XPF_ASSERT(ref);
    return pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelPPLTextSection, ref);
}

void xpf_ppl_init(void) {
    if (gXPF.kernelIsArm64e) {
        if (!gXPF.isSPTMDevice) {
            xpf_item_register("kernelSymbol.ppl_enter", xpf_find_ppl_enter, NULL);
            xpf_item_register("kernelSymbol.ppl_bootstrap_dispatch", xpf_find_ppl_bootstrap_dispatch, NULL);
            xpf_item_register("kernelSymbol.ppl_dispatch_section", xpf_find_ppl_dispatch_section, NULL);
            xpf_item_register("kernelSymbol.ppl_handler_table", xpf_find_ppl_handler_table, NULL);
            xpf_item_register("kernelSymbol.pmap_lookup_in_loaded_trust_caches_internal",
                              xpf_find_ppl_routine,
                              (void *)(uint32_t)41);
            xpf_item_register("kernelSymbol.pmap_pin_kernel_pages", xpf_find_pmap_pin_kernel_pages, NULL);
            xpf_item_register("kernelSymbol.pmap_enter_pv", xpf_find_pmap_enter_pv, NULL);
        }

        if (gXPF.isSPTMDevice) {
            xpf_item_register("kernelSymbol.sptm_get_page_table_refcnt", xpf_sptm_find_get_page_table_refcnt, NULL);
            xpf_item_register("kernelSymbol.libsptm_frame_table", xpf_sptm_find_frame_table, NULL);
            xpf_item_register("kernelSymbol.sptm_args", xpf_sptm_find_args, NULL);
            xpf_item_register("kernelSymbol.phys_attribute_clear_with_flush_range",
                              xpf_find_phys_attribute_clear_with_flush_range,
                              NULL);
            xpf_item_register("kernelSymbol.vm_first_phys",
                              xpf_find_phys_attribute_clear_with_flush_range_reference,
                              (void *)(uint32_t)0);
            xpf_item_register("kernelSymbol.vm_last_phys",
                              xpf_find_phys_attribute_clear_with_flush_range_reference,
                              (void *)(uint32_t)1);
            xpf_item_register("kernelSymbol.pv_head_table", xpf_sptm_find_pv_head_table, NULL);
        } else {
            xpf_item_register("kernelSymbol.vm_first_phys",
                              xpf_find_pmap_pin_kernel_pages_reference,
                              (void *)(uint32_t)0);
            xpf_item_register("kernelSymbol.vm_last_phys",
                              xpf_find_pmap_pin_kernel_pages_reference,
                              (void *)(uint32_t)1);
            xpf_item_register("kernelSymbol.pv_head_table", xpf_find_pv_head_table, NULL);
        }

        if (xpf_darwin_version_at_least(22, 0, 0)) {
            // iOS >=16
            if (gXPF.isSPTMDevice) {
                xpf_item_register("kernelSymbol.load_static_trust_cache", xpf_find_load_static_trust_cache, NULL);
                xpf_item_register("kernelSymbol.ppl_trust_cache_rt", xpf_find_sptm_trust_cache_rt, NULL);
            } else {
                xpf_item_register("kernelSymbol.pmap_query_trust_cache_safe",
                                  xpf_find_pmap_query_trust_cache_safe,
                                  NULL);
                xpf_item_register("kernelSymbol.ppl_trust_cache_rt", xpf_find_ppl_trust_cache_rt, NULL);
            }
        }
    }
}
