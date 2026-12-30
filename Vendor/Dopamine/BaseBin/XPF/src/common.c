#include "xpf.h"

#include <assert.h>

static uint64_t xpf_sptm_find_arm_vm_init(void) {
    PFStringMetric *unsupportedMemMetric = pfmetric_string_init("Unsupported memory configuration %lx @%s:%d");
    __block uint64_t unsupportedMemAddr = 0;
    pfmetric_run(gXPF.kernelStringSection, unsupportedMemMetric, ^(uint64_t vmaddr, bool *stop) {
        unsupportedMemAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(unsupportedMemMetric);
    XPF_ASSERT(unsupportedMemAddr);

    __block uint64_t arm_init_mid = 0;
    PFXrefMetric *unsupportedMemXrefMetric = pfmetric_xref_init(unsupportedMemAddr, XREF_TYPE_MASK_REFERENCE);
    pfmetric_run(gXPF.kernelTextSection, unsupportedMemXrefMetric, ^(uint64_t vmaddr, bool *stop) {
        arm_init_mid = vmaddr;
        *stop = true;
    });
    pfmetric_free(unsupportedMemXrefMetric);
    XPF_ASSERT(arm_init_mid);

    uint64_t ret = pfsec_find_function_start(gXPF.kernelTextSection, arm_init_mid);
    return ret;
}

static uint64_t xpf_find_arm_vm_init(void) {
    PFStringMetric *contiguousHintMetric = pfmetric_string_init("use_contiguous_hint");
    __block uint64_t contiguousHintAddr = 0;
    pfmetric_run(gXPF.kernelStringSection, contiguousHintMetric, ^(uint64_t vmaddr, bool *stop) {
        contiguousHintAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(contiguousHintMetric);
    if (!contiguousHintAddr) {
        PFStringMetric *unsupportedMemMetric = pfmetric_string_init("Unsupported memory configuration %lx @%s:%d");
        pfmetric_run(gXPF.kernelStringSection, unsupportedMemMetric, ^(uint64_t vmaddr, bool *stop) {
            contiguousHintAddr = vmaddr;
            *stop = true;
        });
        pfmetric_free(unsupportedMemMetric);
    }
    XPF_ASSERT(contiguousHintAddr);

    __block uint64_t arm_init_mid = 0;
    PFXrefMetric *contiguousHintXrefMetric = pfmetric_xref_init(contiguousHintAddr, XREF_TYPE_MASK_REFERENCE);
    pfmetric_run(gXPF.kernelTextSection, contiguousHintXrefMetric, ^(uint64_t vmaddr, bool *stop) {
        arm_init_mid = vmaddr;
        *stop = true;
    });
    pfmetric_free(contiguousHintXrefMetric);
    XPF_ASSERT(arm_init_mid);

    return pfsec_find_function_start(gXPF.kernelTextSection, arm_init_mid);
}

static uint64_t xpf_find_arm_vm_init_reference(uint32_t n) {
    uint64_t arm_vm_init = xpf_item_resolve("kernelSymbol.arm_vm_init");
    XPF_ASSERT(arm_vm_init);

    uint32_t strAny = 0, strAnyMask = 0;
    arm64_gen_str_imm(0, LDR_STR_TYPE_UNSIGNED, ARM64_REG_ANY, ARM64_REG_ANY, OPT_UINT64_NONE, &strAny, &strAnyMask);

    uint64_t toCheck = arm_vm_init;
    uint64_t strAddr = 0;
    for (int i = 0; i < n; i++) {
        strAddr = pfsec_find_next_inst(gXPF.kernelTextSection, toCheck, 0x20, strAny, strAnyMask);
        toCheck = strAddr + 4;
    }

    return pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection, strAddr);
}

static uint64_t xpf_find_pmap_bootstrap(void) {
    __block uint64_t stringInFunction = 0;
    PFStringMetric *asidPlruMetric = pfmetric_string_init("pmap_asid_plru");
    pfmetric_run(gXPF.kernelStringSection, asidPlruMetric, ^(uint64_t vmaddr, bool *stop) {
        stringInFunction = vmaddr;
        *stop = true;
    });
    pfmetric_free(asidPlruMetric);
    if (!stringInFunction) {
        PFStringMetric *armMaxoffsetMetric = pfmetric_string_init("arm_maxoffset");
        pfmetric_run(gXPF.kernelStringSection, armMaxoffsetMetric, ^(uint64_t vmaddr, bool *stop) {
            stringInFunction = vmaddr;
            *stop = true;
        });
        pfmetric_free(armMaxoffsetMetric);
    }
    XPF_ASSERT(stringInFunction);

    __block uint64_t pmap_bootstrap = 0;
    PFXrefMetric *asidPlruXrefMetric = pfmetric_xref_init(stringInFunction, XREF_TYPE_MASK_REFERENCE);
    pfmetric_run(gXPF.kernelTextSection, asidPlruXrefMetric, ^(uint64_t vmaddr, bool *stop) {
        pmap_bootstrap = pfsec_find_function_start(gXPF.kernelTextSection, vmaddr);
        *stop = true;
    });
    pfmetric_free(asidPlruXrefMetric);
    return pmap_bootstrap;
}

static uint64_t xpf_find_pointer_mask_symbol(uint32_t n) {
    uint64_t pmap_bootstrap = xpf_item_resolve("kernelSymbol.pmap_bootstrap");
    XPF_ASSERT(pmap_bootstrap);

    uint32_t ldrQ0AnyInst = 0, ldrQ0AnyMask = 0;
    arm64_gen_ldr_imm(0,
                      LDR_STR_TYPE_UNSIGNED,
                      ARM64_REG_Q(0),
                      ARM64_REG_ANY,
                      OPT_UINT64_NONE,
                      &ldrQ0AnyInst,
                      &ldrQ0AnyMask);

    uint64_t ldrAddr = pfsec_find_next_inst(gXPF.kernelTextSection, pmap_bootstrap, 0x100, ldrQ0AnyInst, ldrQ0AnyMask);

    return pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection, ldrAddr);
}

static uint64_t xpf_find_pointer_mask(void) {
    uint64_t pointer_mask_symbol = xpf_item_resolve("kernelSymbol.pointer_mask");
    XPF_ASSERT(pointer_mask_symbol);

    uint64_t pointer_mask = pfsec_read64(gXPF.kernelConstSection, pointer_mask_symbol);
    if (pointer_mask != 0xffffff8000000000 && pointer_mask != 0xffff800000000000
        && pointer_mask != 0xffffffc000000000) {
        xpf_set_error("xpf_find_pointer_mask error: Unexpected PAC mask: 0x%llx", pointer_mask);
        return 0;
    }
    return pointer_mask;
}

static uint64_t xpf_find_T1SZ_BOOT(void) {
    // for T1SZ_BOOT, count how many bits in the pointer_mask are set
    uint64_t pointer_mask = xpf_item_resolve("kernelConstant.pointer_mask");
    uint64_t T1SZ_BOOT = 0;
    for (uint64_t i = 64; i > 0; i--) {
        if (pointer_mask & (1ULL << (i - 1))) {
            T1SZ_BOOT++;
        }
    }
    return T1SZ_BOOT;
}

static uint64_t xpf_find_PT_INDEX_MAX(void) {
    PFSection *textSection = (gXPF.kernelIsArm64e && !gXPF.isSPTMDevice) ? gXPF.kernelPPLTextSection
                                                                         : gXPF.kernelTextSection;

    PFStringMetric *stringMetric = pfmetric_string_init(
        "%s: out of PTD entries and for some reason didn't allocate more %d %p");
    __block uint64_t stringAddr = 0;
    pfmetric_run(gXPF.kernelStringSection, stringMetric, ^(uint64_t vmaddr, bool *stop) {
        stringAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(stringMetric);
    XPF_ASSERT(stringAddr);

    PFXrefMetric *xrefMetric = pfmetric_xref_init(stringAddr, XREF_TYPE_MASK_REFERENCE);
    __block uint64_t xrefAddr = 0;
    pfmetric_run(textSection, xrefMetric, ^(uint64_t vmaddr, bool *stop) {
        xrefAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(xrefMetric);
    XPF_ASSERT(xrefAddr);

    uint32_t movnAny0Inst = 0, movnAny0Mask = 0;
    arm64_gen_mov_imm('n', ARM64_REG_ANY, OPT_UINT64(0), OPT_UINT64(0), &movnAny0Inst, &movnAny0Mask);
    uint64_t movAddr = pfsec_find_prev_inst(textSection, xrefAddr, 100, movnAny0Inst, movnAny0Mask);
    XPF_ASSERT(movAddr);

    arm64_register movReg;
    int r = arm64_dec_mov_imm(pfsec_read32(textSection, movAddr), &movReg, NULL, NULL, NULL);
    XPF_ASSERT(r == 0);

    uint32_t strInst = 0, strMask = 0;
    arm64_gen_str_imm(0, LDR_STR_TYPE_UNSIGNED, movReg, ARM64_REG_ANY, OPT_UINT64_NONE, &strInst, &strMask);
    uint32_t ret = gXPF.kernelIsArm64e ? 0xd65f0fff : 0xd65f03c0;

    // We need to count all "str [movReg], ?" instructions until we hit a RET(AB), then we have the PT_INDEX_MAX
    // Apparently the first one is an STP :( so we start with 1
    uint64_t PT_INDEX_MAX = 1;
    for (int i = 0; i < 100; i++) {
        uint32_t inst = pfsec_read32(textSection, movAddr + (i * 4));
        if ((inst & strMask) == strInst) {
            PT_INDEX_MAX++;
        } else if (inst == ret) {
            break;
        }
    }
    return PT_INDEX_MAX;
}

static uint64_t xpf_find_phystokv(void) {
    uint64_t arm_vm_init = xpf_item_resolve("kernelSymbol.arm_vm_init");
    XPF_ASSERT(arm_vm_init);

    uint32_t blAny = 0, blAnyMask = 0;
    arm64_gen_b_l(OPT_BOOL(true), OPT_UINT64_NONE, OPT_UINT64_NONE, &blAny, &blAnyMask);

    // On ARM_LARGE_MEMORY kernels, the second bl is phystokv
    uint32_t n = gXPF.kernelBase == 0xfffffe0007004000 ? 2 : 1;

    uint64_t blAddr = arm_vm_init;
    for (uint32_t i = 0; i < n; i++) {
        blAddr = pfsec_find_next_inst(gXPF.kernelTextSection, blAddr + 4, 0, blAny, blAnyMask);
    }

    uint64_t phystokv = 0;
    arm64_dec_b_l(pfsec_read32(gXPF.kernelTextSection, blAddr), blAddr, &phystokv, NULL);
    return phystokv;
}

static uint64_t xpf_sptm_find_ptov_table(void) {
    uint64_t getRefcount = xpf_item_resolve("kernelSymbol.sptm_get_page_table_refcnt");
    XPF_ASSERT(getRefcount);
    XPF_ASSERT(pfsec_contains_vmaddr(gXPF.kernelTextSection, getRefcount));

    /*
     * libsptm's ptov/vtop helpers sit next to sptm_get_page_table_refcnt and walk the
     * 24-byte ptov_table_entry array using adjacent count/table pointer slots:
     *   adrp xC, ... ; ldr xC, [xC, #cntOff]   ; countSlot (ksymbol(ptov_table))
     *   ldr  wC, [xC]
     *   ...
     *   adrp xT, ... ; ldr xT, [xT, #tblOff]   ; tableSlot == countSlot + 8
     *   ...
     *   add  x?, x?, #0x18
     *   subs x?, x?, #0x1
     */
    uint32_t loopInst[] = {
        0x91006000, // add x?, x?, #0x18
        0xf1000400, // subs x?, x?, #0x1
    };
    uint32_t loopMask[] = {
        0xfffffc00,
        0xfffffc00,
    };

    uint64_t sectionStart = gXPF.kernelTextSection->info.vmaddr;
    uint64_t sectionEnd = sectionStart + gXPF.kernelTextSection->info.size;
    uint64_t scanStart = (getRefcount - sectionStart > 0x8000) ? (getRefcount - 0x8000) : sectionStart;
    uint64_t scanEnd = (sectionEnd - getRefcount > 0x8000) ? (getRefcount + 0x8000) : sectionEnd;

    uint32_t ldr64Inst = 0xf9400000;
    uint32_t ldr64Mask = 0xffc00000;

    __block uint64_t ptovSlot = 0;
    __block bool ambiguous = false;

    PFPatternMetric *pattern = pfmetric_pattern_init(loopInst, loopMask, sizeof(loopInst), sizeof(uint32_t));
    XPF_ASSERT(pattern);
    pfmetric_run_in_range(gXPF.kernelTextSection, scanStart, scanEnd, pattern, ^(uint64_t vmaddr, bool *stop) {
        (void)stop;
        uint64_t search = vmaddr;
        uint64_t slots[6];
        uint64_t addrs[6];
        uint32_t regs[6];
        int count = 0;

        for (int i = 0; i < 6; i++) {
            uint64_t ldrAddr = pfsec_find_prev_inst(gXPF.kernelTextSection, search, 25, ldr64Inst, ldr64Mask);
            if (!ldrAddr || ldrAddr < sectionStart + sizeof(uint32_t)) {
                break;
            }
            uint64_t target = pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection, ldrAddr);
            uint32_t reg = pfsec_read32(gXPF.kernelTextSection, ldrAddr) & 0x1f;
            if (target && reg != 31) {
                slots[count] = target;
                addrs[count] = ldrAddr;
                regs[count] = reg;
                count++;
            }
            search = ldrAddr - sizeof(uint32_t);
        }

        for (int a = 0; a < count; a++) {
            for (int b = 0; b < count; b++) {
                if (slots[a] + sizeof(uint64_t) != slots[b]) {
                    continue;
                }
                uint32_t cntReg = regs[a];
                for (uint64_t delta = 1; delta <= 4; delta++) {
                    uint64_t checkAddr = addrs[a] + delta * sizeof(uint32_t);
                    if (checkAddr + sizeof(uint32_t) > sectionEnd) {
                        break;
                    }
                    uint32_t nextInst = pfsec_read32(gXPF.kernelTextSection, checkAddr);
                    if ((nextInst & 0xffffffe0u) == (0xb9400000u | (cntReg << 5))) {
                        if (!ptovSlot) {
                            ptovSlot = slots[a];
                        } else if (ptovSlot != slots[a]) {
                            ambiguous = true;
                        }
                        return;
                    }
                }
            }
        }
    });
    pfmetric_free(pattern);

    XPF_ASSERT(ptovSlot && !ambiguous);
    return ptovSlot;
}

static uint64_t xpf_find_ptov_table(void) {
    if (gXPF.isSPTMDevice) {
        return xpf_sptm_find_ptov_table();
    }

    uint64_t phystokv = xpf_item_resolve("kernelSymbol.phystokv");
    XPF_ASSERT(phystokv);

    uint32_t ldrAny = 0, ldrAnyMask = 0;
    arm64_gen_ldr_imm(0, LDR_STR_TYPE_UNSIGNED, ARM64_REG_ANY, ARM64_REG_ANY, OPT_UINT64_NONE, &ldrAny, &ldrAnyMask);

    // Second ldr in phytokv references ptov_table
    uint64_t toCheck = phystokv;
    uint64_t ldrAddr = 0;
    for (int i = 0; i < 2; i++) {
        ldrAddr = pfsec_find_next_inst(gXPF.kernelTextSection, toCheck, 20, ldrAny, ldrAnyMask);
        toCheck = ldrAddr + 4;
    }
    XPF_ASSERT(ldrAddr);

    return pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection, ldrAddr);
}

static uint64_t xpf_find_start_first_cpu(void) {
    uint64_t start_first_cpu = 0;
    arm64_dec_b_l(pfsec_read32(gXPF.kernelTextSection, gXPF.kernelEntry), gXPF.kernelEntry, &start_first_cpu, NULL);
    return start_first_cpu;
}

static uint64_t xpf_find_kernel_el(void) {
    uint64_t start_first_cpu = xpf_item_resolve("kernelSymbol.start_first_cpu");

    uint32_t inst = pfsec_read32(gXPF.kernelTextSection, start_first_cpu + 16);
    if (inst == 0xd5384240 /* msr x0, CurrentEL */) {
        return 2;
    }

    return 1;
}

static uint64_t xpf_find_allproc(void) {
    PFStringMetric *shutdownwaitMetric = pfmetric_string_init("shutdownwait");
    XPF_ASSERT(shutdownwaitMetric);

    __block uint64_t shutdownwaitString = 0;
    pfmetric_run(gXPF.kernelStringSection, shutdownwaitMetric, ^(uint64_t vmaddr, bool *stop) {
        shutdownwaitString = vmaddr;
        *stop = true;
    });
    pfmetric_free(shutdownwaitMetric);
    XPF_ASSERT(shutdownwaitString);

    PFXrefMetric *shutdownwaitXrefMetric = pfmetric_xref_init(shutdownwaitString, XREF_TYPE_MASK_REFERENCE);
    __block uint64_t beforeLdrAddr = 0;
    pfmetric_run(gXPF.kernelTextSection, shutdownwaitXrefMetric, ^(uint64_t vmaddr, bool *stop) {
        beforeLdrAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(shutdownwaitXrefMetric);
    XPF_ASSERT(beforeLdrAddr);

    arm64_register destinationReg;
    int decRet = arm64_dec_add_imm(pfsec_read32(gXPF.kernelTextSection, beforeLdrAddr), &destinationReg, NULL, NULL);
    XPF_ASSERT(decRet == 0);

    if (ARM64_REG_GET_NUM(destinationReg) != 3) {
        // If the string is not loaded into x3, we need to advance until the mov x3, <target>

        uint32_t targetInsn = 0, targetMask = 0;
        arm64_gen_mov_reg(ARM64_REG_X(3), destinationReg, &targetInsn, &targetMask);

        uint64_t curAddr = beforeLdrAddr;
        for (int i = 0; i < 200; i++) {
            uint32_t curInsn = pfsec_read32(gXPF.kernelTextSection, curAddr);

            if ((curInsn & targetMask) == targetInsn) {
                beforeLdrAddr = curAddr;
                break;
            }

            // If we find an unconditional branch, follow it
            uint64_t bTarget = 0;
            bool isBl = false;
            if (arm64_dec_b_l(curInsn, curAddr, &bTarget, &isBl) == 0) {
                if (!isBl) {
                    curAddr = bTarget;
                    continue;
                }
            }

            curAddr += 4;
        }
    }

    uint32_t ldrAny = 0, ldrAnyMask = 0;
    arm64_gen_ldr_imm(0, LDR_STR_TYPE_UNSIGNED, ARM64_REG_ANY, ARM64_REG_ANY, OPT_UINT64_NONE, &ldrAny, &ldrAnyMask);

    uint64_t ldrAddr = pfsec_find_next_inst(gXPF.kernelTextSection, beforeLdrAddr, 20, ldrAny, ldrAnyMask);
    XPF_ASSERT(ldrAddr);

    return pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection, ldrAddr);
}

static bool xpf_register_equal(arm64_register left, arm64_register right) {
    return ARM64_REG_GET_TYPE(left) == ARM64_REG_GET_TYPE(right) && ARM64_REG_GET_NUM(left) == ARM64_REG_GET_NUM(right);
}

static bool xpf_decode_boot_tc_gate(uint64_t compareAddress, uint16_t expectedType, uint64_t *gateAddressOut) {
    PFSection *section = gXPF.kernelTextSection;
    arm64_register compareDestination = {0};
    arm64_register compareSource = {0};
    uint16_t compareImmediate = 0;
    bool setsFlags = false;
    if (arm64_dec_sub_imm(pfsec_read32(section, compareAddress),
                          &compareDestination,
                          &compareSource,
                          &compareImmediate,
                          &setsFlags)
            != 0
        || !setsFlags || !ARM64_REG_IS_W(compareDestination) || !ARM64_REG_IS_W(compareSource)
        || compareImmediate != expectedType) {
        return false;
    }
    uint64_t branchAddress = compareAddress + 4;
    for (size_t moveCount = 0;
         arm64_dec_b_c_cond(pfsec_read32(section, branchAddress), branchAddress, NULL, NULL, NULL) != 0;
         moveCount++, branchAddress += 4) {
        /* XNU 11417 may schedule its six call-argument moves before this branch. */
        if (moveCount == 6 || arm64_dec_mov_reg(pfsec_read32(section, branchAddress), NULL, NULL) != 0)
            return false;
    }

    arm64_register pageRegister = {0};
    bool isAdrp = false;
    if (arm64_dec_adr_p(pfsec_read32(section, branchAddress + 4), branchAddress + 4, NULL, &pageRegister, &isAdrp) != 0
        || !isAdrp) {
        return false;
    }

    arm64_register loadRegister = {0};
    arm64_register loadBase = {0};
    char loadType = 0;
    if (arm64_dec_ldr_imm(pfsec_read32(section, branchAddress + 8), &loadRegister, &loadBase, NULL, &loadType, NULL)
            != 0
        || loadType != 'b' || !xpf_register_equal(pageRegister, loadBase)) {
        return false;
    }

    arm64_register testRegister = {0};
    uint64_t testBit = UINT64_MAX;
    if (arm64_dec_tb_n_z(pfsec_read32(section, branchAddress + 12),
                         branchAddress + 12,
                         NULL,
                         &testRegister,
                         NULL,
                         &testBit)
            != 0
        || testBit != 0 || !xpf_register_equal(loadRegister, testRegister)) {
        return false;
    }

    uint64_t gateAddress = pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(section, branchAddress + 8);
    if (!gateAddress)
        return false;
    *gateAddressOut = gateAddress;
    return true;
}

static uint64_t xpf_find_boot_tc_loaded(void *context) {
    uint32_t requestedIndex = (uint32_t)(uintptr_t)context;
    XPF_ASSERT(requestedIndex == 1 || requestedIndex == 2);

    __block struct {
        uint64_t addresses[8];
        size_t count;
    } entitlementStrings = {0};

    PFStringMetric *stringMetric = pfmetric_string_init("com.apple.private.pmap.load-trust-cache");
    pfmetric_run(gXPF.kernelStringSection, stringMetric, ^(uint64_t address, bool *stop) {
        (void)stop;
        if (entitlementStrings.count < sizeof(entitlementStrings.addresses) / sizeof(entitlementStrings.addresses[0])) {
            entitlementStrings.addresses[entitlementStrings.count++] = address;
        }
    });
    pfmetric_free(stringMetric);
    XPF_ASSERT(entitlementStrings.count > 0);

    __block struct {
        uint64_t addresses[16];
        size_t count;
    } functionStarts = {0};

    for (size_t stringIndex = 0; stringIndex < entitlementStrings.count; stringIndex++) {
        PFXrefMetric *xrefMetric = pfmetric_xref_init(entitlementStrings.addresses[stringIndex],
                                                      XREF_TYPE_MASK_REFERENCE);
        pfmetric_run(gXPF.kernelTextSection, xrefMetric, ^(uint64_t address, bool *stop) {
            (void)stop;
            uint64_t functionStart = pfsec_find_function_start(gXPF.kernelTextSection, address);
            for (size_t index = 0; index < functionStarts.count; index++) {
                if (functionStarts.addresses[index] == functionStart)
                    return;
            }
            if (functionStart
                && functionStarts.count < sizeof(functionStarts.addresses) / sizeof(functionStarts.addresses[0])) {
                functionStarts.addresses[functionStarts.count++] = functionStart;
            }
        });
        pfmetric_free(xrefMetric);
    }
    XPF_ASSERT(functionStarts.count > 0);

    uint64_t matchedOSGate = 0;
    uint64_t matchedAppGate = 0;
    size_t matchCount = 0;
    for (size_t functionIndex = 0; functionIndex < functionStarts.count; functionIndex++) {
        uint64_t functionStart = functionStarts.addresses[functionIndex];
        uint64_t functionEnd = functionStart + 0x800;
        uint64_t sectionEnd = gXPF.kernelTextSection->info.vmaddr + gXPF.kernelTextSection->info.size;
        if (functionEnd > sectionEnd)
            functionEnd = sectionEnd;
        for (uint64_t address = functionStart; address + 44 <= functionEnd; address += 4) {
            uint64_t osGate = 0;
            if (!xpf_decode_boot_tc_gate(address, 13, &osGate))
                continue;
            /* ponytail: the anchored function is capped at 0x800 bytes, so a second scan stays bounded. */
            for (uint64_t appAddress = address + 4; appAddress + 44 <= functionEnd; appAddress += 4) {
                uint64_t appGate = 0;
                if (!xpf_decode_boot_tc_gate(appAddress, 14, &appGate) || appGate != osGate + 1)
                    continue;
                if (matchCount == 0 || osGate != matchedOSGate || appGate != matchedAppGate) {
                    matchedOSGate = osGate;
                    matchedAppGate = appGate;
                    matchCount++;
                }
            }
        }
    }
    if (matchCount != 1) {
        xpf_set_error("boot trustcache gate semantic match count: %zu", matchCount);
        return 0;
    }
    return requestedIndex == 1 ? matchedOSGate : matchedAppGate;
}

static uint64_t xpf_find_task_crashinfo_release_ref(void) {
    uint32_t movzW0_0 = 0, movzW0_0Mask = 0;
    arm64_gen_mov_imm('z', ARM64_REG_W(0), OPT_UINT64(0), OPT_UINT64(0), &movzW0_0, &movzW0_0Mask);

    PFStringMetric *corpseReleasedMetric = pfmetric_string_init("Corpse released, count at %d\n");
    __block uint64_t corpseReleasedStringAddr = 0;
    pfmetric_run(gXPF.kernelOSLogSection, corpseReleasedMetric, ^(uint64_t vmaddr, bool *stop) {
        corpseReleasedStringAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(corpseReleasedMetric);

    if (!corpseReleasedStringAddr) {
        // iOS 14 does not have the above log string
        corpseReleasedMetric = pfmetric_string_init("\"corpse in flight count over-release\"");
        pfmetric_run(gXPF.kernelStringSection, corpseReleasedMetric, ^(uint64_t vmaddr, bool *stop) {
            corpseReleasedStringAddr = vmaddr;
            *stop = true;
        });
        pfmetric_free(corpseReleasedMetric);
        XPF_ASSERT(corpseReleasedStringAddr);

        // iOS 14 also does not have the movz after this panic, so we look for a ret instruction before (as task_crashinfo_release_ref should be the first xref).
        PFXrefMetric *corseReleasedXrefMetric = pfmetric_xref_init(corpseReleasedStringAddr, XREF_TYPE_MASK_REFERENCE);
        __block uint64_t task_crashinfo_release_ref = 0;
        pfmetric_run(gXPF.kernelTextSection, corseReleasedXrefMetric, ^(uint64_t vmaddr, bool *stop) {
            if (pfsec_find_prev_inst(gXPF.kernelTextSection, vmaddr, 20, 0xd65f03c0, 0xffffffff)) {
                task_crashinfo_release_ref = pfsec_find_function_start(gXPF.kernelTextSection, vmaddr);
                *stop = true;
            }
        });
        pfmetric_free(corseReleasedXrefMetric);

        return task_crashinfo_release_ref;
    }

    PFXrefMetric *corseReleasedXrefMetric = pfmetric_xref_init(corpseReleasedStringAddr, XREF_TYPE_MASK_REFERENCE);
    __block uint64_t task_crashinfo_release_ref = 0;
    pfmetric_run(gXPF.kernelTextSection, corseReleasedXrefMetric, ^(uint64_t vmaddr, bool *stop) {
        if (pfsec_find_next_inst(gXPF.kernelTextSection, vmaddr, 20, movzW0_0, movzW0_0Mask)) {
            task_crashinfo_release_ref = pfsec_find_function_start(gXPF.kernelTextSection, vmaddr);
            *stop = true;
        }
    });
    pfmetric_free(corseReleasedXrefMetric);

    return task_crashinfo_release_ref;
}

static uint64_t xpf_find_task_collect_crash_info(void) {
    uint64_t task_crashinfo_release_ref = xpf_item_resolve("kernelSymbol.task_crashinfo_release_ref");
    XPF_ASSERT(task_crashinfo_release_ref);

    uint32_t movzW1_0x4000 = 0x52880001, movzW1_0x4000Mask = 0xffffffff;
    __block uint64_t task_collect_crash_info = 0;
    PFXrefMetric *task_crashinfo_release_refXrefMetric = pfmetric_xref_init(task_crashinfo_release_ref,
                                                                            XREF_TYPE_MASK_CALL);
    pfmetric_run(gXPF.kernelTextSection, task_crashinfo_release_refXrefMetric, ^(uint64_t vmaddr, bool *stop) {
        if (pfsec_find_prev_inst(gXPF.kernelTextSection, vmaddr, 0x50, movzW1_0x4000, movzW1_0x4000Mask)) {
            task_collect_crash_info = pfsec_find_function_start(gXPF.kernelTextSection, vmaddr);
            *stop = true;
        }
    });

    if (!task_collect_crash_info) {
        // On iOS 18, this call is followed by a mov w??, #0
        pfmetric_run(gXPF.kernelTextSection, task_crashinfo_release_refXrefMetric, ^(uint64_t vmaddr, bool *stop) {
            uint64_t imm = 0;
            arm64_register reg;
            if (arm64_dec_mov_imm(pfsec_read32(gXPF.kernelTextSection, vmaddr + 4), &reg, &imm, NULL, NULL) == 0) {
                if (imm == 0 && ARM64_REG_IS_W(reg)) {
                    task_collect_crash_info = pfsec_find_function_start(gXPF.kernelTextSection, vmaddr);
                    *stop = true;
                }
            }
        });
    }

    pfmetric_free(task_crashinfo_release_refXrefMetric);
    XPF_ASSERT(task_collect_crash_info);

    // Handle outlining on iOS 18.4+
    // Bit hacky, but with a bit of wishful thinking it might stay like this
    PFXrefMetric *task_collect_crash_infoOutlineMetric = pfmetric_xref_init(task_collect_crash_info,
                                                                            XREF_TYPE_MASK_JUMP);
    pfmetric_run(gXPF.kernelTextSection, task_collect_crash_infoOutlineMetric, ^(uint64_t vmaddr, bool *stop) {
        if ((vmaddr < task_collect_crash_info) && (vmaddr >= (task_collect_crash_info - (5 * sizeof(uint32_t))))) {
            task_collect_crash_info = vmaddr - (2 * sizeof(uint32_t));
            if (pfsec_read32(gXPF.kernelTextSection, task_collect_crash_info - sizeof(uint32_t))
                == 0xd503245f /* BTI c */) {
                task_collect_crash_info -= sizeof(uint32_t);
            }
            *stop = true;
        }
    });
    pfmetric_free(task_collect_crash_infoOutlineMetric);

    return task_collect_crash_info;
}

/* Where many places in the kernel name the same offset, a few that look alike do not matter. */
typedef struct {
    uint32_t votes[0x1000 / sizeof(uint64_t)];
    uint32_t count;
} XPFOffsetVotes;

static void xpf_vote_for_offset(XPFOffsetVotes *votes, uint64_t offset) {
    votes->count++;
    if (offset < 0x1000 && offset % sizeof(uint64_t) == 0)
        votes->votes[offset / sizeof(uint64_t)]++;
}

static uint64_t xpf_offset_with_most_votes(const XPFOffsetVotes *votes) {
    for (uint64_t offset = 0; offset < 0x1000; offset += sizeof(uint64_t)) {
        if (votes->votes[offset / sizeof(uint64_t)] > votes->count / 2)
            return offset;
    }
    return 0;
}

/*
 * The field is a signed pointer. Its discriminator is made from "task.itk_space" and is the same
 * in every kernel, so each access carries it, however the code around it is arranged:
 *   add  xA, xTask, #itk_space
 *   mov  xD, xA
 *   movk xD, #0x8280, lsl #48
 */
static uint64_t xpf_task_itk_space_from_discriminator(void) {
    if (!gXPF.kernelIsArm64e)
        return 0;

    const uint32_t discriminator = 0x8280; // ptrauth_string_discriminator("task.itk_space")
    uint32_t movkInst = 0xf2e00000 | (discriminator << 5);
    uint32_t movkMask = 0xffffffe0;
    uint64_t sectionStart = gXPF.kernelTextSection->info.vmaddr;

    __block XPFOffsetVotes votes = {0};
    PFPatternMetric *movkMetric = pfmetric_pattern_init(&movkInst, &movkMask, sizeof(movkInst), sizeof(uint32_t));
    XPF_ASSERT(movkMetric);
    pfmetric_run(gXPF.kernelTextSection, movkMetric, ^(uint64_t vmaddr, bool *stop) {
        (void)stop;
        if (vmaddr < sectionStart + sizeof(uint32_t))
            return;
        uint32_t reg = pfsec_read32(gXPF.kernelTextSection, vmaddr) & 0x1f;
        uint64_t limit = (vmaddr >= sectionStart + 12 * sizeof(uint32_t)) ? (vmaddr - 12 * sizeof(uint32_t))
                                                                          : sectionStart;
        for (uint64_t address = vmaddr - 4; address >= limit; address -= 4) {
            uint32_t inst = pfsec_read32(gXPF.kernelTextSection, address);
            arm64_register destination, source;
            uint16_t imm = 0;
            if (arm64_dec_mov_reg(inst, &destination, &source) == 0 && ARM64_REG_GET_NUM(destination) == reg) {
                reg = ARM64_REG_GET_NUM(source);
            } else if (arm64_dec_add_imm(inst, &destination, &source, &imm) == 0
                       && ARM64_REG_GET_NUM(destination) == reg) {
                xpf_vote_for_offset(&votes, imm);
                return;
            }
            if (address == limit)
                break;
        }
    });
    pfmetric_free(movkMetric);
    return xpf_offset_with_most_votes(&votes);
}

static uint64_t xpf_find_task_itk_space(void) {
    uint64_t signedField = xpf_task_itk_space_from_discriminator();
    if (signedField)
        return signedField;

    __block uint64_t task_collect_crash_info = xpf_item_resolve("kernelSymbol.task_collect_crash_info");

    uint32_t movzW2_1 = 0, movzW2_1Mask = 0;
    arm64_gen_mov_imm('z', ARM64_REG_W(2), OPT_UINT64(1), OPT_UINT64(0), &movzW2_1, &movzW2_1Mask);

    __block uint64_t itk_space = 0;
    PFXrefMetric *task_collect_crash_infoXrefMetric = pfmetric_xref_init(task_collect_crash_info, XREF_TYPE_MASK_CALL);
    __block uint64_t task_collect_crash_infoXref = 0;

    pfmetric_run(gXPF.kernelTextSection, task_collect_crash_infoXrefMetric, ^(uint64_t vmaddr, bool *stop) {
        if ((pfsec_read32(gXPF.kernelTextSection, vmaddr - 4) & movzW2_1Mask) != movzW2_1)
            return;

        task_collect_crash_infoXref = vmaddr;
        *stop = true;
    });
    pfmetric_free(task_collect_crash_infoXrefMetric);

    XPF_ASSERT(task_collect_crash_infoXref);

    // At vmaddr + 4 there is a CBZ to some other place
    // At that place, the next CBZ leads to the place where the actual reference we want is

    uint64_t cbz1Addr = task_collect_crash_infoXref + 4;
    bool isCbnz = false;
    uint64_t target1 = 0;
    int decRet = arm64_dec_cb_n_z(pfsec_read32(gXPF.kernelTextSection, cbz1Addr), cbz1Addr, &isCbnz, NULL, &target1);
    XPF_ASSERT(decRet == 0);
    if (isCbnz) {
        // If this is not a cbz and rather a cbnz, treat the instruction after it as the cbz target
        target1 = cbz1Addr + 4;
    }

    uint32_t cbzAnyInst = 0, cbzAnyMask = 0;
    arm64_gen_cb_n_z(OPT_BOOL_NONE, ARM64_REG_ANY, OPT_UINT64_NONE, &cbzAnyInst, &cbzAnyMask);

    uint64_t cbz2Addr = pfsec_find_next_inst(gXPF.kernelTextSection, target1, 0x20, cbzAnyInst, cbzAnyMask);

    uint64_t target2 = 0;
    decRet = arm64_dec_cb_n_z(pfsec_read32(gXPF.kernelTextSection, cbz2Addr), cbz2Addr, &isCbnz, NULL, &target2);
    XPF_ASSERT(decRet == 0);

    if (isCbnz) {
        // If this is not a cbz and rather a cbnz, treat the instruction after it as the cbz target
        target2 = cbz2Addr + 4;
    }

    uint32_t ldrAnyInst = 0, ldrAnyMask = 0;
    arm64_gen_ldr_imm(0,
                      LDR_STR_TYPE_UNSIGNED,
                      ARM64_REG_ANY,
                      ARM64_REG_ANY,
                      OPT_UINT64_NONE,
                      &ldrAnyInst,
                      &ldrAnyMask);

    // At this place, the first ldr that doesn't read from SP has the reference we want
    uint64_t ldrAddr = target2;
    uint64_t ldrEndAddr = ldrAddr + (20 * sizeof(uint32_t));
    while (true) {
        ldrAddr = pfsec_find_next_inst(gXPF.kernelTextSection,
                                       ldrAddr,
                                       (ldrEndAddr - ldrAddr) / 4,
                                       ldrAnyInst,
                                       ldrAnyMask);
        arm64_register addrReg;
        uint64_t imm = 0;
        arm64_dec_ldr_imm(pfsec_read32(gXPF.kernelTextSection, ldrAddr), NULL, &addrReg, &imm, NULL, NULL);
        if (ARM64_REG_GET_NUM(addrReg) != ARM64_REG_NUM_SP) {
            itk_space = imm;
            break;
        }
        ldrAddr += 4;
    }

    return itk_space;
}

static uint64_t xpf_find_task_security_config(void) {
    PFStringMetric *stringMetric = pfmetric_string_init("com.apple.security.hardened-process.platform-restrictions");
    __block uint64_t stringAddr = 0;
    pfmetric_run(gXPF.kernelStringSection, stringMetric, ^(uint64_t vmaddr, bool *stop) {
        stringAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(stringMetric);
    XPF_ASSERT(stringAddr);

    PFXrefMetric *xrefMetric = pfmetric_xref_init(stringAddr, XREF_TYPE_MASK_REFERENCE);
    __block uint64_t xrefAddr = 0;
    pfmetric_run(gXPF.kernelTextSection, xrefMetric, ^(uint64_t vmaddr, bool *stop) {
        xrefAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(xrefMetric);
    XPF_ASSERT(xrefAddr);

    uint32_t addInst = 0x121a7000;
    uint32_t addMask = 0xfffffc00; // add ?, ?, 0xffffffc7
    uint64_t addAddr = pfsec_find_next_inst(gXPF.kernelTextSection, xrefAddr, 50, addInst, addMask);
    XPF_ASSERT(addAddr);

    arm64_register sourceReg = ARM64_REG_W((pfsec_read32(gXPF.kernelTextSection, addAddr) >> 5) & 0x1f);

    uint32_t ldrbInst = 0, ldrbMask = 0;
    arm64_gen_ldr_imm('b', LDR_STR_TYPE_UNSIGNED, sourceReg, ARM64_REG_ANY, OPT_UINT64_NONE, &ldrbInst, &ldrbMask);
    uint32_t ldrhInst = 0, ldrhMask = 0;
    arm64_gen_ldr_imm('h', LDR_STR_TYPE_UNSIGNED, sourceReg, ARM64_REG_ANY, OPT_UINT64_NONE, &ldrhInst, &ldrhMask);

    uint64_t ldrAddr = pfsec_find_prev_inst(gXPF.kernelTextSection, addAddr, 3, ldrbInst, ldrbMask);
    if (!ldrAddr)
        ldrAddr = pfsec_find_prev_inst(gXPF.kernelTextSection, addAddr, 3, ldrhInst, ldrhMask);
    XPF_ASSERT(ldrAddr);

    uint64_t securityConfig = 0;
    arm64_dec_ldr_imm(pfsec_read32(gXPF.kernelTextSection, ldrAddr), NULL, NULL, &securityConfig, NULL, NULL);
    return securityConfig;
}

static uint64_t xpf_find_vm_map_pmap(void) {
    PFStringMetric *stringMetric = pfmetric_string_init(
        "userspace has control access to a kernel map %p through task %p @%s:%d");
    __block uint64_t stringAddr = 0;
    pfmetric_run(gXPF.kernelStringSection, stringMetric, ^(uint64_t vmaddr, bool *stop) {
        stringAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(stringMetric);

    if (!stringAddr) {
        // Slightly different on iOS 14
        stringMetric = pfmetric_string_init("\"userspace has control access to a \" \"kernel map %p through task %p\"");
        pfmetric_run(gXPF.kernelStringSection, stringMetric, ^(uint64_t vmaddr, bool *stop) {
            stringAddr = vmaddr;
            *stop = true;
        });
    }

    XPF_ASSERT(stringAddr);

    PFXrefMetric *xrefMetric = pfmetric_xref_init(stringAddr, XREF_TYPE_MASK_REFERENCE);
    __block uint64_t xrefAddr = 0;
    pfmetric_run(gXPF.kernelTextSection, xrefMetric, ^(uint64_t vmaddr, bool *stop) {
        xrefAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(xrefMetric);

    XPF_ASSERT(xrefAddr);

    uint32_t inst[2] = {0};
    uint32_t mask[2] = {0};
    arm64_gen_ldr_imm(0,
                      gXPF.kernelIsArm64e ? LDR_STR_TYPE_PRE_INDEX : LDR_STR_TYPE_UNSIGNED,
                      ARM64_REG_ANY,
                      ARM64_REG_ANY,
                      OPT_UINT64_NONE,
                      &inst[0],
                      &mask[0]);
    if (gXPF.kernelIsArm64e) {
        arm64_gen_cb_n_z(OPT_BOOL_NONE, ARM64_REG_ANY, OPT_UINT64_NONE, &inst[1], &mask[1]);
    }

    __block uint64_t vm_map_pmap = 0;
    PFPatternMetric *patternMetric = pfmetric_pattern_init(inst, mask, sizeof(inst), sizeof(uint32_t));
    pfmetric_run_in_range(gXPF.kernelTextSection,
                          xrefAddr,
                          xrefAddr - (100 * sizeof(uint32_t)),
                          patternMetric,
                          ^(uint64_t vmaddr, bool *stop) {
                              if (arm64_dec_adr_p(pfsec_read32(gXPF.kernelTextSection, vmaddr - 4),
                                                  vmaddr - 4,
                                                  NULL,
                                                  NULL,
                                                  NULL)
                                  != 0) {
                                  arm64_dec_ldr_imm(pfsec_read32(gXPF.kernelTextSection, vmaddr),
                                                    NULL,
                                                    NULL,
                                                    &vm_map_pmap,
                                                    NULL,
                                                    NULL);
                                  *stop = true;
                              }
                          });
    pfmetric_free(patternMetric);

    return vm_map_pmap;
}

/*
 * Since iOS 27 the size of proc is no variable any more. Two constants are left of it. The zone
 * of proc and task is made with the size of both:
 *   mov w1, #(proc + task)
 *   bl  zone_create
 * and a task is only trusted after its proc was found to lie in that zone. The orr is there on
 * chips with memory tagging:
 *   sub  xP, xTask, #proc
 *   orr  xT, xP, #0xf00000000000000
 *   adds xE, xT, #(proc + task)
 * A few checks come from a list entry in proc instead, with a smaller sub.
 */
static uint64_t xpf_proc_struct_size_from_zone_checks(uint64_t elementSize) {
    XPF_ASSERT(elementSize > 0 && elementSize <= 0xfff);

    uint32_t addsInst = 0xb1000000 | ((uint32_t)elementSize << 10);
    uint32_t addsMask = 0xfffffc00;
    uint64_t sectionStart = gXPF.kernelTextSection->info.vmaddr;
    __block XPFOffsetVotes votes = {0};
    PFPatternMetric *addsMetric = pfmetric_pattern_init(&addsInst, &addsMask, sizeof(addsInst), sizeof(uint32_t));
    XPF_ASSERT(addsMetric);
    pfmetric_run(gXPF.kernelTextSection, addsMetric, ^(uint64_t vmaddr, bool *stop) {
        (void)stop;
        if (vmaddr < sectionStart + sizeof(uint32_t))
            return;
        uint32_t reg = (pfsec_read32(gXPF.kernelTextSection, vmaddr) >> 5) & 0x1f;
        uint64_t limit = (vmaddr >= sectionStart + 4 * sizeof(uint32_t)) ? (vmaddr - 4 * sizeof(uint32_t))
                                                                         : sectionStart;
        for (uint64_t address = vmaddr - 4; address >= limit; address -= 4) {
            uint32_t inst = pfsec_read32(gXPF.kernelTextSection, address);
            arm64_register destination, source;
            uint16_t imm = 0;
            if ((inst & 0xff80001f) == (0xb2000000 | reg)) { // orr xT, xP, #imm
                reg = (inst >> 5) & 0x1f;
            } else if (arm64_dec_sub_imm(inst, &destination, &source, &imm, NULL) == 0
                       && ARM64_REG_GET_NUM(destination) == reg) {
                xpf_vote_for_offset(&votes, imm);
                return;
            }
            if (address == limit)
                break;
        }
    });
    pfmetric_free(addsMetric);

    uint64_t procSize = xpf_offset_with_most_votes(&votes);
    return procSize < elementSize ? procSize : 0;
}

static uint64_t xpf_find_proc_struct_size(void) {
    if (strcmp(gXPF.darwinVersion, "22.0.0") >= 0) {
        // iOS >=16
        PFStringMetric *procTaskStringMetric = pfmetric_string_init("proc_task");
        __block uint64_t procTaskStringAddr = 0;
        pfmetric_run(gXPF.kernelStringSection, procTaskStringMetric, ^(uint64_t vmaddr, bool *stop) {
            procTaskStringAddr = vmaddr;
            *stop = true;
        });
        pfmetric_free(procTaskStringMetric);
        XPF_ASSERT(procTaskStringAddr);

        PFXrefMetric *procTaskXrefMetric = pfmetric_xref_init(procTaskStringAddr, XREF_TYPE_MASK_REFERENCE);
        __block uint64_t procTaskStringXref = 0;
        pfmetric_run(gXPF.kernelTextSection, procTaskXrefMetric, ^(uint64_t vmaddr, bool *stop) {
            procTaskStringXref = vmaddr;
            *stop = true;
        });
        pfmetric_free(procTaskXrefMetric);
        XPF_ASSERT(procTaskStringXref);

        uint64_t sectionEnd = gXPF.kernelTextSection->info.vmaddr + gXPF.kernelTextSection->info.size;
        for (uint64_t address = procTaskStringXref + 4;
             address <= procTaskStringXref + 0x20 && address + sizeof(uint32_t) <= sectionEnd;
             address += 4) {
            uint32_t inst = pfsec_read32(gXPF.kernelTextSection, address);
            arm64_register destination;
            uint64_t elementSize = 0;
            uint64_t shift = 0;
            char type = 0;
            if (arm64_dec_b_l(inst, address, NULL, NULL) == 0)
                break;
            if (arm64_dec_mov_imm(inst, &destination, &elementSize, &shift, &type) != 0 || type != 'z' || shift != 0
                || ARM64_REG_GET_NUM(destination) != 1 || elementSize == 0 || elementSize > 0xfff)
                continue;
            uint64_t procSize = xpf_proc_struct_size_from_zone_checks(elementSize);
            if (procSize)
                return procSize;
        }

        uint32_t ldrAnyInst = 0, ldrAnyMask = 0;
        arm64_gen_ldr_imm(0,
                          LDR_STR_TYPE_UNSIGNED,
                          ARM64_REG_ANY,
                          ARM64_REG_ANY,
                          OPT_UINT64_NONE,
                          &ldrAnyInst,
                          &ldrAnyMask);
        uint64_t ldrAddr = pfsec_find_prev_inst(gXPF.kernelTextSection,
                                                procTaskStringXref,
                                                0x20,
                                                ldrAnyInst,
                                                ldrAnyMask);
        XPF_ASSERT(ldrAddr);

        uint64_t proc_struct_sizeAddr = pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection,
                                                                                            ldrAddr);
        XPF_ASSERT(proc_struct_sizeAddr);
        return pfsec_read64(gXPF.kernelDataSection, proc_struct_sizeAddr);
    } else {
        // iOS <=15

        PFStringMetric *procStringMetric = pfmetric_string_init("proc");
        __block uint64_t procStringAddr = 0;
        pfmetric_run(gXPF.kernelStringSection, procStringMetric, ^(uint64_t vmaddr, bool *stop) {
            procStringAddr = vmaddr;
            *stop = true;
        });
        pfmetric_free(procStringMetric);
        XPF_ASSERT(procStringAddr);

        uint64_t mask = 0x0000ffffffffffff;
        PFPatternMetric *patternMetric = pfmetric_pattern_init(&procStringAddr,
                                                               &mask,
                                                               sizeof(procStringAddr),
                                                               sizeof(uint64_t));
        __block uint64_t proc_struct_size = 0;
        pfmetric_run(gXPF.kernelBootdataInit, patternMetric, ^(uint64_t vmaddr, bool *stop) {
            uint64_t candidate = pfsec_read64(gXPF.kernelBootdataInit, vmaddr + 8);
            if (candidate != 0) {
                proc_struct_size = candidate;
                *stop = true;
            }
        });

        return proc_struct_size;
    }
}

static uint64_t xpf_find_proc_get_syscall_filter_mask_size(void) {
    PFSection *textSec = (gXPF.kernelSandboxTextSection ?: gXPF.kernelTextSection);
    PFSection *stringSec = (gXPF.kernelSandboxStringSection ?: gXPF.kernelStringSection);
    if (!gXPF.kernelIsArm64e && !gXPF.kernelIsFileset) {
        textSec = gXPF.kernelPLKTextSection;
        stringSec = gXPF.kernelPrelinkTextSection;
    }

    PFStringMetric *stringMetric = pfmetric_string_init("\"invalid # of syscalls from xnu\" @%s:%d");
    __block uint64_t syscallMasksStringAddr = 0;
    pfmetric_run(stringSec, stringMetric, ^(uint64_t vmaddr, bool *stop) {
        syscallMasksStringAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(stringMetric);

    if (!syscallMasksStringAddr) {
        // iOS 15.0 betas 1-3
        stringMetric = pfmetric_string_init("\"invalid # of syscalls from xnu!\" @%s:%d");
        pfmetric_run(stringSec, stringMetric, ^(uint64_t vmaddr, bool *stop) {
            syscallMasksStringAddr = vmaddr;
            *stop = true;
        });
        pfmetric_free(stringMetric);
    }

    if (!syscallMasksStringAddr && gXPF.kernelStringSection && !gXPF.kernelSandboxStringSection) {
        // On A11 15.x it is in kernelStringSection, on A10 and A9 it is not, on 16.x it is not
        stringMetric = pfmetric_string_init("\"invalid # of syscalls from xnu\" @%s:%d");
        pfmetric_run(gXPF.kernelStringSection, stringMetric, ^(uint64_t vmaddr, bool *stop) {
            syscallMasksStringAddr = vmaddr;
            *stop = true;
        });
        pfmetric_free(stringMetric);

        if (!syscallMasksStringAddr) {
            // iOS 15.0 betas 1-3
            stringMetric = pfmetric_string_init("\"invalid # of syscalls from xnu!\" @%s:%d");
            pfmetric_run(gXPF.kernelStringSection, stringMetric, ^(uint64_t vmaddr, bool *stop) {
                syscallMasksStringAddr = vmaddr;
                *stop = true;
            });
            pfmetric_free(stringMetric);
        }

        if (syscallMasksStringAddr) {
            textSec = gXPF.kernelTextSection;
            stringSec = gXPF.kernelStringSection;
        }
    }
    XPF_ASSERT(syscallMasksStringAddr);

    PFXrefMetric *stringXrefMetric = pfmetric_xref_init(syscallMasksStringAddr, XREF_TYPE_MASK_REFERENCE);
    __block uint64_t invalidSyscallLogRefAddr = 0;
    pfmetric_run(textSec, stringXrefMetric, ^(uint64_t vmaddr, bool *stop) {
        invalidSyscallLogRefAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(stringXrefMetric);
    XPF_ASSERT(invalidSyscallLogRefAddr);

    uint32_t adrpAnyInst = 0, adrpAnyMask = 0;
    arm64_gen_adr_p(OPT_BOOL(true), OPT_UINT64_NONE, OPT_UINT64_NONE, ARM64_REG_ANY, &adrpAnyInst, &adrpAnyMask);
    uint64_t prevAdrpAddr = pfsec_find_prev_inst(textSec, invalidSyscallLogRefAddr - 8, 20, adrpAnyInst, adrpAnyMask);
    XPF_ASSERT(prevAdrpAddr);

    PFXrefMetric *logBranchXrefMetric = pfmetric_xref_init(prevAdrpAddr, XREF_TYPE_MASK_JUMP);
    __block uint64_t logBranchXrefAddr = 0;
    pfmetric_run(textSec, logBranchXrefMetric, ^(uint64_t vmaddr, bool *stop) {
        logBranchXrefAddr = vmaddr;
        *stop = false;
    });
    pfmetric_free(logBranchXrefMetric);
    XPF_ASSERT(logBranchXrefAddr);

    uint32_t blAnyInst = 0, blAnyMask = 0;
    arm64_gen_b_l(OPT_BOOL(true), OPT_UINT64_NONE, OPT_UINT64_NONE, &blAnyInst, &blAnyMask);
    uint64_t blAddr = pfsec_find_prev_inst(textSec, logBranchXrefAddr, 100, blAnyInst, blAnyMask);
    XPF_ASSERT(blAddr);
    uint64_t proc_get_syscall_filter_mask_size = 0;
    arm64_dec_b_l(pfsec_read32(textSec, blAddr), blAddr, &proc_get_syscall_filter_mask_size, NULL);

    return pfsec_arm64_resolve_stub(textSec, proc_get_syscall_filter_mask_size);
}

static uint64_t xpf_find_nsysent(void) {
    uint64_t proc_get_syscall_filter_mask_size = xpf_item_resolve("kernelSymbol.proc_get_syscall_filter_mask_size");
    XPF_ASSERT(proc_get_syscall_filter_mask_size);

    uint32_t movAnyInst = 0, movAnyMask = 0;
    arm64_gen_mov_imm('z', ARM64_REG_ANY, OPT_UINT64_NONE, OPT_UINT64_NONE, &movAnyInst, &movAnyMask);
    uint64_t mov1Addr = pfsec_find_next_inst(gXPF.kernelTextSection,
                                             proc_get_syscall_filter_mask_size,
                                             20,
                                             movAnyInst,
                                             movAnyMask);
    XPF_ASSERT(mov1Addr);
    uint64_t mov2Addr = pfsec_find_next_inst(gXPF.kernelTextSection, mov1Addr + 4, 10, movAnyInst, movAnyMask);
    XPF_ASSERT(mov2Addr);

    uint64_t imm = 0;
    arm64_dec_mov_imm(pfsec_read32(gXPF.kernelTextSection, mov2Addr), NULL, &imm, NULL, NULL);
    return imm;
}

static uint64_t xpf_find_mach_trap_count(void) {
    uint64_t proc_get_syscall_filter_mask_size = xpf_item_resolve("kernelSymbol.proc_get_syscall_filter_mask_size");
    XPF_ASSERT(proc_get_syscall_filter_mask_size);

    uint32_t movAnyInst = 0, movAnyMask = 0;
    arm64_gen_mov_imm('z', ARM64_REG_ANY, OPT_UINT64_NONE, OPT_UINT64_NONE, &movAnyInst, &movAnyMask);
    uint64_t movAddr = pfsec_find_next_inst(gXPF.kernelTextSection,
                                            proc_get_syscall_filter_mask_size,
                                            20,
                                            movAnyInst,
                                            movAnyMask);
    XPF_ASSERT(movAddr);

    uint64_t imm = 0;
    arm64_dec_mov_imm(pfsec_read32(gXPF.kernelTextSection, movAddr), NULL, &imm, NULL, NULL);
    return imm;
}

static uint64_t xpf_find_mach_kobj_count(void) {
    uint64_t proc_get_syscall_filter_mask_size = xpf_item_resolve("kernelSymbol.proc_get_syscall_filter_mask_size");
    XPF_ASSERT(proc_get_syscall_filter_mask_size);

    uint32_t ldrswInst = 0, ldrswMask = 0;
    arm64_gen_ldrs_imm(0, LDR_STR_TYPE_UNSIGNED, ARM64_REG_ANY, ARM64_REG_ANY, OPT_UINT64_NONE, &ldrswInst, &ldrswMask);
    uint64_t ldrswAddr = pfsec_find_next_inst(gXPF.kernelTextSection,
                                              proc_get_syscall_filter_mask_size,
                                              40,
                                              ldrswInst,
                                              ldrswMask);
    XPF_ASSERT(ldrswAddr);
    return pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection, ldrswAddr);
}

static uint64_t xpf_find_developer_mode_enabled(void) {
    PFStringMetric *stringMetric = pfmetric_string_init(
        "Just like pineapple on pizza, this task/thread port doesn't belong here. @%s:%d");
    __block uint64_t stringAddr = 0;
    pfmetric_run(gXPF.kernelStringSection, stringMetric, ^(uint64_t vmaddr, bool *stop) {
        stringAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(stringMetric);
    XPF_ASSERT(stringAddr);

    PFXrefMetric *stringXrefMetric = pfmetric_xref_init(stringAddr, XREF_TYPE_MASK_REFERENCE);
    __block uint64_t stringXrefAddr = 0;
    pfmetric_run(gXPF.kernelTextSection, stringXrefMetric, ^(uint64_t vmaddr, bool *stop) {
        stringXrefAddr = vmaddr;
        *stop = true;
    });
    pfmetric_free(stringXrefMetric);
    XPF_ASSERT(stringXrefAddr);

    uint32_t adrpAnyInst = 0, adrpAnyMask = 0;
    arm64_gen_adr_p(OPT_BOOL(true), OPT_UINT64_NONE, OPT_UINT64_NONE, ARM64_REG_ANY, &adrpAnyInst, &adrpAnyMask);
    uint64_t branchTarget = pfsec_find_prev_inst(gXPF.kernelTextSection,
                                                 stringXrefAddr - 4,
                                                 20,
                                                 adrpAnyInst,
                                                 adrpAnyMask);
    XPF_ASSERT(branchTarget);

    PFXrefMetric *branchXrefMetric = pfmetric_xref_init(branchTarget, XREF_TYPE_MASK_JUMP);
    __block uint64_t branchTarget2 = 0;
    pfmetric_run(gXPF.kernelTextSection, branchXrefMetric, ^(uint64_t vmaddr, bool *stop) {
        branchTarget2 = vmaddr;
        *stop = true;
    });
    pfmetric_free(branchXrefMetric);

    __block uint64_t afterRefAddr = 0;
    if (branchTarget2) {
        PFXrefMetric *branchXrefMetric2 = pfmetric_xref_init(branchTarget2, XREF_TYPE_MASK_JUMP);

        pfmetric_run(gXPF.kernelTextSection, branchXrefMetric2, ^(uint64_t vmaddr, bool *stop) {
            afterRefAddr = vmaddr;
            *stop = true;
        });
        pfmetric_free(branchXrefMetric2);
        if (!afterRefAddr) {
            afterRefAddr = branchTarget2;
        }
    } else {
        afterRefAddr = branchTarget;
    }

    XPF_ASSERT(afterRefAddr);

    uint32_t ldrLitAnyInst = 0, ldrLitAnyMask = 0;
    arm64_gen_ldr_lit(ARM64_REG_ANY, OPT_UINT64_NONE, OPT_UINT64_NONE, &ldrLitAnyInst, &ldrLitAnyMask);

    __block uint64_t developer_mode_candidate = 0;
    uint64_t ldrLitAddr = pfsec_find_prev_inst(gXPF.kernelTextSection, afterRefAddr, 25, ldrLitAnyInst, ldrLitAnyMask);
    uint64_t adrpAddAddr = pfsec_find_prev_inst(gXPF.kernelTextSection, afterRefAddr, 50, adrpAnyInst, adrpAnyMask);
    XPF_ASSERT(ldrLitAddr || adrpAddAddr);
    // Depending on the version, developer_mode_storage can either be loaded via adrp+add+ldrb or just via a literal ldr

    // Literal ldr:
    // arm64 16.4, 16.5, 16.6, potentially later versions aswell
    // adrp+add:
    // everything else

    // If we find an adrp+add closer than an ldr literal, we need to take that instead
    // This is because there is a false positive ldr literal on 16.0 arm64 right before the adrp+add
    if (!adrpAddAddr || ldrLitAddr > adrpAddAddr) {
        arm64_dec_ldr_lit(pfsec_read32(gXPF.kernelTextSection, ldrLitAddr),
                          ldrLitAddr,
                          &developer_mode_candidate,
                          NULL);
    } else {
        developer_mode_candidate = pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto(gXPF.kernelTextSection,
                                                                                       adrpAddAddr + 4);
    }

    __block uint64_t developer_mode_enabled = false;
    if (pfsec_contains_vmaddr(gXPF.kernelDataConstSection, developer_mode_candidate)) {
        // developer_mode_candidate is developer_mode_enabled
        developer_mode_enabled = developer_mode_candidate;
    } else {
        // developer_mode_candidate is developer_mode_storage
        PFXrefMetric *storageXref = pfmetric_xref_init(developer_mode_candidate, XREF_TYPE_MASK_POINTER);
        pfmetric_run(gXPF.kernelDataConstSection, storageXref, ^(uint64_t vmaddr, bool *stop) {
            developer_mode_enabled = vmaddr;
            *stop = true;
        });
        pfmetric_free(storageXref);
    }

    return developer_mode_enabled;
}

static uint64_t xpf_find_IOMemoryDescriptor_withAddressRanges_ref(void) {
    PFSection *stringSections[] = {
        gXPF.kernelIOSurfaceOSLogSection,
        gXPF.kernelIOSurfaceStringSection,
        gXPF.kernelPrelinkTextSection,
        gXPF.kernelStringSection,
    };
    PFSection *textSections[] = {
        gXPF.kernelIOSurfaceTextSection,
        gXPF.kernelPLKTextSection,
        gXPF.kernelTextSection,
    };
    const char *strings[] = {
        "IOSurface: Address ranges do not cover requested allocation size\n",
        "%s error - Address ranges do not cover requested allocation size\n",
    };

    __block uint64_t stringAddress = 0;
    for (size_t sectionIndex = 0; sectionIndex < sizeof(stringSections) / sizeof(stringSections[0]); sectionIndex++) {
        PFSection *section = stringSections[sectionIndex];
        if (!section) {
            continue;
        }
        for (size_t stringIndex = 0; stringIndex < sizeof(strings) / sizeof(strings[0]); stringIndex++) {
            PFStringMetric *metric = pfmetric_string_init(strings[stringIndex]);
            pfmetric_run(section, metric, ^(uint64_t vmaddr, bool *stop) {
                stringAddress = vmaddr;
                *stop = true;
            });
            pfmetric_free(metric);
            if (stringAddress) {
                break;
            }
        }
        if (stringAddress) {
            break;
        }
    }
    XPF_ASSERT(stringAddress);

    PFSection *textSection = NULL;
    __block uint64_t referenceAddress = 0;
    PFXrefMetric *xrefMetric = pfmetric_xref_init(stringAddress, XREF_TYPE_MASK_REFERENCE);
    for (size_t index = 0; index < sizeof(textSections) / sizeof(textSections[0]); index++) {
        PFSection *candidate = textSections[index];
        if (!candidate) {
            continue;
        }
        pfmetric_run(candidate, xrefMetric, ^(uint64_t vmaddr, bool *stop) {
            referenceAddress = vmaddr;
            *stop = true;
        });
        if (referenceAddress) {
            textSection = candidate;
            break;
        }
    }
    pfmetric_free(xrefMetric);
    XPF_ASSERT(textSection && referenceAddress);

    uint32_t branchInstruction = 0;
    uint32_t branchMask = 0;
    arm64_gen_b_l(OPT_BOOL(true), OPT_UINT64_NONE, OPT_UINT64_NONE, &branchInstruction, &branchMask);
    uint64_t branchAddress = pfsec_find_prev_inst(textSection, referenceAddress, 50, branchInstruction, branchMask);
    XPF_ASSERT(branchAddress);
    return branchAddress;
}

static PFSection *xpf_IOSurface_text_section_containing(uint64_t address) {
    PFSection *candidates[] = {
        gXPF.kernelIOSurfaceTextSection,
        gXPF.kernelPLKTextSection,
        gXPF.kernelTextSection,
    };
    for (size_t index = 0; index < sizeof(candidates) / sizeof(candidates[0]); index++) {
        if (candidates[index] && pfsec_contains_vmaddr(candidates[index], address)) {
            return candidates[index];
        }
    }
    return NULL;
}

static uint64_t xpf_IOSurface_constructor_callsite(uint64_t constructorReference, PFSection *textSection) {
    uint64_t sectionStart = textSection->info.vmaddr;
    for (uint64_t back = sizeof(uint32_t); back <= 2 * sizeof(uint32_t); back += sizeof(uint32_t)) {
        if (constructorReference < sectionStart + back) {
            break;
        }
        __block uint64_t callsite = 0;
        PFXrefMetric *jumpMetric = pfmetric_xref_init(constructorReference - back, XREF_TYPE_MASK_JUMP);
        pfmetric_run(textSection, jumpMetric, ^(uint64_t vmaddr, bool *stop) {
            callsite = vmaddr;
            *stop = true;
        });
        pfmetric_free(jumpMetric);
        if (callsite) {
            return callsite;
        }
    }
    return constructorReference;
}

static uint64_t xpf_find_IOSurface_ranges(void) {
    uint64_t constructorReference = xpf_item_resolve("kernelStruct.IOSurface.IOMemoryDescriptor_withAddressRanges_ref");
    XPF_ASSERT(constructorReference);
    PFSection *textSection = xpf_IOSurface_text_section_containing(constructorReference);
    XPF_ASSERT(textSection);
    uint64_t startAddress = xpf_IOSurface_constructor_callsite(constructorReference, textSection);

    uint32_t loadInstruction = 0;
    uint32_t loadMask = 0;
    arm64_gen_ldr_imm(0,
                      LDR_STR_TYPE_UNSIGNED,
                      ARM64_REG_X(0),
                      ARM64_REG_ANY,
                      OPT_UINT64_NONE,
                      &loadInstruction,
                      &loadMask);
    uint64_t loadAddress = pfsec_find_prev_inst(textSection, startAddress, 20, loadInstruction, loadMask);
    XPF_ASSERT(loadAddress);

    uint64_t offset = 0;
    arm64_dec_ldr_imm(pfsec_read32(textSection, loadAddress), NULL, NULL, &offset, NULL, NULL);
    return offset;
}

static uint64_t xpf_find_IOSurface_rangeCount(void) {
    uint64_t constructorReference = xpf_item_resolve("kernelStruct.IOSurface.IOMemoryDescriptor_withAddressRanges_ref");
    XPF_ASSERT(constructorReference);
    PFSection *textSection = xpf_IOSurface_text_section_containing(constructorReference);
    XPF_ASSERT(textSection);
    uint64_t startAddress = xpf_IOSurface_constructor_callsite(constructorReference, textSection);

    uint32_t zeroInstruction = 0;
    uint32_t zeroMask = 0;
    arm64_gen_mov_imm('z', ARM64_REG_W(1), OPT_UINT64(0), OPT_UINT64(0), &zeroInstruction, &zeroMask);

    uint32_t loadInstruction = 0;
    uint32_t loadMask = 0;
    arm64_gen_ldr_imm(0,
                      LDR_STR_TYPE_UNSIGNED,
                      ARM64_REG_W(1),
                      ARM64_REG_ANY,
                      OPT_UINT64_NONE,
                      &loadInstruction,
                      &loadMask);

    for (unsigned index = 0; index < 50; index++) {
        uint64_t instructionAddress = startAddress - (index * sizeof(uint32_t));
        uint32_t instruction = pfsec_read32(textSection, instructionAddress);
        if ((instruction & loadMask) == loadInstruction) {
            uint64_t offset = 0;
            arm64_dec_ldr_imm(instruction, NULL, NULL, &offset, NULL, NULL);
            return offset;
        }
        if ((instruction & zeroMask) == zeroInstruction) {
            __block uint64_t offset = 0;
            PFXrefMetric *xrefMetric = pfmetric_xref_init(instructionAddress, XREF_TYPE_MASK_JUMP);
            pfmetric_run(textSection, xrefMetric, ^(uint64_t vmaddr, bool *stop) {
                arm64_dec_ldr_imm(pfsec_read32(textSection, vmaddr - sizeof(uint32_t)),
                                  NULL,
                                  NULL,
                                  &offset,
                                  NULL,
                                  NULL);
                *stop = true;
            });
            pfmetric_free(xrefMetric);
            return offset;
        }
    }
    return 0;
}

static uint64_t xpf_find_namecache(uint32_t index) {
    static uint64_t nchashtbl = 0;
    static uint64_t nchashmask = 0;
    if (nchashtbl && nchashmask) {
        return index == 1 ? nchashtbl : nchashmask;
    }

    uint32_t movzAny = 0, movzAnyMask = 0;
    uint32_t movkAny = 0, movkAnyMask = 0;
    arm64_gen_mov_imm('z', ARM64_REG_ANY, OPT_UINT64(0x1db7), OPT_UINT64_NONE, &movzAny, &movzAnyMask);
    arm64_gen_mov_imm('k', ARM64_REG_ANY, OPT_UINT64(0x4c1), OPT_UINT64(16), &movkAny, &movkAnyMask);
    uint32_t crcFlagInst[] = {movzAny, movkAny};
    uint32_t crcFlagMask[] = {movzAnyMask, movkAnyMask};

    __block uint64_t crcFlag = 0;
    PFPatternMetric *metric = pfmetric_pattern_init(crcFlagInst, crcFlagMask, sizeof(crcFlagInst), sizeof(uint32_t));
    pfmetric_run(gXPF.kernelTextSection, metric, ^(uint64_t vmaddr, bool *stop) {
        crcFlag = vmaddr;
        *stop = true;
    });
    pfmetric_free(metric);
    XPF_ASSERT(crcFlag);

    uint32_t blAnyInst = 0, blAnyMask = 0;
    arm64_gen_b_l(OPT_BOOL(true), OPT_UINT64_NONE, OPT_UINT64_NONE, &blAnyInst, &blAnyMask);
    uint64_t blHashinit = pfsec_find_next_inst(gXPF.kernelTextSection, crcFlag, 100, blAnyInst, blAnyMask);
    XPF_ASSERT(blHashinit);

    uint32_t adrpAnyInst = 0, adrpAnyMask = 0;
    uint32_t strAnyInst = 0, strAnyMask = 0;
    arm64_gen_adr_p(OPT_BOOL(true), OPT_UINT64_NONE, OPT_UINT64_NONE, ARM64_REG_ANY, &adrpAnyInst, &adrpAnyMask);
    arm64_gen_str_imm(0, LDR_STR_TYPE_ANY, ARM64_REG_ANY, ARM64_REG_ANY, OPT_UINT64_NONE, &strAnyInst, &strAnyMask);
    uint32_t hashinitInst[] = {adrpAnyInst, strAnyInst};
    uint32_t hashinitMask[] = {adrpAnyMask, strAnyMask};

    metric = pfmetric_pattern_init(hashinitInst, hashinitMask, sizeof(hashinitInst), sizeof(uint32_t));
    pfmetric_run_in_range(gXPF.kernelTextSection, blHashinit, blHashinit + 80, metric, ^(uint64_t vmaddr, bool *stop) {
        uint64_t adrpValue = 0, strValue = 0;
        arm64_dec_adr_p(pfsec_read32(gXPF.kernelTextSection, vmaddr), vmaddr, &adrpValue, NULL, NULL);
        arm64_dec_str_imm(pfsec_read32(gXPF.kernelTextSection, vmaddr + 4), NULL, NULL, &strValue, NULL, NULL);
        if (!nchashtbl) {
            nchashtbl = adrpValue + strValue;
        } else if (!nchashmask) {
            nchashmask = adrpValue + strValue;
            *stop = true;
            if (nchashtbl != nchashmask - 8) {
                nchashtbl = 0;
                nchashmask = 0;
            }
        }
    });
    pfmetric_free(metric);
    XPF_ASSERT(nchashtbl && nchashmask);
    return index == 1 ? nchashtbl : nchashmask;
}

void xpf_common_init(void) {
    xpf_item_register("kernelSymbol.nchashtbl", xpf_find_namecache, (void *)(uintptr_t)1);
    xpf_item_register("kernelSymbol.nchashmask", xpf_find_namecache, (void *)(uintptr_t)2);

    xpf_item_register("kernelSymbol.start_first_cpu", xpf_find_start_first_cpu, NULL);
    xpf_item_register("kernelConstant.kernel_el", xpf_find_kernel_el, NULL);
    xpf_item_register("kernelSymbol.allproc", xpf_find_allproc, NULL);
    xpf_item_register("kernelSymbol.boot_os_tc_loaded", xpf_find_boot_tc_loaded, (void *)(uintptr_t)1);
    xpf_item_register("kernelSymbol.boot_app_tc_loaded", xpf_find_boot_tc_loaded, (void *)(uintptr_t)2);

    if (gXPF.isSPTMDevice)
        xpf_item_register("kernelSymbol.arm_vm_init", xpf_sptm_find_arm_vm_init, NULL);
    else
        xpf_item_register("kernelSymbol.arm_vm_init", xpf_find_arm_vm_init, NULL);

    xpf_item_register("kernelSymbol.phystokv", xpf_find_phystokv, NULL);

    xpf_item_register("kernelSymbol.gVirtBase", xpf_find_arm_vm_init_reference, (void *)(uint32_t)1);
    xpf_item_register("kernelSymbol.gPhysBase", xpf_find_arm_vm_init_reference, (void *)(uint32_t)2);
    xpf_item_register("kernelSymbol.gPhysSize", xpf_find_arm_vm_init_reference, (void *)(uint32_t)5);
    xpf_item_register("kernelSymbol.ptov_table", xpf_find_ptov_table, NULL);

    xpf_item_register("kernelSymbol.pmap_bootstrap", xpf_find_pmap_bootstrap, NULL);
    xpf_item_register("kernelSymbol.pointer_mask", xpf_find_pointer_mask_symbol, NULL);
    xpf_item_register("kernelConstant.pointer_mask", xpf_find_pointer_mask, NULL);
    xpf_item_register("kernelConstant.T1SZ_BOOT", xpf_find_T1SZ_BOOT, NULL);

    xpf_item_register("kernelConstant.PT_INDEX_MAX", xpf_find_PT_INDEX_MAX, NULL);

    xpf_item_register("kernelSymbol.task_crashinfo_release_ref", xpf_find_task_crashinfo_release_ref, NULL);
    xpf_item_register("kernelSymbol.task_collect_crash_info", xpf_find_task_collect_crash_info, NULL);
    xpf_item_register("kernelStruct.task.itk_space", xpf_find_task_itk_space, NULL);
    xpf_item_register("kernelStruct.task.security_config", xpf_find_task_security_config, NULL);

    xpf_item_register("kernelStruct.vm_map.pmap", xpf_find_vm_map_pmap, NULL);
    xpf_item_register("kernelStruct.proc.struct_size", xpf_find_proc_struct_size, NULL);

    xpf_item_register("kernelSymbol.proc_get_syscall_filter_mask_size",
                      xpf_find_proc_get_syscall_filter_mask_size,
                      NULL);
    xpf_item_register("kernelConstant.nsysent", xpf_find_nsysent, NULL);
    xpf_item_register("kernelConstant.mach_trap_count", xpf_find_mach_trap_count, NULL);
    xpf_item_register("kernelSymbol.mach_kobj_count", xpf_find_mach_kobj_count, NULL);

    xpf_item_register("kernelSymbol.developer_mode_enabled", xpf_find_developer_mode_enabled, NULL);

    xpf_item_register("kernelStruct.IOSurface.IOMemoryDescriptor_withAddressRanges_ref",
                      xpf_find_IOMemoryDescriptor_withAddressRanges_ref,
                      NULL);
    xpf_item_register("kernelStruct.IOSurface.ranges", xpf_find_IOSurface_ranges, NULL);
    xpf_item_register("kernelStruct.IOSurface.rangeCount", xpf_find_IOSurface_rangeCount, NULL);
}
