#ifndef __INFO_H
#define __INFO_H

#include <mach/mach.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <xpc/xpc.h>

struct xnu_version_info {
    uint64_t components[5];
    uint64_t componentCount;
    uint64_t revision;
};

/* The fields are listed in info_fields.h, with where each one comes from. */
struct system_info {
    struct xnu_version_info xnuVersion;
#define KGROUP_BEGIN(name) struct {
#define KGROUP_END(name) } name;
#define KSTRUCT_BEGIN(name) struct {
#define KSTRUCT_END(name) } name;
#define KFIELD(type, group, name, origin, need, alignment) type name;
#include "info_fields.h"
};

/*
 * The only copy of these facts in a process. Written by the functions below and by the
 * owner of a setting; everyone else reads it, through the macros at the end where possible.
 */
extern struct system_info gSystemInfo;

static inline bool system_info_uses_sptm(void) {
    return gSystemInfo.kernelSymbol.sptm_args != 0;
}

static inline bool system_info_supports_txm_exec_trust_lease(void) {
    uint64_t major = gSystemInfo.xnuVersion.components[0];

    // xnu-10002.81.5 and the verified 10063 tags accept an ordinary
    // F_ADDFILESIGS for a CodeDirectory carrying CS_EXECSEG_MAIN_BINARY.
    // validate_main_binary_check() is present by xnu-11215.0.31.522.1 and
    // rejects that operation. Stop at the last verified iOS 17 XNU family
    // instead of guessing at a fallback across that seam.
    bool supportedPolicy = major == 10002 || major == 10063;
    return supportedPolicy && system_info_uses_sptm() && gSystemInfo.kernelStruct.pmap.txm_addr_space
        && gSystemInfo.kernelStruct.pmap.txm_trust_level
        && gSystemInfo.kernelStruct.txm_address_space.allows_invalid_code
        && gSystemInfo.kernelStruct.txm_address_space.region_tree_root
        && gSystemInfo.kernelStruct.txm_address_space.main_region && gSystemInfo.kernelStruct.txm_region.code_signature
        && gSystemInfo.kernelStruct.txm_region.left && gSystemInfo.kernelStruct.txm_region.right
        && gSystemInfo.kernelStruct.txm_code_signature.code_directory_bytes
        && gSystemInfo.kernelStruct.txm_code_signature.fork_trust_pair && gSystemInfo.kernelStruct.vnode.ubc_info
        && gSystemInfo.kernelStruct.ubc_info.cs_blobs && gSystemInfo.kernelStruct.cs_blob.base_offset
        && gSystemInfo.kernelStruct.cs_blob.csm_obj && gSystemInfo.kernelStruct.fileproc.glob
        && gSystemInfo.kernelStruct.fileglob.data;
}

#define kconstant(name) (gSystemInfo.kernelConstant.name)
#define jbinfo(name) (gSystemInfo.jailbreakInfo.name)
#define jbsetting(name) (gSystemInfo.jailbreakSettings.name)
#define ksymbol(name) (gSystemInfo.kernelSymbol.name ? (gSystemInfo.kernelConstant.slide + gSystemInfo.kernelSymbol.name) : 0)
#define ksymbol_sptm(name) \
    (gSystemInfo.kernelSymbol.name \
         ? (kconstant(sptmBase) - kconstant(staticSptmBase) + gSystemInfo.kernelSymbol.name) \
         : 0)
#define ksymbol_txm(name) \
    (gSystemInfo.kernelSymbol.name \
         ? (kconstant(txmBase) - kconstant(staticTxmBase) + gSystemInfo.kernelSymbol.name) \
         : 0)
#define koffsetof(structname, member) (gSystemInfo.kernelStruct.structname.member)
#define ksizeof(structname) (gSystemInfo.kernelStruct.structname.struct_size)

/* A field's name in a dictionary, such as "kernelSymbol.allproc". Only compiles for a field. */
#define jbinfo_name(path) ((void)sizeof(gSystemInfo.path), #path)

/* The Mach-O header of the running kernel. */
static inline uint64_t kernel_base(void) {
    return kconstant(staticBase) + kconstant(slide);
}

/* The bits that are all set in a kernel address. The others are the address; PAC uses these. */
static inline uint64_t kernel_pointer_mask(void) {
    return kconstant(T1SZ_BOOT) ? UINT64_MAX << (64 - kconstant(T1SZ_BOOT)) : 0;
}

bool jbinfo_parse_xnu_version(const char *kernelVersion, struct xnu_version_info *versionOut);

/*
 * Fills gSystemInfo from found, which has the values from the kernelcache by name, from what
 * is known about this version of XNU, and from the running kernel. The kernel has to be
 * readable, so kernel_access_init comes first.
 *
 * Returns 0 or an errno, and changes nothing if it fails. fieldOut then names the field at
 * fault, such as "kernelSymbol.ppl_trust_cache_rt", or is NULL. The name is a constant.
 */
int jbinfo_build(xpc_object_t found, const char **fieldOut);

/*
 * Where SPTM and TXM are loaded. sptmArguments is the address of the kernel's pointer to its
 * SPTM arguments, without the slide. Works as soon as the kernel is readable, because the
 * images have to be read from there before they can be analysed. Returns 0 or an errno.
 */
int jbinfo_read_firmware_bases(uint64_t sptmArguments, uint64_t *sptmBaseOut, uint64_t *txmBaseOut);

/* The facts for the next process, and the way back from there. The caller frees the field. */
XPC_RETURNS_RETAINED xpc_object_t jbinfo_get_serialized(void);
int jbinfo_initialize_migrated_profile(xpc_object_t profile, char **invalidFieldOut);
int jbinfo_validate_profile_requirements(xpc_object_t profile,
                                         const void *requirements,
                                         size_t requirementsSize,
                                         char **invalidFieldOut);

uint64_t get_vm_real_kernel_page_size(void);
#define vm_real_kernel_page_size get_vm_real_kernel_page_size()
#define vm_real_kernel_page_mask (vm_real_kernel_page_size - 1)

uint64_t get_vm_real_kernel_page_shift(void);
#define vm_real_kernel_page_shift get_vm_real_kernel_page_shift()

uint64_t get_l1_block_size(void);
uint64_t get_l1_block_mask(void);
uint64_t get_l1_block_count(void);
uint64_t get_l2_block_size(void);
uint64_t get_l2_block_mask(void);
uint64_t get_l2_block_count(void);

#define L1_BLOCK_SIZE get_l1_block_size()
#define L1_BLOCK_MASK get_l1_block_mask()
#define L1_BLOCK_COUNT get_l1_block_count()
#define L2_BLOCK_SIZE get_l2_block_size()
#define L2_BLOCK_MASK get_l2_block_mask()
#define L2_BLOCK_COUNT get_l2_block_count()

#endif
