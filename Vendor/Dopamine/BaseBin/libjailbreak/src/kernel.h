#ifndef KERNEL_H
#define KERNEL_H

#include "info.h"
#include "pvh.h"

#include <mach/mach.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

#define CPSR_KERN_INTR_EN  (0x401000 | ((uint32_t)kconstant(kernel_el) << 2))
#define CPSR_KERN_INTR_DIS (0x4013c0 | ((uint32_t)kconstant(kernel_el) << 2))
#define CPSR_USER_INTR_DIS 0x13C0

#define PERM_KRW_URW 0x7 // R/W for kernel and user

#define P_SUGID 0x00000100
#define TXM_LOCAL_SIGNING_TRUST_LEVEL 5
#define TXM_TRUST_IDENTITY_VERSION 1
#define TXM_TRUST_IDENTITY_HASH_MAX 48

typedef struct __attribute__((__packed__)) {
    uint8_t version;
    uint8_t hash_type;
    uint8_t hash_size;
    uint8_t anchor_count;
    uint32_t code_limit;
    uint32_t code_slot_count;
    int32_t anchor_slots[2];
    uint8_t anchor_hashes[2][TXM_TRUST_IDENTITY_HASH_MAX];
} txm_trust_identity_t;

_Static_assert(sizeof(txm_trust_identity_t) == 116, "unexpected TXM trust identity size");

#define atop(x) ((vm_address_t)(x) >> vm_real_kernel_page_shift)

typedef struct __attribute__((__packed__)) _vm_map_flags {
    unsigned int
        /* boolean_t */ wait_for_space : 1,        /* Should callers wait for space? */
        /* boolean_t */ wiring_required : 1,       /* All memory wired? */
        /* boolean_t */ no_zero_fill : 1,          /* No zero fill absent pages */
        /* boolean_t */ mapped_in_other_pmaps : 1, /* has this submap been mapped in maps that use a different pmap */
        /* boolean_t */ switch_protect : 1,        /* Protect map from write faults while switched */
                                                   /* boolean_t */
        disable_vmentry_reuse : 1,  /* All vm entries should keep using newer and higher addresses in the map */
                                    /* boolean_t */
        map_disallow_data_exec : 1, /* Disallow execution from data pages on exec-permissive architectures */
        /* boolean_t */ holelistenabled : 1,
        /* boolean_t */ is_nested_map : 1,
        /* boolean_t */ map_disallow_new_exec : 1, /* Disallow new executable code */
        /* boolean_t */ jit_entry_exists : 1,
        /* boolean_t */ has_corpse_footprint : 1,
        /* boolean_t */ terminated : 1,
        /* boolean_t */ is_alien : 1,       /* for platform simulation, i.e. PLATFORM_IOS on OSX */
        /* boolean_t */ cs_enforcement : 1, /* code-signing enforcement */
        /* boolean_t */ cs_debugged : 1,    /* code-signed but debugged */
                                            /* boolean_t */
        reserved_regions : 1, /* has reserved regions. The map size that userspace sees should ignore these. */
        /* boolean_t */ single_jit : 1,   /* only allow one JIT mapping */
        /* boolean_t */ never_faults : 1, /* only seen in KDK */
        /* reserved */ pad : 13;
} vm_map_flags;

uint64_t proc_find(pid_t pidToFind);
uint64_t proc_task(uint64_t proc);
uint64_t proc_ucred(uint64_t proc);
int proc_rele(uint64_t proc);
uint32_t proc_getcsflags(uint64_t proc);
int proc_csflags_update(uint64_t proc, uint32_t flags);
int proc_csflags_set(uint64_t proc, uint32_t flags);
int proc_csflags_clear(uint64_t proc, uint32_t flags);
int proc_set_memorystatus_skip(pid_t pid);
uint64_t ipc_entry_lookup(uint64_t space, mach_port_name_t name);
uint64_t pa_index(uint64_t pa);
uint64_t pai_to_pvh(uint64_t pai);
uint64_t pvh_ptd(uint64_t pvh);
int task_set_memory_ownership_transfer(uint64_t task, bool value);
uint64_t mac_label_get(uint64_t label, int slot);
uint64_t kauth_cred_rw(uint64_t cred);
int kauth_cred_ref(uint64_t ucred);
int kauth_cred_unref(uint64_t ucred);
int kauth_cred_hold(uint64_t ucred);
int kauth_cred_drop(uint64_t ucred);
void mac_label_set(uint64_t label, int slot, uint64_t value);
int pmap_cs_allow_invalid(uint64_t pmap);
int cs_allow_invalid(uint64_t proc, bool emulateFully);
int proc_set_txm_local_signing_trust(uint64_t proc,
                                     const txm_trust_identity_t *preservedIdentities,
                                     size_t preservedIdentityCount);

struct cs_trust_state {
    uint64_t trust_pair_address;
    uint16_t original_trust_pair;
};

int cs_process_main_trust(uint64_t proc, uint64_t *trustPairAddressOut, uint8_t *pmapTrustOut);
int cs_vnode_trust_pair_address(uint64_t vnode, int64_t baseOffset, uint64_t *trustPairAddressOut);
int cs_trust_prepare(uint64_t trustPairAddress, struct cs_trust_state *state);
int cs_trust_restore(const struct cs_trust_state *state);
int cs_fork_trust_prepare(uint64_t proc, struct cs_trust_state *state);

#endif
