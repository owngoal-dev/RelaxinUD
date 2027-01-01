#include "kernel.h"
#include "codesign.h"
#include "info.h"
#include "primitives.h"
#include "private/internal_scattered_read.h"
#include "translation.h"
#include "util.h"

#include <dispatch/dispatch.h>
#include <errno.h>
#include <libkern/OSCacheControl.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <string.h>

uint64_t proc_find(pid_t pidToFind) {
    __block uint64_t foundProc = 0;
    // This sucks a bit due to us not being able to take locks
    // If we don't find anything, just repeat 5 times
    // Attempts to avoids conditions where we got thrown off by modifications
    for (int i = 0; i < 5 && !foundProc; i++) {
        proc_iterate(^(uint64_t proc, bool *stop) {
            pid_t pid = kread32(proc + koffsetof(proc, pid));
            if (pid == pidToFind) {
                foundProc = proc;
                *stop = true;
            }
        });
    }
    return foundProc;
}

#define RLX_P_MEMSTAT_SKIP 0x00080000U

int proc_set_memorystatus_skip(pid_t pid) {
    uint64_t proc = proc_find(pid);
    if (!proc)
        return ESRCH;

    uint64_t stateAddress = proc + koffsetof(proc, memstat_state);
    uint32_t state = 0;
    int status = kreadbuf(stateAddress, &state, sizeof(state));
    if (status != 0)
        return status;
    state |= RLX_P_MEMSTAT_SKIP;
    if ((status = kwrite32(stateAddress, state)) != 0)
        return status;

    uint32_t observedState = 0;
    return kreadbuf(stateAddress, &observedState, sizeof(observedState)) == 0 && (observedState & RLX_P_MEMSTAT_SKIP)
        ? 0
        : EIO;
}

int proc_rele(uint64_t proc) {
    // If proc_find doesn't increment the ref count, there is also no need to decrement it again
    return -1;
}

uint64_t proc_task(uint64_t proc) {
    if (koffsetof(proc, task)) {
        // iOS <= 15: proc has task attribute
        return kread_ptr(proc + koffsetof(proc, task));
    } else {
        // iOS >= 16: task is always at "proc + sizeof(proc)"
        return proc + ksizeof(proc);
    }
}

uint64_t proc_ucred(uint64_t proc) {
    if (!proc) {
        errno = EINVAL;
        return 0;
    }
    if (gSystemInfo.kernelStruct.proc_ro.exists) {
        uint64_t proc_ro = kread_ptr(proc + koffsetof(proc, proc_ro));
        if (!proc_ro) {
            errno = EFAULT;
            return 0;
        }
        uint64_t rawUcred = 0;
        int status = kreadbuf_protected(proc_ro + koffsetof(proc_ro, ucred), &rawUcred, sizeof(rawUcred));
        if (status != 0) {
            errno = status;
            return 0;
        }
        return UNSIGN_PTR(rawUcred);
    } else {
        return kread_ptr(proc + koffsetof(proc, ucred));
    }
}

static int proc_getcsflags_checked(uint64_t proc, uint32_t *flagsOut) {
    if (!proc || !flagsOut)
        return EINVAL;
    if (gSystemInfo.kernelStruct.proc_ro.exists) {
        uint64_t proc_ro = kread_ptr(proc + koffsetof(proc, proc_ro));
        if (!proc_ro)
            return EFAULT;
        return kreadbuf_protected(proc_ro + koffsetof(proc_ro, csflags), flagsOut, sizeof(*flagsOut));
    }
    return kreadbuf(proc + koffsetof(proc, csflags), flagsOut, sizeof(*flagsOut));
}

uint32_t proc_getcsflags(uint64_t proc) {
    uint32_t flags = 0;
    int status = proc_getcsflags_checked(proc, &flags);
    if (status != 0)
        errno = status;
    return flags;
}

int proc_csflags_update(uint64_t proc, uint32_t flags) {
    if (!proc)
        return EINVAL;
    if (gSystemInfo.kernelStruct.proc_ro.exists) {
        uint64_t proc_ro = kread_ptr(proc + koffsetof(proc, proc_ro));
        if (!proc_ro)
            return EFAULT;
        return kwritebuf_protected(proc_ro + koffsetof(proc_ro, csflags), &flags, sizeof(flags));
    }
    return kwrite32(proc + koffsetof(proc, csflags), flags);
}

int proc_csflags_set(uint64_t proc, uint32_t flags) {
    uint32_t currentFlags = 0;
    int status = proc_getcsflags_checked(proc, &currentFlags);
    if (status != 0)
        return status;
    return proc_csflags_update(proc, currentFlags | flags);
}

int proc_csflags_clear(uint64_t proc, uint32_t flags) {
    uint32_t currentFlags = 0;
    int status = proc_getcsflags_checked(proc, &currentFlags);
    if (status != 0)
        return status;
    return proc_csflags_update(proc, currentFlags & ~flags);
}

uint64_t ipc_entry_lookup(uint64_t space, mach_port_name_t name) {
    uint64_t table = 0;
    // New format in iOS 16.1
    if (gSystemInfo.kernelStruct.ipc_space.table_uses_smr) {
        table = kread_smrptr(space + koffsetof(ipc_space, table));
    } else {
        table = kread_ptr(space + koffsetof(ipc_space, table));
    }

    return (table + (ksizeof(ipc_entry) * (name >> 8)));
}

uint64_t pa_index(uint64_t pa) {
    return atop(pa - kread64(ksymbol(vm_first_phys)));
}

uint64_t pai_to_pvh(uint64_t pai) {
    return kread64(ksymbol(pv_head_table)) + (pai * 8);
}

uint64_t pvh_ptd(uint64_t pvh) {
    return ((kread64(pvh) & PVH_LIST_MASK) | kconstant(PVH_HIGH_FLAGS));
}

int task_set_memory_ownership_transfer(uint64_t task, bool value) {
    return kwrite8(task + koffsetof(task, task_can_transfer_memory_ownership), !!value);
}

uint64_t mac_label_get(uint64_t label, int slot) {
    // On 15.0 - 15.1.1, 0 is the equivalent of -1 on 15.2+
    // So, treat 0 as -1 there
    uint64_t address = label + ((slot + 1) * sizeof(uint64_t));
    uint64_t value = 0;
    if (gSystemInfo.kernelStruct.proc_ro.exists) {
        uint64_t rawValue = 0;
        int status = kreadbuf_protected(address, &rawValue, sizeof(rawValue));
        if (status != 0) {
            errno = status;
            return 0;
        }
        value = UNSIGN_PTR(rawValue);
    } else {
        value = kread_ptr(address);
    }
    if (!gSystemInfo.kernelStruct.proc_ro.exists && value == 0)
        value = -1;
    return value;
}

void mac_label_set(uint64_t label, int slot, uint64_t value) {
    // THe inverse of the condition above, treat -1 as 0 on 15.0 - 15.1.1
    if (!gSystemInfo.kernelStruct.proc_ro.exists && value == -1)
        value = 0;
    uint64_t address = label + ((slot + 1) * sizeof(uint64_t));
    errno = gSystemInfo.kernelStruct.proc_ro.exists ? kwritebuf_protected(address, &value, sizeof(value))
                                                    : kwrite64(address, value);
}

uint64_t kauth_cred_rw(uint64_t cred) {
    if (gSystemInfo.kernelStruct.ucred_rw.exists) {
        uint64_t rawUcredRw = 0;
        int status = kreadbuf_protected(cred + koffsetof(ucred, rw), &rawUcredRw, sizeof(rawUcredRw));
        if (status != 0) {
            errno = status;
            return 0;
        }
        return UNSIGN_PTR(rawUcredRw);
    }
    return 0;
}

#define KAUTH_CRED_REF_MAX 0x0fffffffU

static int kauth_cred_adjust32(uint64_t address, int delta, bool allowZero) {
    if (!address || (delta != 1 && delta != -1))
        return EINVAL;
    __block int status = 0;
    int mapStatus = kaccess_mapped(address, sizeof(uint32_t), ^(void *ptr) {
        _Atomic(uint32_t) *counter = ptr;
        uint32_t current = atomic_load_explicit(counter, memory_order_relaxed);
        for (;;) {
            if ((delta > 0 && (current == 0 || current >= KAUTH_CRED_REF_MAX))
                || (delta < 0 && (current == 0 || (!allowZero && current == 1)))) {
                status = delta > 0 ? EOVERFLOW : ERANGE;
                break;
            }
            uint32_t desired = delta > 0 ? current + 1 : current - 1;
            if (atomic_compare_exchange_weak_explicit(counter,
                                                      &current,
                                                      desired,
                                                      memory_order_relaxed,
                                                      memory_order_relaxed)) {
                break;
            }
        }
    });
    if (mapStatus != 0)
        return mapStatus > 0 ? mapStatus : EIO;
    return status;
}

static int kauth_cred_adjust64(uint64_t address, int delta, bool allowZero) {
    if (!address || (delta != 1 && delta != -1))
        return EINVAL;
    __block int status = 0;
    int mapStatus = kaccess_mapped(address, sizeof(uint64_t), ^(void *ptr) {
        _Atomic(uint64_t) *counter = ptr;
        uint64_t current = atomic_load_explicit(counter, memory_order_relaxed);
        for (;;) {
            if ((delta > 0 && (current == 0 || current >= KAUTH_CRED_REF_MAX))
                || (delta < 0 && (current == 0 || (!allowZero && current == 1)))) {
                status = delta > 0 ? EOVERFLOW : ERANGE;
                break;
            }
            uint64_t desired = delta > 0 ? current + 1 : current - 1;
            if (atomic_compare_exchange_weak_explicit(counter,
                                                      &current,
                                                      desired,
                                                      memory_order_relaxed,
                                                      memory_order_relaxed)) {
                break;
            }
        }
    });
    if (mapStatus != 0)
        return mapStatus > 0 ? mapStatus : EIO;
    return status;
}

static int kauth_cred_reference_adjust(uint64_t ucred, int delta) {
    if (!ucred)
        return EINVAL;
    if (gSystemInfo.kernelStruct.ucred_rw.exists) {
        uint64_t ucred_rw = kauth_cred_rw(ucred);
        if (!ucred_rw)
            return errno ? errno : EFAULT;
        // A raw 1 -> 0 weak release would bypass kauth_cred_retire().
        return kauth_cred_adjust32(ucred_rw + koffsetof(ucred_rw, weak_ref), delta, false);
    }
    return kauth_cred_adjust64(ucred + koffsetof(ucred, ref), delta, false);
}

int kauth_cred_ref(uint64_t ucred) {
    return kauth_cred_reference_adjust(ucred, 1);
}

int kauth_cred_unref(uint64_t ucred) {
    return kauth_cred_reference_adjust(ucred, -1);
}

int kauth_cred_hold(uint64_t ucred) {
    if (!ucred)
        return EINVAL;
    if (!gSystemInfo.kernelStruct.ucred_rw.exists)
        return 0;
    return kauth_cred_adjust64(ucred + koffsetof(ucred, ref), 1, true);
}

int kauth_cred_drop(uint64_t ucred) {
    if (!ucred)
        return EINVAL;
    if (!gSystemInfo.kernelStruct.ucred_rw.exists)
        return 0;
    // cr_ref is the 64-bit long-term reference count. Unlike the weak
    // count, its final 1 -> 0 transition does not retire the credential.
    return kauth_cred_adjust64(ucred + koffsetof(ucred, ref), -1, true);
}

#ifdef __arm64e__
static bool txm_pointer_is_valid(uint64_t pointer) {
    uint64_t pointerMask = kernel_pointer_mask();
    return pointer != 0 && pointerMask != 0 && (pointer & pointerMask) == pointerMask;
}

static int txm_read_optional_pointer(uint64_t address, uint64_t *pointerOut) {
    if (!pointerOut)
        return EINVAL;
    uint64_t rawPointer = 0;
    int status = kreadbuf_protected(address, &rawPointer, sizeof(rawPointer));
    if (status != 0)
        return status;

    uint64_t pointer = UNSIGN_PTR(rawPointer);
    if (pointer == 0) {
        *pointerOut = 0;
        return 0;
    }
    if (!txm_pointer_is_valid(pointer))
        return EFAULT;
    *pointerOut = pointer;
    return 0;
}

static int txm_read_pointer(uint64_t address, uint64_t *pointerOut) {
    int status = txm_read_optional_pointer(address, pointerOut);
    if (status != 0)
        return status;
    return *pointerOut ? 0 : EFAULT;
}

static int txm_write_protected(uint64_t address, const void *value, size_t size) {
    if (!address || !value || size == 0)
        return EINVAL;
    if (vm_real_kernel_page_size == 0 || (address & vm_real_kernel_page_mask) + size > vm_real_kernel_page_size) {
        return EOVERFLOW;
    }

    errno = 0;
    uint64_t physicalAddress = kvtophys(address);
    if (!physicalAddress)
        return errno ?: ENXIO;

    int status = physaccess_mapped(physicalAddress, size, ^(void *mappedAddress) {
        memcpy(mappedAddress, value, size);
        sys_dcache_flush(mappedAddress, size);
        __asm__ volatile("dsb sy" ::: "memory");
    });
    return status;
}

int pmap_cs_allow_invalid(uint64_t pmap) {
    // idk but, seems it works?
    if (__builtin_available(iOS 17.0, *)) {
        if (system_info_uses_sptm()) {
            uint32_t txmAddressSpaceOffset = koffsetof(pmap, txm_addr_space);
            uint32_t allowsInvalidCodeOffset = koffsetof(txm_address_space, allows_invalid_code);
            if (!pmap || !txmAddressSpaceOffset || !allowsInvalidCodeOffset) {
                return ENOTSUP;
            }

            uint64_t rawAddressSpace = 0;
            int status = kreadbuf_protected(pmap + txmAddressSpaceOffset, &rawAddressSpace, sizeof(rawAddressSpace));
            if (status != 0)
                return status;

            uint64_t txmAddressSpace = UNSIGN_PTR(rawAddressSpace);
            if (!txm_pointer_is_valid(txmAddressSpace)) {
                return EFAULT;
            }

            uint64_t allowsInvalidCodeAddress = txmAddressSpace + allowsInvalidCodeOffset;
            uint8_t currentValue = 0;
            status = kreadbuf_protected(allowsInvalidCodeAddress, &currentValue, sizeof(currentValue));
            if (status != 0)
                return status;
            if (currentValue & 1)
                return 0;

            uint8_t enabled = 1;
            status = txm_write_protected(allowsInvalidCodeAddress, &enabled, sizeof(enabled));
            if (status != 0)
                return status;

            uint8_t observedValue = 0;
            status = kreadbuf_protected(allowsInvalidCodeAddress, &observedValue, sizeof(observedValue));
            if (status != 0)
                return status;
            return (observedValue & 1) ? 0 : EIO;
        }
    }
    return kwrite8(pmap + koffsetof(pmap, wx_allowed), true);
}

#define TXM_CODE_DIRECTORY_STRING_MAX 256

typedef enum {
    TXM_SIGNING_SCOPE_IDENTIFIER,
    TXM_SIGNING_SCOPE_TEAM_ID,
} txm_signing_scope_kind_t;

typedef struct {
    txm_signing_scope_kind_t kind;
    char value[TXM_CODE_DIRECTORY_STRING_MAX];
} txm_signing_scope_t;

static uint16_t txm_local_signing_trust_pair(void) {
    return TXM_LOCAL_SIGNING_TRUST_LEVEL | (TXM_LOCAL_SIGNING_TRUST_LEVEL << 8);
}

static int cs_trust_pair_write(uint64_t address, uint16_t expected, uint16_t replacement) {
    uint16_t current = 0;
    int status = kreadbuf_protected(address, &current, sizeof(current));
    if (status != 0)
        return status;
    if (current != expected)
        return EPROTO;
    if (current == replacement)
        return 0;

    status = txm_write_protected(address, &replacement, sizeof(replacement));
    if (status != 0)
        return status;

    uint16_t observed = 0;
    status = kreadbuf_protected(address, &observed, sizeof(observed));
    if (status != 0)
        return status;
    return observed == replacement ? 0 : EIO;
}

static int txm_code_signature_copy_string(uint64_t codeSignature,
                                          txm_signing_scope_kind_t kind,
                                          char value[TXM_CODE_DIRECTORY_STRING_MAX]) {
    uint32_t codeDirectoryBytesOffset = koffsetof(txm_code_signature, code_directory_bytes);
    if (!codeSignature || !codeDirectoryBytesOffset || !value)
        return EINVAL;

    uint64_t codeDirectoryBytes = 0;
    int status = txm_read_pointer(codeSignature + codeDirectoryBytesOffset, &codeDirectoryBytes);
    if (status != 0)
        return status;

    CS_CodeDirectory codeDirectory = {0};
    status = kreadbuf_protected(codeDirectoryBytes, &codeDirectory, sizeof(codeDirectory));
    if (status != 0)
        return status;

    uint32_t magic = __builtin_bswap32(codeDirectory.magic);
    uint32_t length = __builtin_bswap32(codeDirectory.length);
    uint32_t version = __builtin_bswap32(codeDirectory.version);
    if (magic != CSMAGIC_CODEDIRECTORY)
        return ENOEXEC;

    uint32_t stringOffset = 0;
    switch (kind) {
        case TXM_SIGNING_SCOPE_IDENTIFIER:
            stringOffset = __builtin_bswap32(codeDirectory.identOffset);
            break;
        case TXM_SIGNING_SCOPE_TEAM_ID:
            if (version < 0x20200 || length < offsetof(CS_CodeDirectory, teamOffset) + sizeof(codeDirectory.teamOffset))
                return ENOENT;
            stringOffset = __builtin_bswap32(codeDirectory.teamOffset);
            break;
    }

    if (stringOffset == 0)
        return ENOENT;
    if (stringOffset < sizeof(CS_CodeDirectory) || stringOffset >= length)
        return ENOEXEC;

    size_t available = length - stringOffset;
    size_t readSize = available < TXM_CODE_DIRECTORY_STRING_MAX ? available : TXM_CODE_DIRECTORY_STRING_MAX;
    if (codeDirectoryBytes > UINT64_MAX - stringOffset)
        return ENOEXEC;
    uint64_t stringAddress = codeDirectoryBytes + stringOffset;
    if (stringAddress > UINT64_MAX - (readSize - 1))
        return ENOEXEC;
    size_t pageSize = vm_real_kernel_page_size;
    if (!pageSize || (pageSize & (pageSize - 1)) != 0)
        return ENOTSUP;

    // Bound each protected read to 64 bytes and one page to shorten Full-alias
    // streams; stop after the first chunk containing a NUL.
    memset(value, 0, TXM_CODE_DIRECTORY_STRING_MAX);
    for (size_t completed = 0; completed < readSize;) {
        uint64_t currentAddress = stringAddress + completed;
        size_t pageRemaining = pageSize - (currentAddress & (pageSize - 1));
        size_t chunk = readSize - completed;
        if (chunk > 64)
            chunk = 64;
        if (chunk > pageRemaining)
            chunk = pageRemaining;
        status = kreadbuf_protected(currentAddress, value + completed, chunk);
        if (status != 0)
            return status;
        if (memchr(value + completed, '\0', chunk))
            return value[0] == '\0' ? ENAMETOOLONG : 0;
        completed += chunk;
    }
    return ENAMETOOLONG;
}

static int txm_code_signature_copy_scope(uint64_t codeSignature, txm_signing_scope_t *scope) {
    if (!scope)
        return EINVAL;

    // TrollStore Lite assigns one Team ID to every Mach-O in a package. Keep
    // the identifier fallback for legacy ad-hoc CodeDirectories without one.
    *scope = (txm_signing_scope_t){.kind = TXM_SIGNING_SCOPE_TEAM_ID};
    int status = txm_code_signature_copy_string(codeSignature, scope->kind, scope->value);
    if (status != ENOENT)
        return status;

    scope->kind = TXM_SIGNING_SCOPE_IDENTIFIER;
    return txm_code_signature_copy_string(codeSignature, scope->kind, scope->value);
}

static bool txm_code_directory_hash_shape_is_valid(uint8_t hashType, uint8_t hashSize) {
    switch (hashType) {
        case CS_HASHTYPE_SHA160_160:
        case CS_HASHTYPE_SHA256_160:
            return hashSize == 20;
        case CS_HASHTYPE_SHA256_256:
            return hashSize == 32;
        case CS_HASHTYPE_SHA384_384:
            return hashSize == 48;
        default:
            return false;
    }
}

static int txm_code_directory_read_slot(uint64_t codeDirectoryBytes,
                                        uint32_t hashOffset,
                                        uint32_t specialSlotCount,
                                        uint32_t codeSlotCount,
                                        uint8_t hashSize,
                                        int32_t slot,
                                        uint8_t hash[TXM_TRUST_IDENTITY_HASH_MAX]) {
    uint64_t slotOffset = 0;
    if (slot > 0) {
        if ((uint32_t)slot >= codeSlotCount)
            return EINVAL;
        slotOffset = hashOffset + (uint64_t)(uint32_t)slot * hashSize;
    } else if (slot < 0) {
        uint32_t specialSlot = (uint32_t)-slot;
        if (specialSlot == 0 || specialSlot > specialSlotCount)
            return EINVAL;
        slotOffset = hashOffset - (uint64_t)specialSlot * hashSize;
    } else {
        return EINVAL;
    }
    uint64_t address = codeDirectoryBytes + slotOffset;
    if (slot > 0 || !rlx_internal_scattered_read_enabled())
        return kreadbuf_protected(address, hash, hashSize);

    // Scatter only this special slot to disrupt ascending hash loads. The
    // caller still visits slots in order and stops at the first nonzero hash.
    int status = rlx_internal_scattered_slot_kreadbuf(address, hash, hashSize);
    return status == 0 ? 0 : kreadbuf_protected(address, hash, hashSize);
}

static int txm_code_signature_copy_trust_identity(uint64_t codeSignature, txm_trust_identity_t *identity) {
    uint64_t codeDirectoryBytes = 0;
    int status = txm_read_pointer(codeSignature + koffsetof(txm_code_signature, code_directory_bytes),
                                  &codeDirectoryBytes);
    if (status != 0)
        return status;

    CS_CodeDirectory rawCodeDirectory = {0};
    status = kreadbuf_protected(codeDirectoryBytes, &rawCodeDirectory, sizeof(rawCodeDirectory));
    if (status != 0)
        return status;

    uint32_t magic = __builtin_bswap32(rawCodeDirectory.magic);
    uint32_t length = __builtin_bswap32(rawCodeDirectory.length);
    uint32_t hashOffset = __builtin_bswap32(rawCodeDirectory.hashOffset);
    uint32_t specialSlotCount = __builtin_bswap32(rawCodeDirectory.nSpecialSlots);
    uint32_t codeSlotCount = __builtin_bswap32(rawCodeDirectory.nCodeSlots);
    uint8_t hashSize = rawCodeDirectory.hashSize;
    if (magic != CSMAGIC_CODEDIRECTORY || length < sizeof(CS_CodeDirectory)
        || !txm_code_directory_hash_shape_is_valid(rawCodeDirectory.hashType, hashSize) || hashOffset > length
        || specialSlotCount > hashOffset / hashSize || codeSlotCount == 0
        || codeSlotCount > (length - hashOffset) / hashSize) {
        return ENOEXEC;
    }

    *identity = (txm_trust_identity_t){
        .version = TXM_TRUST_IDENTITY_VERSION,
        .hash_type = rawCodeDirectory.hashType,
        .hash_size = hashSize,
        .code_limit = rawCodeDirectory.codeLimit,
        .code_slot_count = rawCodeDirectory.nCodeSlots,
    };
    if (codeSlotCount > 1) {
        identity->anchor_count = 1;
        identity->anchor_slots[0] = (int32_t)__builtin_bswap32(1);
        status = txm_code_directory_read_slot(codeDirectoryBytes,
                                              hashOffset,
                                              specialSlotCount,
                                              codeSlotCount,
                                              hashSize,
                                              1,
                                              identity->anchor_hashes[0]);
        if (status != 0)
            return status;
        if (codeSlotCount > 2) {
            int32_t lastSlot = (int32_t)codeSlotCount - 1;
            identity->anchor_count = 2;
            identity->anchor_slots[1] = (int32_t)__builtin_bswap32((uint32_t)lastSlot);
            status = txm_code_directory_read_slot(codeDirectoryBytes,
                                                  hashOffset,
                                                  specialSlotCount,
                                                  codeSlotCount,
                                                  hashSize,
                                                  lastSlot,
                                                  identity->anchor_hashes[1]);
            if (status != 0)
                return status;
        }
        return 0;
    }

    for (uint32_t specialSlot = 1; specialSlot <= specialSlotCount; specialSlot++) {
        uint8_t hash[TXM_TRUST_IDENTITY_HASH_MAX] = {0};
        status = txm_code_directory_read_slot(codeDirectoryBytes,
                                              hashOffset,
                                              specialSlotCount,
                                              codeSlotCount,
                                              hashSize,
                                              -(int32_t)specialSlot,
                                              hash);
        if (status != 0)
            return status;
        bool nonzero = false;
        for (uint8_t index = 0; index < hashSize; index++) {
            nonzero |= hash[index] != 0;
        }
        if (nonzero) {
            identity->anchor_count = 1;
            identity->anchor_slots[0] = (int32_t)__builtin_bswap32((uint32_t)-(int32_t)specialSlot);
            memcpy(identity->anchor_hashes[0], hash, hashSize);
            return 0;
        }
    }
    return ENOENT;
}

static bool txm_trust_identity_is_preserved(const txm_trust_identity_t *identity,
                                            const txm_trust_identity_t *preservedIdentities,
                                            size_t preservedIdentityCount) {
    for (size_t index = 0; index < preservedIdentityCount; index++) {
        if (memcmp(identity, &preservedIdentities[index], sizeof(*identity)) == 0)
            return true;
    }
    return false;
}

static int txm_code_signature_set_local_signing_trust(uint64_t codeSignature,
                                                      uint64_t mainCodeSignature,
                                                      const txm_signing_scope_t *mainScope,
                                                      const txm_trust_identity_t *preservedIdentities,
                                                      size_t preservedIdentityCount) {
    char value[TXM_CODE_DIRECTORY_STRING_MAX];
    int status = txm_code_signature_copy_string(codeSignature, mainScope->kind, value);
    if (status == ENOENT)
        return 0;
    if (status != 0)
        return status;
    if (strcmp(value, mainScope->value) != 0)
        return 0;

    uint64_t trustPairAddress = codeSignature + koffsetof(txm_code_signature, fork_trust_pair);
    uint16_t currentPair = 0;
    status = kreadbuf_protected(trustPairAddress, &currentPair, sizeof(currentPair));
    if (status != 0)
        return status;

    uint16_t targetPair = txm_local_signing_trust_pair();
    if (currentPair == targetPair)
        return 0;
    uint8_t currentTrust = currentPair & 0xff;
    uint8_t forkTrust = currentPair >> 8;
    if (currentTrust != forkTrust)
        return EBUSY;
    if (currentTrust <= TXM_LOCAL_SIGNING_TRUST_LEVEL)
        return 0;

    if (codeSignature != mainCodeSignature && preservedIdentityCount > 0) {
        txm_trust_identity_t identity;
        if (txm_code_signature_copy_trust_identity(codeSignature, &identity) == 0
            && txm_trust_identity_is_preserved(&identity, preservedIdentities, preservedIdentityCount)) {
            return 0;
        }
    }
    return cs_trust_pair_write(trustPairAddress, currentPair, targetPair);
}

static int txm_region_tree_set_local_signing_trust(uint64_t region,
                                                   unsigned depth,
                                                   uint64_t mainCodeSignature,
                                                   const txm_signing_scope_t *mainScope,
                                                   const txm_trust_identity_t *preservedIdentities,
                                                   size_t preservedIdentityCount) {
    if (!region)
        return 0;
    if (depth >= 64)
        return ELOOP;

    uint64_t left = 0;
    int status = txm_read_optional_pointer(region + koffsetof(txm_region, left), &left);
    if (status != 0)
        return status;
    status = txm_region_tree_set_local_signing_trust(left,
                                                     depth + 1,
                                                     mainCodeSignature,
                                                     mainScope,
                                                     preservedIdentities,
                                                     preservedIdentityCount);
    if (status != 0)
        return status;

    uint64_t codeSignature = 0;
    status = txm_read_optional_pointer(region + koffsetof(txm_region, code_signature), &codeSignature);
    if (status != 0)
        return status;
    if (codeSignature) {
        status = txm_code_signature_set_local_signing_trust(codeSignature,
                                                            mainCodeSignature,
                                                            mainScope,
                                                            preservedIdentities,
                                                            preservedIdentityCount);
        if (status != 0)
            return status;
    }

    uint64_t right = 0;
    status = txm_read_optional_pointer(region + koffsetof(txm_region, right), &right);
    if (status != 0)
        return status;
    return txm_region_tree_set_local_signing_trust(right,
                                                   depth + 1,
                                                   mainCodeSignature,
                                                   mainScope,
                                                   preservedIdentities,
                                                   preservedIdentityCount);
}

int proc_set_txm_local_signing_trust(uint64_t proc,
                                     const txm_trust_identity_t *preservedIdentities,
                                     size_t preservedIdentityCount) {
    if (!system_info_uses_sptm())
        return 0;
    if (!proc)
        return ESRCH;

    uint32_t txmAddressSpaceOffset = koffsetof(pmap, txm_addr_space);
    uint32_t regionTreeRootOffset = koffsetof(txm_address_space, region_tree_root);
    uint32_t mainRegionOffset = koffsetof(txm_address_space, main_region);
    uint32_t codeSignatureOffset = koffsetof(txm_region, code_signature);
    uint32_t leftOffset = koffsetof(txm_region, left);
    uint32_t rightOffset = koffsetof(txm_region, right);
    uint32_t codeDirectoryBytesOffset = koffsetof(txm_code_signature, code_directory_bytes);
    uint32_t trustPairOffset = koffsetof(txm_code_signature, fork_trust_pair);
    if (!txmAddressSpaceOffset || !regionTreeRootOffset || !mainRegionOffset || !codeSignatureOffset || !leftOffset
        || !rightOffset || !codeDirectoryBytesOffset || !trustPairOffset) {
        return ENOTSUP;
    }

    uint64_t task = proc_task(proc);
    if (!task)
        return EFAULT;
    uint64_t map = kread_ptr(task + koffsetof(task, map));
    if (!map)
        return EFAULT;
    uint64_t pmap = kread_ptr(map + koffsetof(vm_map, pmap));
    if (!pmap)
        return EFAULT;

    uint64_t txmAddressSpace = 0;
    int status = txm_read_pointer(pmap + txmAddressSpaceOffset, &txmAddressSpace);
    if (status != 0)
        return status;

    uint64_t mainRegion = 0;
    status = txm_read_pointer(txmAddressSpace + mainRegionOffset, &mainRegion);
    if (status != 0)
        return status;

    uint64_t mainCodeSignature = 0;
    status = txm_read_pointer(mainRegion + codeSignatureOffset, &mainCodeSignature);
    if (status != 0)
        return status;

    txm_signing_scope_t mainScope = {0};
    status = txm_code_signature_copy_scope(mainCodeSignature, &mainScope);
    if (status != 0)
        return status;

    uint64_t regionRoot = 0;
    status = txm_read_pointer(txmAddressSpace + regionTreeRootOffset, &regionRoot);
    if (status != 0)
        return status;

    return txm_region_tree_set_local_signing_trust(regionRoot,
                                                   0,
                                                   mainCodeSignature,
                                                   &mainScope,
                                                   preservedIdentities,
                                                   preservedIdentityCount);
}

int cs_process_main_trust(uint64_t proc, uint64_t *trustPairAddressOut, uint8_t *pmapTrustOut) {
    if (!trustPairAddressOut)
        return EINVAL;
    *trustPairAddressOut = 0;
    if (pmapTrustOut)
        *pmapTrustOut = 0;
    if (!system_info_uses_sptm())
        return ENOTSUP;
    if (!proc)
        return ESRCH;

    uint32_t txmAddressSpaceOffset = koffsetof(pmap, txm_addr_space);
    uint32_t pmapTrustOffset = koffsetof(pmap, txm_trust_level);
    uint32_t allowsInvalidCodeOffset = koffsetof(txm_address_space, allows_invalid_code);
    uint32_t mainRegionOffset = koffsetof(txm_address_space, main_region);
    uint32_t codeSignatureOffset = koffsetof(txm_region, code_signature);
    uint32_t trustPairOffset = koffsetof(txm_code_signature, fork_trust_pair);
    if (!txmAddressSpaceOffset || !pmapTrustOffset || !allowsInvalidCodeOffset || !mainRegionOffset
        || !codeSignatureOffset || !trustPairOffset) {
        return ENOTSUP;
    }

    uint64_t task = proc_task(proc);
    if (!task)
        return EFAULT;
    uint64_t map = kread_ptr(task + koffsetof(task, map));
    if (!map)
        return EFAULT;
    uint64_t pmap = kread_ptr(map + koffsetof(vm_map, pmap));
    if (!pmap)
        return EFAULT;

    uint8_t pmapTrust = 0;
    int status = kreadbuf(pmap + pmapTrustOffset, &pmapTrust, sizeof(pmapTrust));
    if (status != 0)
        return status;

    uint64_t txmAddressSpace = 0;
    status = txm_read_pointer(pmap + txmAddressSpaceOffset, &txmAddressSpace);
    if (status != 0)
        return status;

    uint8_t allowsInvalidCode = 0;
    status = kreadbuf_protected(txmAddressSpace + allowsInvalidCodeOffset,
                                &allowsInvalidCode,
                                sizeof(allowsInvalidCode));
    if (status != 0)
        return status;
    if (allowsInvalidCode > 1)
        return EFAULT;

    uint64_t mainRegion = 0;
    status = txm_read_pointer(txmAddressSpace + mainRegionOffset, &mainRegion);
    if (status != 0)
        return status;

    uint64_t codeSignature = 0;
    status = txm_read_pointer(mainRegion + codeSignatureOffset, &codeSignature);
    if (status != 0)
        return status;

    *trustPairAddressOut = codeSignature + trustPairOffset;
    if (pmapTrustOut)
        *pmapTrustOut = pmapTrust;
    return 0;
}

int cs_vnode_trust_pair_address(uint64_t vnode, int64_t baseOffset, uint64_t *trustPairAddressOut) {
    if (!trustPairAddressOut)
        return EINVAL;
    *trustPairAddressOut = 0;
    if (!system_info_uses_sptm())
        return ENOTSUP;
    if (!vnode || baseOffset < 0)
        return EINVAL;

    uint32_t ubcInfoOffset = koffsetof(vnode, ubc_info);
    uint32_t csBlobsOffset = koffsetof(ubc_info, cs_blobs);
    uint32_t baseOffsetOffset = koffsetof(cs_blob, base_offset);
    uint32_t csmObjectOffset = koffsetof(cs_blob, csm_obj);
    uint32_t trustPairOffset = koffsetof(txm_code_signature, fork_trust_pair);
    if (!ubcInfoOffset || !csBlobsOffset || !baseOffsetOffset || !csmObjectOffset || !trustPairOffset)
        return ENOTSUP;

    uint64_t ubcInfo = 0;
    int status = txm_read_pointer(vnode + ubcInfoOffset, &ubcInfo);
    if (status != 0)
        return status;

    uint64_t blob = 0;
    status = txm_read_pointer(ubcInfo + csBlobsOffset, &blob);
    if (status != 0)
        return status;

    for (unsigned int index = 0; blob && index < 32; index++) {
        int64_t observedBaseOffset = -1;
        status = kreadbuf_protected(blob + baseOffsetOffset, &observedBaseOffset, sizeof(observedBaseOffset));
        if (status != 0)
            return status;

        if (observedBaseOffset == baseOffset) {
            uint64_t codeSignature = 0;
            status = txm_read_pointer(blob + csmObjectOffset, &codeSignature);
            if (status != 0)
                return status;

            txm_signing_scope_t scope = {0};
            status = txm_code_signature_copy_scope(codeSignature, &scope);
            if (status != 0)
                return status;
            *trustPairAddressOut = codeSignature + trustPairOffset;
            return 0;
        }

        uint64_t next = 0;
        status = txm_read_optional_pointer(blob + koffsetof(cs_blob, next), &next);
        if (status != 0)
            return status;
        blob = next;
    }
    return blob ? ELOOP : ENOENT;
}

int cs_trust_prepare(uint64_t trustPairAddress, struct cs_trust_state *state) {
    if (!state)
        return EINVAL;
    *state = (struct cs_trust_state){0};
    if (!system_info_uses_sptm())
        return 0;
    if (!trustPairAddress)
        return EINVAL;

    uint16_t currentTrustPair = 0;
    int status = kreadbuf_protected(trustPairAddress, &currentTrustPair, sizeof(currentTrustPair));
    if (status != 0)
        return status;
    if (currentTrustPair == 0)
        return EACCES;

    state->trust_pair_address = trustPairAddress;
    state->original_trust_pair = currentTrustPair;
    status = cs_trust_pair_write(trustPairAddress, currentTrustPair, txm_local_signing_trust_pair());
    if (status != 0) {
        *state = (struct cs_trust_state){0};
    }
    return status;
}

int cs_trust_restore(const struct cs_trust_state *state) {
    if (!system_info_uses_sptm())
        return 0;
    if (!state || !state->trust_pair_address || state->original_trust_pair == 0) {
        return EINVAL;
    }
    return cs_trust_pair_write(state->trust_pair_address, txm_local_signing_trust_pair(), state->original_trust_pair);
}

int cs_fork_trust_prepare(uint64_t proc, struct cs_trust_state *state) {
    if (!state)
        return EINVAL;
    *state = (struct cs_trust_state){0};
    if (!system_info_uses_sptm())
        return 0;

    uint64_t trustPairAddress = 0;
    uint8_t pmapTrust = 0;
    int status = cs_process_main_trust(proc, &trustPairAddress, &pmapTrust);
    if (status != 0)
        return status;
    if (pmapTrust == 0)
        return EACCES;
    return cs_trust_prepare(trustPairAddress, state);
}
#endif

#ifndef __arm64e__
int proc_set_txm_local_signing_trust(uint64_t proc,
                                     const txm_trust_identity_t *preservedIdentities,
                                     size_t preservedIdentityCount) {
    (void)proc;
    (void)preservedIdentities;
    (void)preservedIdentityCount;
    return 0;
}

int cs_process_main_trust(uint64_t proc, uint64_t *trustPairAddressOut, uint8_t *pmapTrustOut) {
    (void)proc;
    if (trustPairAddressOut)
        *trustPairAddressOut = 0;
    if (pmapTrustOut)
        *pmapTrustOut = 0;
    return trustPairAddressOut ? ENOTSUP : EINVAL;
}

int cs_vnode_trust_pair_address(uint64_t vnode, int64_t baseOffset, uint64_t *trustPairAddressOut) {
    (void)vnode;
    (void)baseOffset;
    if (trustPairAddressOut)
        *trustPairAddressOut = 0;
    return trustPairAddressOut ? ENOTSUP : EINVAL;
}

int cs_trust_prepare(uint64_t trustPairAddress, struct cs_trust_state *state) {
    (void)trustPairAddress;
    if (state)
        *state = (struct cs_trust_state){0};
    return state ? 0 : EINVAL;
}

int cs_trust_restore(const struct cs_trust_state *state) {
    (void)state;
    return 0;
}

int cs_fork_trust_prepare(uint64_t proc, struct cs_trust_state *state) {
    (void)proc;
    if (state)
        *state = (struct cs_trust_state){0};
    return state ? 0 : EINVAL;
}
#endif

int cs_allow_invalid(uint64_t proc, bool emulateFully) {
    if (!proc)
        return ESRCH;
    uint64_t task = proc_task(proc);
    if (!task)
        return EFAULT;
    uint64_t vm_map = kread_ptr(task + koffsetof(task, map));
    if (!vm_map)
        return EFAULT;
    uint64_t pmap = kread_ptr(vm_map + koffsetof(vm_map, pmap));
    if (!pmap)
        return EFAULT;

    // For non-pmap_cs (arm64) devices, this should always be emulated.
#ifdef __arm64e__
    if (emulateFully) {
#endif
        // XNU
        int status = proc_csflags_clear(proc, CS_KILL | CS_HARD);
        if (status != 0)
            return status;
        status = proc_csflags_set(proc, CS_DEBUGGED);
        if (status != 0)
            return status;

        status = task_set_memory_ownership_transfer(task, true);
        if (status != 0)
            return status;
        uint32_t flags = 0;
        status = kreadbuf(vm_map + koffsetof(vm_map, flags), &flags, sizeof(flags));
        if (status != 0)
            return status;
        flags &= ~(1U << koffsetof(vm_map, flags_switch_protect));
        flags |= 1U << koffsetof(vm_map, flags_cs_debugged);
        status = kwritebuf(vm_map + koffsetof(vm_map, flags), &flags, sizeof(flags));
        if (status != 0)
            return status;
#ifdef __arm64e__
    }
    // For pmap_cs (arm64e) devices, this is enough to get unsigned code to run
    return pmap_cs_allow_invalid(pmap);
#endif
    return 0;
}
