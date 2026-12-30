#include "process_custom_trust.h"

#include <bsm/audit.h>
#include <errno.h>
#include <mach/task_info.h>
#include <stdlib.h>
#include <string.h>
#include <xpc/xpc.h>
#include <xpc_private.h>

#include <libjailbreak/codesign.h>
#include <libjailbreak/info.h>
#include <libjailbreak/kernel.h>
#include <libjailbreak/log.h>
#include <libjailbreak/primitives.h>
#include <libjailbreak/util.h>

static int hex_nibble(char value) {
    if (value >= '0' && value <= '9')
        return value - '0';
    if (value >= 'a' && value <= 'f')
        return value - 'a' + 10;
    if (value >= 'A' && value <= 'F')
        return value - 'A' + 10;
    return -1;
}

static txm_trust_identity_t *copy_preserved_txm_trust_identities(audit_token_t *processToken,
                                                                 size_t *identityCountOut) {
    *identityCountOut = 0;
    xpc_object_t entitlement = xpc_copy_entitlement_for_token("jb.pmap_cs.preserve_trust", processToken);
    if (!entitlement)
        return NULL;
    if (xpc_get_type(entitlement) != XPC_TYPE_ARRAY) {
        xpc_release(entitlement);
        return NULL;
    }

    size_t capacity = xpc_array_get_count(entitlement);
    txm_trust_identity_t *identities = capacity ? calloc(capacity, sizeof(*identities)) : NULL;
    if (capacity && !identities) {
        xpc_release(entitlement);
        return NULL;
    }

    size_t identityCount = 0;
    for (size_t index = 0; index < capacity; index++) {
        xpc_object_t value = xpc_array_get_value(entitlement, index);
        if (xpc_get_type(value) != XPC_TYPE_STRING)
            continue;
        const char *encoded = xpc_string_get_string_ptr(value);
        if (strlen(encoded) != sizeof(*identities) * 2)
            continue;

        txm_trust_identity_t decoded = {0};
        uint8_t *decodedBytes = (uint8_t *)&decoded;
        bool valid = true;
        for (size_t byteIndex = 0; byteIndex < sizeof(decoded); byteIndex++) {
            int high = hex_nibble(encoded[byteIndex * 2]);
            int low = hex_nibble(encoded[byteIndex * 2 + 1]);
            if (high < 0 || low < 0) {
                valid = false;
                break;
            }
            decodedBytes[byteIndex] = (uint8_t)((high << 4) | low);
        }
        if (!valid)
            continue;

        const txm_trust_identity_t *identity = &decoded;
        if (identity->version != TXM_TRUST_IDENTITY_VERSION || identity->hash_size == 0
            || identity->hash_size > TXM_TRUST_IDENTITY_HASH_MAX || identity->anchor_count == 0
            || identity->anchor_count > 2) {
            continue;
        }
        memcpy(&identities[identityCount++], identity, sizeof(*identity));
    }
    xpc_release(entitlement);
    *identityCountOut = identityCount;
    return identities;
}

static bool copy_process_custom_trust(audit_token_t *processToken, uint32_t *customTrustOut) {
    xpc_object_t entitlement = xpc_copy_entitlement_for_token("jb.pmap_cs.custom_trust", processToken);
    if (!entitlement)
        return false;

    bool found = xpc_get_type(entitlement) == XPC_TYPE_STRING;
    if (found) {
        *customTrustOut = pmap_cs_trust_string_to_int(xpc_string_get_string_ptr(entitlement));
    }
    xpc_release(entitlement);
    return found;
}

static int reconcile_sptm_custom_trust(audit_token_t *processToken, uint64_t proc, uint32_t customTrust) {
    if (!system_info_uses_sptm() || customTrust != pmap_cs_trust_string_to_int("PMAP_CS_APP_STORE")) {
        return 0;
    }

    size_t preservedIdentityCount = 0;
    txm_trust_identity_t *preservedIdentities = copy_preserved_txm_trust_identities(processToken,
                                                                                    &preservedIdentityCount);
    int status = proc_set_txm_local_signing_trust(proc, preservedIdentities, preservedIdentityCount);
    free(preservedIdentities);
    return status;
}

#ifdef __arm64e__
static int apply_process_custom_trust(audit_token_t *processToken, uint64_t proc) {
    uint32_t customTrust = 0;
    if (!copy_process_custom_trust(processToken, &customTrust))
        return 0;

    int status = 0;
    uint32_t appStoreTrust = pmap_cs_trust_string_to_int("PMAP_CS_APP_STORE");
    if (customTrust >= 2) {
        if (system_info_uses_sptm()) {
            status = reconcile_sptm_custom_trust(processToken, proc, customTrust);
        } else if (koffsetof(pmap_cs_code_directory, signing_identifier)
                   && koffsetof(pmap_cs_code_directory, team_identifier)
                   && koffsetof(pmap_cs_region, pmap_cs_region_right)) {
            proc_set_pmap_cs_custom_trust(proc, customTrust);
        } else {
            uint64_t mainCodeDir = proc_find_main_binary_code_dir(proc);
            if (mainCodeDir) {
                status = kwrite32(mainCodeDir + koffsetof(pmap_cs_code_directory, trust), customTrust);
            }
        }
    }

    if (customTrust <= appStoreTrust) {
        if (kconstant(TFRO_PLATFORM) && koffsetof(proc_ro, t_flags_ro)) {
            proc_csflags_clear(proc, CS_PLATFORM_BINARY);

            uint64_t proc_ro = kread_ptr(proc + koffsetof(proc, proc_ro));
            uint32_t t_flags = kread32(proc_ro + koffsetof(proc_ro, t_flags_ro));
            t_flags &= ~kconstant(TFRO_PLATFORM);
            kwrite32(proc_ro + koffsetof(proc_ro, t_flags_ro), t_flags);
        }
        if (koffsetof(task, security_config)) {
            uint64_t task = proc_task(proc);
            uint64_t securityConfig = task + koffsetof(task, security_config);
            kwrite8(securityConfig, kread8(securityConfig) & ~(0b111 << 3));
        }
    }
    return status;
}
#endif

int process_custom_trust_apply(audit_token_t *processToken) {
    if (!processToken)
        return EINVAL;

    pid_t pid = audit_token_to_pid(*processToken);
    uint64_t proc = proc_find(pid);
    if (!proc)
        return ESRCH;

    int status = 0;
#ifdef __arm64e__
    status = apply_process_custom_trust(processToken, proc);
#endif
    proc_rele(proc);
    return status;
}

int process_custom_trust_apply_to_pid(pid_t pid) {
    if (pid <= 0)
        return EINVAL;

    mach_port_t task = MACH_PORT_NULL;
    kern_return_t result = task_name_for_pid(mach_task_self(), pid, &task);
    if (result != KERN_SUCCESS) {
        JBLogError("process custom trust failed phase=task-port pid=%d status=%d", pid, result);
        return (int)result;
    }

    audit_token_t processToken = {0};
    mach_msg_type_number_t tokenCount = TASK_AUDIT_TOKEN_COUNT;
    result = task_info(task, TASK_AUDIT_TOKEN, (task_info_t)&processToken, &tokenCount);
    mach_port_deallocate(mach_task_self(), task);
    if (result != KERN_SUCCESS) {
        JBLogError("process custom trust failed phase=audit-token pid=%d status=%d", pid, result);
        return (int)result;
    }

    return process_custom_trust_apply(&processToken);
}

int process_custom_trust_reconcile_sptm(audit_token_t *processToken) {
    uint32_t customTrust = 0;
    if (!copy_process_custom_trust(processToken, &customTrust))
        return 0;

    pid_t pid = audit_token_to_pid(*processToken);
    uint64_t proc = proc_find(pid);
    if (!proc)
        return ESRCH;

    int status = reconcile_sptm_custom_trust(processToken, proc, customTrust);
    proc_rele(proc);
    if (status != 0) {
        JBLogError("process trust reconcile failed phase=txm-custom-trust pid=%d status=%d", pid, status);
    }
    return status;
}
