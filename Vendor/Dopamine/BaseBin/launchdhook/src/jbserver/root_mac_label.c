#include "root_mac_label.h"
#include "root_credential_helper.h"
#include "root_ucred_escrow.h"

#include <libjailbreak/info.h>
#include <libjailbreak/kernel.h>
#include <libjailbreak/log.h>
#include <libjailbreak/primitives.h>
#include <libjailbreak/roothider.h>
#include <libjailbreak/util.h>

#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#define ROOT_MAC_LABEL_SLOT_COUNT 3
#define ROOT_MAC_SANDBOX_SLOT 1
#define ROOT_MAC_AUDIT_SESSION_SIZE (sizeof(uint64_t) + (2 * sizeof(uint32_t)))

extern int audit_token_to_pidversion(audit_token_t token);

struct root_mac_credential_snapshot {
    uint64_t ucred;
    uint64_t label;
    uint64_t slots[ROOT_MAC_LABEL_SLOT_COUNT];
    uid_t euid;
    uid_t ruid;
    uid_t svuid;
    size_t posixSize;
    uint8_t *posix;
    uint8_t audit[ROOT_MAC_AUDIT_SESSION_SIZE];
};

struct root_mac_transaction {
    pid_t callerPid;
    int callerPidVersion;
    uint64_t originalUcred;
    uint64_t originalLabel;
    struct root_mac_credential_snapshot derived;
    struct root_mac_transaction *next;
};

static pthread_mutex_t gRootMacLock = PTHREAD_MUTEX_INITIALIZER;
static struct root_mac_transaction *gRootMacTransactions;

static bool root_mac_pointer_equal(uint64_t left, uint64_t right) {
    return UNSIGN_PTR(left) == UNSIGN_PTR(right);
}

static int root_mac_read(uint64_t address, void *buffer, size_t size) {
    return gSystemInfo.kernelStruct.proc_ro.exists ? kreadbuf_protected(address, buffer, size)
                                                   : kreadbuf(address, buffer, size);
}

static void root_mac_snapshot_dispose(struct root_mac_credential_snapshot *snapshot) {
    if (!snapshot)
        return;
    free(snapshot->posix);
    memset(snapshot, 0, sizeof(*snapshot));
}

static int root_mac_snapshot(uint64_t proc, struct root_mac_credential_snapshot *snapshotOut) {
    if (!proc || !snapshotOut)
        return EINVAL;
    *snapshotOut = (struct root_mac_credential_snapshot){0};

    const size_t uidOffset = koffsetof(ucred, uid);
    const size_t ruidOffset = koffsetof(ucred, ruid);
    const size_t svuidOffset = koffsetof(ucred, svuid);
    const size_t labelOffset = koffsetof(ucred, label);
    const size_t auditOffset = koffsetof(ucred, audit_session);
    if (labelOffset < uidOffset + sizeof(uid_t) || ruidOffset < uidOffset || ruidOffset + sizeof(uid_t) > labelOffset
        || svuidOffset < uidOffset || svuidOffset + sizeof(uid_t) > labelOffset
        || auditOffset < labelOffset + sizeof(uint64_t)) {
        return EPROTO;
    }

    struct root_mac_credential_snapshot snapshot = {
        .ucred = proc_ucred(proc),
        .posixSize = labelOffset - uidOffset,
    };
    if (!snapshot.ucred)
        return ESRCH;
    snapshot.posix = malloc(snapshot.posixSize);
    if (!snapshot.posix)
        return ENOMEM;

    int status = root_mac_read(snapshot.ucred + uidOffset, snapshot.posix, snapshot.posixSize);
    uint64_t rawLabel = 0;
    if (status == 0)
        status = root_mac_read(snapshot.ucred + labelOffset, &rawLabel, sizeof(rawLabel));
    snapshot.label = UNSIGN_PTR(rawLabel);
    if (status == 0 && !snapshot.label)
        status = EFAULT;

    for (int slot = 0; status == 0 && slot < ROOT_MAC_LABEL_SLOT_COUNT; slot++) {
        errno = 0;
        snapshot.slots[slot] = mac_label_get(snapshot.label, slot);
        if (errno != 0)
            status = errno;
    }
    if (status == 0) {
        status = root_mac_read(snapshot.ucred + auditOffset, snapshot.audit, sizeof(snapshot.audit));
    }
    if (status == 0 && !root_mac_pointer_equal(proc_ucred(proc), snapshot.ucred))
        status = EAGAIN;
    if (status != 0) {
        root_mac_snapshot_dispose(&snapshot);
        return status;
    }

    memcpy(&snapshot.euid, snapshot.posix, sizeof(snapshot.euid));
    memcpy(&snapshot.ruid, snapshot.posix + (ruidOffset - uidOffset), sizeof(snapshot.ruid));
    memcpy(&snapshot.svuid, snapshot.posix + (svuidOffset - uidOffset), sizeof(snapshot.svuid));

    *snapshotOut = snapshot;
    return 0;
}

static bool root_mac_bytes_equal(const void *left, size_t leftSize, const void *right, size_t rightSize) {
    return leftSize == rightSize && memcmp(left, right, leftSize) == 0;
}

static bool root_mac_snapshot_equal(const struct root_mac_credential_snapshot *left,
                                    const struct root_mac_credential_snapshot *right) {
    return left && right && root_mac_pointer_equal(left->ucred, right->ucred)
        && root_mac_pointer_equal(left->label, right->label)
        && root_mac_bytes_equal(left->posix, left->posixSize, right->posix, right->posixSize)
        && memcmp(left->audit, right->audit, sizeof(left->audit)) == 0
        && memcmp(left->slots, right->slots, sizeof(left->slots)) == 0;
}

static bool root_mac_snapshot_matches_derived(const struct root_mac_credential_snapshot *baseline,
                                              const struct root_mac_credential_snapshot *temporary,
                                              const struct root_mac_credential_snapshot *derived) {
    return baseline && temporary && derived && !root_mac_pointer_equal(baseline->ucred, derived->ucred)
        && !root_mac_pointer_equal(temporary->ucred, derived->ucred)
        && !root_mac_pointer_equal(baseline->label, derived->label)
        && !root_mac_pointer_equal(temporary->label, derived->label)
        && root_mac_bytes_equal(baseline->posix, baseline->posixSize, derived->posix, derived->posixSize)
        && memcmp(baseline->audit, derived->audit, sizeof(baseline->audit)) == 0
        && baseline->slots[0] == derived->slots[0] && derived->slots[ROOT_MAC_SANDBOX_SLOT] == UINT64_MAX
        && baseline->slots[2] == derived->slots[2];
}

static int root_mac_set_raw(uint64_t label, uint64_t slot, uint64_t value) {
    errno = 0;
    mac_label_set(label, (int)slot, value);
    int status = errno;
    errno = 0;
    uint64_t observed = mac_label_get(label, (int)slot);
    if (status == 0 && errno != 0)
        status = errno;
    if (status == 0 && observed != value)
        status = EIO;
    return status;
}

static int root_mac_set_current_raw(pid_t callerPid,
                                    int callerPidVersion,
                                    uint64_t slot,
                                    uint64_t newLabel,
                                    uint64_t *originalLabelOut) {
    uint64_t proc = proc_find(callerPid);
    if (!proc || proc_get_pidversion(callerPid) != callerPidVersion) {
        if (proc)
            proc_rele(proc);
        return ESRCH;
    }

    uint64_t ucred = proc_ucred(proc);
    uint64_t rawLabel = 0;
    int status = ucred ? root_mac_read(ucred + koffsetof(ucred, label), &rawLabel, sizeof(rawLabel)) : ESRCH;
    uint64_t label = UNSIGN_PTR(rawLabel);
    if (status != 0 || !label) {
        proc_rele(proc);
        return status != 0 ? status : EFAULT;
    }

    errno = 0;
    uint64_t originalLabel = mac_label_get(label, (int)slot);
    status = errno;
    if (status == 0)
        *originalLabelOut = originalLabel;
    if (status == 0 && originalLabel != newLabel)
        status = root_mac_set_raw(label, slot, newLabel);
    proc_rele(proc);
    return status;
}

static int root_mac_copy_credential(uint64_t sourceProc, pid_t targetPid, uint64_t expectedSourceUcred) {
    if (!sourceProc || !expectedSourceUcred)
        return EINVAL;
    uint64_t targetProc = proc_find(targetPid);
    if (!targetProc)
        return ESRCH;
    int status = root_mac_pointer_equal(proc_ucred(sourceProc), expectedSourceUcred)
        ? proc_copy_ucred(sourceProc, targetProc)
        : ESRCH;
    if (status == 0 && !root_mac_pointer_equal(proc_ucred(targetProc), expectedSourceUcred))
        status = EIO;
    proc_rele(targetProc);
    return status;
}

static int root_mac_stop_helper(struct root_credential_helper *helper) {
    return helper->pid > 0 ? root_credential_helper_exit(helper) : 0;
}

static int root_mac_derive_unsandboxed(pid_t callerPid,
                                       int callerPidVersion,
                                       uint64_t callerProc,
                                       const struct root_mac_credential_snapshot *original,
                                       struct root_credential_helper *deriveOut,
                                       struct root_mac_credential_snapshot *derivedOut,
                                       bool *cleanupSafeOut) {
    struct root_credential_helper derive = ROOT_CREDENTIAL_HELPER_INITIALIZER;
    struct root_credential_helper keeper = ROOT_CREDENTIAL_HELPER_INITIALIZER;
    struct root_mac_credential_snapshot baseline = {0};
    struct root_mac_credential_snapshot temporary = {0};
    struct root_mac_credential_snapshot keeperBefore = {0};
    struct root_mac_credential_snapshot derived = {0};
    struct root_mac_credential_snapshot derivedRestored = {0};
    struct root_mac_credential_snapshot keeperRestored = {0};
    bool rawApplied = false;
    bool rawRestored = false;
    uint64_t rawLabel = 0;
    uint64_t originalSlot = 0;
    int status = root_credential_helper_spawn(callerPid, &derive);
    if (status != 0)
        goto out;
    status = root_credential_helper_spawn(callerPid, &keeper);
    if (status != 0)
        goto out;

    if (proc_get_pidversion(callerPid) != callerPidVersion) {
        status = ESRCH;
        goto out;
    }
    status = root_credential_helper_set_ruid(&derive, original->ruid);
    if (status == 0)
        status = root_mac_copy_credential(callerProc, derive.pid, original->ucred);
    if (status == 0)
        status = root_credential_helper_set_euid(&derive, 0);
    uint64_t deriveProc = status == 0 ? proc_find(derive.pid) : 0;
    if (status == 0)
        status = deriveProc ? root_mac_snapshot(deriveProc, &baseline) : ESRCH;
    if (deriveProc)
        proc_rele(deriveProc);
    if (status == 0 && (baseline.euid != 0 || !root_mac_snapshot_equal(original, &baseline)))
        status = EPROTO;
    if (status != 0)
        goto out;

    uid_t scratchEuid = baseline.ruid != baseline.euid ? baseline.ruid
                                                       : (baseline.svuid != baseline.euid ? baseline.svuid : 1);
    status = root_credential_helper_set_euid(&derive, scratchEuid);
    deriveProc = status == 0 ? proc_find(derive.pid) : 0;
    if (status == 0)
        status = deriveProc ? root_mac_snapshot(deriveProc, &temporary) : ESRCH;
    if (deriveProc)
        proc_rele(deriveProc);
    if (status == 0
        && (root_mac_pointer_equal(temporary.ucred, baseline.ucred) || temporary.euid != scratchEuid
            || root_mac_pointer_equal(temporary.label, baseline.label)
            || memcmp(temporary.audit, baseline.audit, sizeof(temporary.audit)) != 0
            || memcmp(temporary.slots, baseline.slots, sizeof(temporary.slots)) != 0)) {
        status = EPROTO;
    }
    if (status != 0)
        goto out;

    status = root_credential_helper_set_ruid(&keeper, temporary.ruid);
    deriveProc = status == 0 ? proc_find(derive.pid) : 0;
    if (status == 0)
        status = deriveProc ? root_mac_copy_credential(deriveProc, keeper.pid, temporary.ucred) : ESRCH;
    if (deriveProc)
        proc_rele(deriveProc);
    uint64_t keeperProc = status == 0 ? proc_find(keeper.pid) : 0;
    if (status == 0)
        status = keeperProc ? root_mac_snapshot(keeperProc, &keeperBefore) : ESRCH;
    if (keeperProc)
        proc_rele(keeperProc);
    if (status == 0 && !root_mac_snapshot_equal(&temporary, &keeperBefore))
        status = EIO;
    if (status != 0)
        goto out;

    rawLabel = temporary.label;
    originalSlot = temporary.slots[ROOT_MAC_SANDBOX_SLOT];
    rawApplied = true;
    status = root_mac_set_raw(rawLabel, ROOT_MAC_SANDBOX_SLOT, UINT64_MAX);
    if (status != 0)
        goto out;

    status = root_credential_helper_set_euid(&derive, baseline.euid);
    deriveProc = status == 0 ? proc_find(derive.pid) : 0;
    if (status == 0)
        status = deriveProc ? root_mac_snapshot(deriveProc, &derived) : ESRCH;
    if (deriveProc)
        proc_rele(deriveProc);
    if (status == 0 && !root_mac_snapshot_matches_derived(&baseline, &temporary, &derived))
        status = EPROTO;

    int restoreStatus = root_mac_set_raw(rawLabel, ROOT_MAC_SANDBOX_SLOT, originalSlot);
    rawRestored = restoreStatus == 0;
    if (restoreStatus != 0 || status == 0)
        status = restoreStatus;
    if (!rawRestored)
        goto out;

    deriveProc = status == 0 ? proc_find(derive.pid) : 0;
    if (status == 0)
        status = deriveProc ? root_mac_snapshot(deriveProc, &derivedRestored) : ESRCH;
    if (deriveProc)
        proc_rele(deriveProc);
    if (status == 0 && !root_mac_snapshot_equal(&derived, &derivedRestored))
        status = EIO;

    keeperProc = proc_find(keeper.pid);
    int snapshotStatus = keeperProc ? root_mac_snapshot(keeperProc, &keeperRestored) : ESRCH;
    if (keeperProc)
        proc_rele(keeperProc);
    if (status == 0)
        status = snapshotStatus;
    if (status == 0 && !root_mac_snapshot_equal(&keeperBefore, &keeperRestored))
        status = EIO;
    if (status != 0)
        goto out;

    status = root_mac_stop_helper(&keeper);
    if (status != 0)
        goto out;
    if (proc_get_pidversion(callerPid) != callerPidVersion) {
        status = ESRCH;
        goto out;
    }

    *deriveOut = derive;
    derive = (struct root_credential_helper)ROOT_CREDENTIAL_HELPER_INITIALIZER;
    *derivedOut = derived;
    derived = (struct root_mac_credential_snapshot){0};
    *cleanupSafeOut = true;
    status = 0;

out:
    if (rawApplied && !rawRestored) {
        int cleanupStatus = root_mac_set_raw(rawLabel, ROOT_MAC_SANDBOX_SLOT, originalSlot);
        rawRestored = cleanupStatus == 0;
        if (status == 0)
            status = cleanupStatus;
    }

    bool cleanupSafe = !rawApplied || rawRestored;
    if (cleanupSafe) {
        int keeperStatus = root_mac_stop_helper(&keeper);
        int deriveStatus = root_mac_stop_helper(&derive);
        if (status == 0)
            status = keeperStatus != 0 ? keeperStatus : deriveStatus;
    } else {
        JBLogError("root mac label failed phase=restore-temporary pid=%d status=%d", callerPid, status);
    }
    *cleanupSafeOut = cleanupSafe;
    root_mac_snapshot_dispose(&baseline);
    root_mac_snapshot_dispose(&temporary);
    root_mac_snapshot_dispose(&keeperBefore);
    root_mac_snapshot_dispose(&derived);
    root_mac_snapshot_dispose(&derivedRestored);
    root_mac_snapshot_dispose(&keeperRestored);
    return status;
}

static struct root_mac_transaction **root_mac_find_transaction(pid_t callerPid, int callerPidVersion) {
    struct root_mac_transaction **link = &gRootMacTransactions;
    while (*link) {
        struct root_mac_transaction *transaction = *link;
        if (transaction->callerPid == callerPid && transaction->callerPidVersion == callerPidVersion)
            return link;
        link = &transaction->next;
    }
    return NULL;
}

static void root_mac_free_transaction(struct root_mac_transaction *transaction) {
    if (!transaction)
        return;
    root_mac_snapshot_dispose(&transaction->derived);
    free(transaction);
}

static void root_mac_prune_transactions(void) {
    struct root_mac_transaction **link = &gRootMacTransactions;
    while (*link) {
        struct root_mac_transaction *transaction = *link;
        if (proc_get_pidversion(transaction->callerPid) == transaction->callerPidVersion) {
            link = &transaction->next;
            continue;
        }
        *link = transaction->next;
        root_mac_free_transaction(transaction);
    }
}

static int root_mac_abandon_transaction(audit_token_t *clientToken, struct root_mac_transaction **transactionLink) {
    struct root_mac_transaction *transaction = *transactionLink;
    int status = root_ucred_escrow_abandon(clientToken, transaction->originalUcred);
    if (status != 0)
        return status;
    *transactionLink = transaction->next;
    root_mac_free_transaction(transaction);
    return 0;
}

int root_mac_label_set(audit_token_t *clientToken, uint64_t slot, uint64_t newLabel, uint64_t *originalLabelOut) {
    if (!clientToken || !originalLabelOut || slot >= ROOT_MAC_LABEL_SLOT_COUNT)
        return EINVAL;
    *originalLabelOut = 0;

    pid_t callerPid = audit_token_to_pid(*clientToken);
    int callerPidVersion = audit_token_to_pidversion(*clientToken);
    pthread_mutex_lock(&gRootMacLock);
    root_mac_prune_transactions();

    int status = 0;
    uint64_t callerProc = proc_find(callerPid);
    struct root_mac_credential_snapshot current = {0};
    if (!callerProc || proc_get_pidversion(callerPid) != callerPidVersion) {
        status = ESRCH;
        goto out;
    }
    struct root_mac_transaction **transactionLink = root_mac_find_transaction(callerPid, callerPidVersion);
    status = root_mac_snapshot(callerProc, &current);
    if (status != 0) {
        if (transactionLink)
            status = root_mac_abandon_transaction(clientToken, transactionLink);
        if (status == 0 || !transactionLink) {
            status = root_mac_set_current_raw(callerPid, callerPidVersion, slot, newLabel, originalLabelOut);
        }
        goto out;
    }
    *originalLabelOut = current.slots[slot];

    if (transactionLink) {
        struct root_mac_transaction *transaction = *transactionLink;
        bool derivedUnchanged = root_mac_snapshot_equal(&current, &transaction->derived);
        if (slot == ROOT_MAC_SANDBOX_SLOT && newLabel == current.slots[slot] && derivedUnchanged)
            goto out;

        if (slot == ROOT_MAC_SANDBOX_SLOT && newLabel == transaction->originalLabel && derivedUnchanged) {
            uint64_t discardedUcred = 0;
            status = root_ucred_escrow_exchange_expected(clientToken,
                                                         transaction->originalUcred,
                                                         false,
                                                         transaction->derived.ucred,
                                                         &discardedUcred);
            if (status == 0) {
                *transactionLink = transaction->next;
                root_mac_free_transaction(transaction);
            }
            goto out;
        }

        status = root_mac_abandon_transaction(clientToken, transactionLink);
        if (status != 0)
            goto out;
        root_mac_snapshot_dispose(&current);
        status = root_mac_set_current_raw(callerPid, callerPidVersion, slot, newLabel, originalLabelOut);
        goto out;
    }

    if (newLabel == current.slots[slot])
        goto out;

    bool isUnsandboxEntry = slot == ROOT_MAC_SANDBOX_SLOT && newLabel == UINT64_MAX && current.euid == 0;
    if (!isUnsandboxEntry) {
        root_mac_snapshot_dispose(&current);
        status = root_mac_set_current_raw(callerPid, callerPidVersion, slot, newLabel, originalLabelOut);
        goto out;
    }

    struct root_mac_transaction *transaction = calloc(1, sizeof(*transaction));
    struct root_credential_helper derive = ROOT_CREDENTIAL_HELPER_INITIALIZER;
    struct root_mac_credential_snapshot derived = {0};
    bool cleanupSafe = true;
    if (!transaction) {
        status = ENOMEM;
    } else {
        status = root_mac_derive_unsandboxed(callerPid,
                                             callerPidVersion,
                                             callerProc,
                                             &current,
                                             &derive,
                                             &derived,
                                             &cleanupSafe);
    }
    if (status != 0) {
        root_mac_free_transaction(transaction);
        root_mac_snapshot_dispose(&derived);
        if (!cleanupSafe)
            goto out;
        JBLogError("root mac label derive failed phase=prepare pid=%d status=%d fallback=raw", callerPid, status);
        root_mac_snapshot_dispose(&current);
        status = root_mac_set_current_raw(callerPid, callerPidVersion, slot, newLabel, originalLabelOut);
        goto out;
    }

    uint64_t escrowOriginal = 0;
    status = root_ucred_escrow_exchange_expected(clientToken, derived.ucred, true, current.ucred, &escrowOriginal);
    int helperStatus = root_mac_stop_helper(&derive);
    if (helperStatus != 0)
        JBLogError("root mac label helper cleanup failed pid=%d status=%d", callerPid, helperStatus);
    if (status != 0) {
        root_mac_free_transaction(transaction);
        root_mac_snapshot_dispose(&derived);
        JBLogError("root mac label derive failed phase=install pid=%d status=%d fallback=raw", callerPid, status);
        root_mac_snapshot_dispose(&current);
        status = root_mac_set_current_raw(callerPid, callerPidVersion, slot, newLabel, originalLabelOut);
        goto out;
    }

    transaction->callerPid = callerPid;
    transaction->callerPidVersion = callerPidVersion;
    transaction->originalUcred = escrowOriginal;
    transaction->originalLabel = current.slots[slot];
    transaction->derived = derived;
    derived = (struct root_mac_credential_snapshot){0};
    transaction->next = gRootMacTransactions;
    gRootMacTransactions = transaction;
    status = 0;

out:
    root_mac_snapshot_dispose(&current);
    if (callerProc)
        proc_rele(callerProc);
    pthread_mutex_unlock(&gRootMacLock);
    return status;
}
