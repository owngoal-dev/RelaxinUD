#include "root_ucred_escrow.h"
#include "root_credential_helper.h"

#include <libjailbreak/kernel.h>
#include <libjailbreak/primitives.h>
#include <libjailbreak/roothider.h>
#include <libjailbreak/util.h>

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>

extern int audit_token_to_pidversion(audit_token_t token);

struct root_ucred_transaction {
    pid_t callerPid;
    int callerPidVersion;
    uint64_t originalUcred;
    pid_t carrierPid;
    struct root_ucred_transaction *next;
};

struct root_ucred_pending {
    pid_t callerPid;
    int callerPidVersion;
    uint64_t requestedUcred;
    uint64_t sourceUcred;
    uint64_t targetUcred;
    uid_t sourceRuid;
    uid_t targetRuid;
    pid_t sourceCarrierPid;
    pid_t targetCarrierPid;
    bool preserveOriginal;
    bool committed;
    struct root_ucred_transaction *targetTransaction;
    struct root_ucred_transaction *sourceTransaction;
    struct root_ucred_pending *next;
};

static pthread_mutex_t gRootUcredLock = PTHREAD_MUTEX_INITIALIZER;
static struct root_ucred_transaction *gRootUcredTransactions;
static struct root_ucred_pending *gRootUcredPending;

static bool root_ucred_equal(uint64_t left, uint64_t right) {
    return UNSIGN_PTR(left) == UNSIGN_PTR(right);
}

static int root_ucred_retire_carrier(pid_t carrierPid) {
    errno = 0;
    if (kill(carrierPid, SIGKILL) == 0)
        return 0;
    return errno == ESRCH ? 0 : (errno ?: EIO);
}

static int root_ucred_retain(uint64_t ucred) {
    int status = kauth_cred_ref(ucred);
    if (status != 0)
        return status;
    status = kauth_cred_hold(ucred);
    if (status != 0) {
        (void)kauth_cred_unref(ucred);
        return status;
    }
    return 0;
}

static int root_ucred_release(uint64_t ucred) {
    int dropStatus = kauth_cred_drop(ucred);
    int unrefStatus = kauth_cred_unref(ucred);
    return dropStatus != 0 ? dropStatus : unrefStatus;
}

static int root_ucred_read_ruid(uint64_t ucred, uid_t *ruidOut) {
    if (!ucred || !ruidOut)
        return EINVAL;
    uint64_t address = ucred + koffsetof(ucred, ruid);
    return gSystemInfo.kernelStruct.proc_ro.exists ? kreadbuf_protected(address, ruidOut, sizeof(*ruidOut))
                                                   : kreadbuf(address, ruidOut, sizeof(*ruidOut));
}

static int root_ucred_create_carrier(pid_t callerPid,
                                     uint64_t targetUcred,
                                     bool retainTargetAcrossFork,
                                     pid_t *carrierPidOut) {
    struct root_credential_helper helper = ROOT_CREDENTIAL_HELPER_INITIALIZER;
    pid_t childPid = 0;
    uint64_t helperProc = 0;
    uint64_t helperCredential = 0;
    bool targetRetained = false;
    bool targetPublished = false;

    /*
     * Mechanism baseline: 27f56f25527eff4c1d48f0a93f3259ee4d064b4a,
     * kernel_exploit_adopt_root_credential_self(). The helper first moves its
     * real-UID process accounting through XNU, temporarily borrows the target,
     * and forks the carrier. The helper restores its transition credential so
     * XNU retires both processes under the real UID for which they were counted.
     */
    int status = root_credential_helper_spawn(callerPid, &helper);
    if (status != 0)
        goto out;

    helperProc = proc_find(helper.pid);
    if (!helperProc || !proc_ucred(helperProc)) {
        status = ESRCH;
        goto out;
    }

    if (retainTargetAcrossFork) {
        status = root_ucred_retain(targetUcred);
        if (status != 0)
            goto out;
        targetRetained = true;
    }

    uid_t targetRuid = 0;
    status = root_ucred_read_ruid(targetUcred, &targetRuid);
    if (status != 0)
        goto out;

    status = root_credential_helper_set_ruid(&helper, targetRuid);
    if (status != 0)
        goto out;
    helperCredential = proc_ucred(helperProc);
    uid_t helperRuid = 0;
    status = helperCredential ? root_ucred_read_ruid(helperCredential, &helperRuid) : ESRCH;
    if (status != 0 || helperRuid != targetRuid) {
        status = status != 0 ? status : EIO;
        goto out;
    }

    if (root_ucred_equal(helperCredential, targetUcred)) {
        if (targetRetained) {
            targetRetained = false;
            status = root_ucred_release(targetUcred);
            if (status != 0)
                goto out;
        }
    } else {
        status = proc_ucred_update(helperProc, targetUcred);
        uint64_t observedHelper = proc_ucred(helperProc);
        if (status != 0 || !root_ucred_equal(observedHelper, targetUcred)) {
            status = status != 0 ? status : EIO;
            goto out;
        }
        targetPublished = true;
    }

    status = root_credential_helper_fork(&helper, &childPid);
    if (status != 0)
        goto out;
    uint64_t childProc = childPid > 0 ? proc_find(childPid) : 0;
    uint64_t childUcred = childProc ? proc_ucred(childProc) : 0;
    if (!childProc) {
        status = ESRCH;
        goto out;
    }
    if (!root_ucred_equal(childUcred, targetUcred)) {
        status = EIO;
        proc_rele(childProc);
        goto out;
    }
    proc_rele(childProc);

    if (targetPublished) {
        status = proc_ucred_update(helperProc, helperCredential);
        if (status != 0 || !root_ucred_equal(proc_ucred(helperProc), helperCredential)) {
            status = status != 0 ? status : EIO;
            goto out;
        }
        targetPublished = false;
    }

    if (targetRetained) {
        targetRetained = false;
        status = root_ucred_release(targetUcred);
        if (status != 0)
            goto out;
    }

    status = root_credential_helper_release_parent(&helper);
    if (status != 0)
        goto out;

    proc_rele(helperProc);
    *carrierPidOut = childPid;
    return 0;

out:
    if (targetPublished && helperProc && helperCredential) {
        if (proc_ucred_update(helperProc, helperCredential) == 0
            && root_ucred_equal(proc_ucred(helperProc), helperCredential)) {
            targetPublished = false;
        }
    }
    if (targetRetained && !targetPublished)
        (void)root_ucred_release(targetUcred);
    if (helper.pid > 0)
        root_credential_helper_abort(&helper);
    if (childPid > 0)
        (void)root_ucred_retire_carrier(childPid);
    if (helperProc)
        proc_rele(helperProc);
    return status;
}

static int root_ucred_create_transition_carrier(pid_t callerPid, uid_t ruid, pid_t *carrierPidOut) {
    struct root_credential_helper helper = ROOT_CREDENTIAL_HELPER_INITIALIZER;
    pid_t childPid = 0;
    uint64_t helperProc = 0;

    int status = root_credential_helper_spawn(callerPid, &helper);
    if (status != 0)
        goto out;

    helperProc = proc_find(helper.pid);
    if (!helperProc || !proc_ucred(helperProc)) {
        status = ESRCH;
        goto out;
    }

    status = root_credential_helper_set_ruid(&helper, ruid);
    if (status != 0)
        goto out;

    uint64_t transitionUcred = proc_ucred(helperProc);
    uid_t transitionRuid = 0;
    status = transitionUcred ? root_ucred_read_ruid(transitionUcred, &transitionRuid) : ESRCH;
    if (status != 0 || transitionRuid != ruid) {
        status = status != 0 ? status : EIO;
        goto out;
    }

    status = root_credential_helper_fork(&helper, &childPid);
    if (status != 0)
        goto out;

    uint64_t childProc = childPid > 0 ? proc_find(childPid) : 0;
    uint64_t childUcred = childProc ? proc_ucred(childProc) : 0;
    if (!childProc || !root_ucred_equal(childUcred, transitionUcred)) {
        status = childProc ? EIO : ESRCH;
        if (childProc)
            proc_rele(childProc);
        goto out;
    }
    proc_rele(childProc);

    status = root_credential_helper_release_parent(&helper);
    if (status != 0)
        goto out;

    proc_rele(helperProc);
    *carrierPidOut = childPid;
    return 0;

out:
    if (helper.pid > 0)
        root_credential_helper_abort(&helper);
    if (childPid > 0)
        (void)root_ucred_retire_carrier(childPid);
    if (helperProc)
        proc_rele(helperProc);
    return status;
}

static int root_ucred_exchange_slots(uint64_t callerProc,
                                     uint64_t expectedCallerUcred,
                                     uint64_t carrierProc,
                                     uint64_t expectedCarrierUcred,
                                     uint64_t *callerOriginalOut) {
    uint64_t callerOriginal = proc_ucred(callerProc);
    uint64_t carrierOriginal = proc_ucred(carrierProc);
    if (!callerOriginal || !carrierOriginal)
        return ESRCH;
    if ((expectedCallerUcred && !root_ucred_equal(callerOriginal, expectedCallerUcred))
        || (expectedCarrierUcred && !root_ucred_equal(carrierOriginal, expectedCarrierUcred))) {
        return EAGAIN;
    }

    uid_t callerRuid = 0;
    uid_t carrierRuid = 0;
    int status = root_ucred_read_ruid(callerOriginal, &callerRuid);
    if (status != 0)
        return status;
    status = root_ucred_read_ruid(carrierOriginal, &carrierRuid);
    if (status != 0)
        return status;
    if (callerRuid != carrierRuid)
        return EXDEV;

    // XNU owns both process references; matching RUIDs keep exit accounting
    // valid at every point before, during, and after the slot exchange.
    if (callerOriginalOut)
        *callerOriginalOut = callerOriginal;

    if (root_ucred_equal(callerOriginal, carrierOriginal))
        return 0;

    /*
     * The 27f baseline controls both participants through a local fork
     * protocol. Here the XPC caller may exit after its slot is updated but
     * before the carrier slot is updated, so the target needs one temporary
     * pair until both process-owned slots have completed the exchange.
     */
    status = root_ucred_retain(carrierOriginal);
    if (status != 0)
        return status;

    status = proc_ucred_update(callerProc, carrierOriginal);
    if (status != 0) {
        (void)root_ucred_release(carrierOriginal);
        return status;
    }
    uint64_t observedCaller = proc_ucred(callerProc);
    if (!root_ucred_equal(observedCaller, carrierOriginal)) {
        int rollbackStatus = proc_ucred_update(callerProc, callerOriginal);
        uint64_t rolledBack = proc_ucred(callerProc);
        if (rollbackStatus == 0 && root_ucred_equal(rolledBack, callerOriginal))
            (void)root_ucred_release(carrierOriginal);
        return EIO;
    }

    status = proc_ucred_update(carrierProc, callerOriginal);
    uint64_t observedCarrier = proc_ucred(carrierProc);
    if (status != 0 || !root_ucred_equal(observedCarrier, callerOriginal)) {
        int rollbackStatus = proc_ucred_update(callerProc, callerOriginal);
        uint64_t rolledBack = proc_ucred(callerProc);
        if (rollbackStatus == 0 && root_ucred_equal(rolledBack, callerOriginal))
            (void)root_ucred_release(carrierOriginal);
        return status != 0 ? status : EIO;
    }

    (void)root_ucred_release(carrierOriginal);
    return 0;
}

static struct root_ucred_transaction **root_ucred_find_transaction(pid_t callerPid,
                                                                   int callerPidVersion,
                                                                   uint64_t requestedUcred) {
    struct root_ucred_transaction **link = &gRootUcredTransactions;
    while (*link) {
        struct root_ucred_transaction *transaction = *link;
        if (transaction->callerPid == callerPid && transaction->callerPidVersion == callerPidVersion
            && root_ucred_equal(transaction->originalUcred, requestedUcred)) {
            return link;
        }
        link = &transaction->next;
    }
    return NULL;
}

static struct root_ucred_pending **root_ucred_find_pending(pid_t callerPid, int callerPidVersion) {
    struct root_ucred_pending **link = &gRootUcredPending;
    while (*link) {
        struct root_ucred_pending *pending = *link;
        if (pending->callerPid == callerPid && pending->callerPidVersion == callerPidVersion)
            return link;
        link = &pending->next;
    }
    return NULL;
}

static bool root_ucred_pending_matches(struct root_ucred_pending *pending,
                                       uint64_t requestedUcred,
                                       bool preserveOriginal) {
    if (pending->preserveOriginal != preserveOriginal)
        return false;
    if (!pending->requestedUcred || !requestedUcred)
        return pending->requestedUcred == requestedUcred;
    return root_ucred_equal(pending->requestedUcred, requestedUcred);
}

static void root_ucred_prune_state(void) {
    struct root_ucred_transaction **link = &gRootUcredTransactions;
    while (*link) {
        struct root_ucred_transaction *transaction = *link;
        if (proc_get_pidversion(transaction->callerPid) == transaction->callerPidVersion) {
            link = &transaction->next;
            continue;
        }
        *link = transaction->next;
        free(transaction);
    }

    struct root_ucred_pending **pendingLink = &gRootUcredPending;
    while (*pendingLink) {
        struct root_ucred_pending *pending = *pendingLink;
        if (proc_get_pidversion(pending->callerPid) == pending->callerPidVersion) {
            pendingLink = &pending->next;
            continue;
        }
        *pendingLink = pending->next;
        free(pending->targetTransaction);
        free(pending->sourceTransaction);
        free(pending);
    }
}

static int root_ucred_prepare_transition(uint64_t callerProc,
                                         pid_t callerPid,
                                         int callerPidVersion,
                                         uint64_t sourceUcred,
                                         uid_t sourceRuid,
                                         uint64_t targetUcred,
                                         uid_t targetRuid,
                                         bool targetIsKerncred,
                                         struct root_ucred_transaction **targetTransactionLink,
                                         uint64_t requestedUcred,
                                         bool preserveOriginal) {
    struct root_ucred_pending *pending = calloc(1, sizeof(*pending));
    if (!pending)
        return ENOMEM;

    if (preserveOriginal) {
        pending->sourceTransaction = calloc(1, sizeof(*pending->sourceTransaction));
        if (!pending->sourceTransaction) {
            free(pending);
            return ENOMEM;
        }
    }

    struct root_ucred_transaction *targetTransaction = targetTransactionLink ? *targetTransactionLink : NULL;
    pid_t targetCarrierPid = targetTransaction ? targetTransaction->carrierPid : 0;
    bool createdTargetCarrier = false;
    pid_t sourceCarrierPid = 0;
    int status = 0;
    if (!targetTransaction) {
        status = root_ucred_create_carrier(callerPid, targetUcred, !targetIsKerncred, &targetCarrierPid);
        if (status != 0)
            goto fail;
        createdTargetCarrier = true;
    }

    status = root_ucred_create_transition_carrier(callerPid, sourceRuid, &sourceCarrierPid);
    if (status != 0)
        goto fail;

    if (!root_ucred_equal(proc_ucred(callerProc), sourceUcred)) {
        status = EAGAIN;
        goto fail;
    }

    uint64_t sourceCarrierProc = proc_find(sourceCarrierPid);
    if (!sourceCarrierProc) {
        status = ESRCH;
        goto fail;
    }
    uint64_t transitionUcred = proc_ucred(sourceCarrierProc);
    status = root_ucred_exchange_slots(callerProc, sourceUcred, sourceCarrierProc, transitionUcred, NULL);
    proc_rele(sourceCarrierProc);
    if (status != 0)
        goto fail;

    if (targetTransaction) {
        *targetTransactionLink = targetTransaction->next;
        targetTransaction->next = NULL;
    }

    pending->callerPid = callerPid;
    pending->callerPidVersion = callerPidVersion;
    pending->requestedUcred = requestedUcred;
    pending->sourceUcred = sourceUcred;
    pending->targetUcred = targetUcred;
    pending->sourceRuid = sourceRuid;
    pending->targetRuid = targetRuid;
    pending->sourceCarrierPid = sourceCarrierPid;
    pending->targetCarrierPid = targetCarrierPid;
    pending->preserveOriginal = preserveOriginal;
    pending->targetTransaction = targetTransaction;
    pending->next = gRootUcredPending;
    gRootUcredPending = pending;
    return 0;

fail:
    if (sourceCarrierPid > 0)
        (void)root_ucred_retire_carrier(sourceCarrierPid);
    if (createdTargetCarrier)
        (void)root_ucred_retire_carrier(targetCarrierPid);
    free(pending->sourceTransaction);
    free(pending);
    return status;
}

static int root_ucred_escrow_exchange_internal(audit_token_t *clientToken,
                                               uint64_t requestedUcred,
                                               bool preserveOriginal,
                                               uint64_t expectedCurrentUcred,
                                               int crossRuidStatus,
                                               uint64_t *originalUcredOut,
                                               uint64_t *sourceRuidOut,
                                               uint64_t *targetRuidOut,
                                               bool *transitionRequiredOut) {
    if (!clientToken || !originalUcredOut || !sourceRuidOut || !targetRuidOut || !transitionRequiredOut)
        return EINVAL;
    *originalUcredOut = 0;
    *sourceRuidOut = 0;
    *targetRuidOut = 0;
    *transitionRequiredOut = false;

    pid_t callerPid = audit_token_to_pid(*clientToken);
    int callerPidVersion = audit_token_to_pidversion(*clientToken);

    pthread_mutex_lock(&gRootUcredLock);
    root_ucred_prune_state();
    int status = 0;
    struct root_ucred_pending **pendingLink = root_ucred_find_pending(callerPid, callerPidVersion);
    if (pendingLink) {
        struct root_ucred_pending *pending = *pendingLink;
        if (expectedCurrentUcred) {
            status = EBUSY;
            goto out_without_caller;
        }
        if (crossRuidStatus != 0 && !pending->committed) {
            status = crossRuidStatus;
            goto out_without_caller;
        }
        if (!root_ucred_pending_matches(pending, requestedUcred, preserveOriginal)) {
            if (!pending->committed) {
                status = EBUSY;
                goto out_without_caller;
            }
            *pendingLink = pending->next;
            free(pending);
        } else if (pending->committed) {
            uint64_t committedCallerProc = proc_find(callerPid);
            uint64_t committedCallerUcred = committedCallerProc ? proc_ucred(committedCallerProc) : 0;
            if (!committedCallerProc || !root_ucred_equal(committedCallerUcred, pending->targetUcred)
                || proc_get_pidversion(callerPid) != callerPidVersion) {
                if (committedCallerProc)
                    proc_rele(committedCallerProc);
                status = EAGAIN;
                goto out_without_caller;
            }
            proc_rele(committedCallerProc);
            *originalUcredOut = pending->sourceUcred;
            *sourceRuidOut = pending->sourceRuid;
            *targetRuidOut = pending->targetRuid;
            *pendingLink = pending->next;
            free(pending);
            goto out_without_caller;
        } else {
            uint64_t pendingCallerProc = proc_find(callerPid);
            uint64_t pendingCallerUcred = pendingCallerProc ? proc_ucred(pendingCallerProc) : 0;
            uid_t pendingCallerRuid = 0;
            status = pendingCallerUcred ? root_ucred_read_ruid(pendingCallerUcred, &pendingCallerRuid) : ESRCH;
            if (status == 0 && proc_get_pidversion(callerPid) != callerPidVersion)
                status = ESRCH;
            if (status == 0 && pendingCallerRuid != pending->sourceRuid && pendingCallerRuid != pending->targetRuid) {
                status = EAGAIN;
            }
            if (pendingCallerProc)
                proc_rele(pendingCallerProc);
            if (status != 0)
                goto out_without_caller;
            *sourceRuidOut = pending->sourceRuid;
            *targetRuidOut = pending->targetRuid;
            *transitionRequiredOut = true;
            goto out_without_caller;
        }
    }

    uint64_t callerProc = proc_find(callerPid);
    uint64_t callerOriginal = callerProc ? proc_ucred(callerProc) : 0;
    if (!callerProc || !callerOriginal || proc_get_pidversion(callerPid) != callerPidVersion) {
        status = ESRCH;
        goto out;
    }
    if (expectedCurrentUcred && !root_ucred_equal(callerOriginal, expectedCurrentUcred)) {
        status = EAGAIN;
        goto out;
    }

    uint64_t kernproc = proc_find(0);
    uint64_t kerncred = kernproc ? proc_ucred(kernproc) : 0;
    struct root_ucred_transaction **transactionLink = requestedUcred
        ? root_ucred_find_transaction(callerPid, callerPidVersion, requestedUcred)
        : NULL;
    struct root_ucred_transaction *transaction = transactionLink ? *transactionLink : NULL;
    uint64_t carrierProc = 0;
    uint64_t targetUcred = 0;
    if (transactionLink) {
        carrierProc = proc_find(transaction->carrierPid);
        uint64_t carrierUcred = carrierProc ? proc_ucred(carrierProc) : 0;
        if (!carrierProc || !root_ucred_equal(carrierUcred, requestedUcred)) {
            status = ESRCH;
            goto out_with_target;
        }
        targetUcred = carrierUcred;
    } else {
        targetUcred = requestedUcred ?: kerncred;
        if (!targetUcred) {
            status = ESRCH;
            goto out_with_target;
        }
    }

    uid_t sourceRuid = 0;
    uid_t targetRuid = 0;
    status = root_ucred_read_ruid(callerOriginal, &sourceRuid);
    if (status != 0)
        goto out_with_target;
    status = root_ucred_read_ruid(targetUcred, &targetRuid);
    if (status != 0)
        goto out_with_target;
    *sourceRuidOut = sourceRuid;
    *targetRuidOut = targetRuid;

    if (sourceRuid != targetRuid) {
        if (crossRuidStatus != 0) {
            status = crossRuidStatus;
            goto out_with_target;
        }

        bool targetIsKerncred = kerncred && root_ucred_equal(targetUcred, kerncred);
        status = root_ucred_prepare_transition(callerProc,
                                               callerPid,
                                               callerPidVersion,
                                               callerOriginal,
                                               sourceRuid,
                                               targetUcred,
                                               targetRuid,
                                               targetIsKerncred,
                                               transactionLink,
                                               requestedUcred,
                                               preserveOriginal);
        if (status == 0)
            *transitionRequiredOut = true;
        goto out_with_target;
    }

    if (transaction) {
        status = root_ucred_exchange_slots(callerProc, callerOriginal, carrierProc, targetUcred, &callerOriginal);
        if (status != 0)
            goto out_with_target;
        *originalUcredOut = callerOriginal;

        if (preserveOriginal) {
            transaction->originalUcred = callerOriginal;
        } else {
            *transactionLink = transaction->next;
            (void)root_ucred_retire_carrier(transaction->carrierPid);
            free(transaction);
        }
        goto out_with_target;
    }

    if (!preserveOriginal && root_ucred_equal(callerOriginal, targetUcred)) {
        *originalUcredOut = callerOriginal;
        goto out_with_target;
    }

    struct root_ucred_transaction *newTransaction = preserveOriginal ? calloc(1, sizeof(*newTransaction)) : NULL;
    if (preserveOriginal && !newTransaction) {
        status = ENOMEM;
        goto out_with_target;
    }

    pid_t carrierPid = 0;
    bool targetIsKerncred = kerncred && root_ucred_equal(targetUcred, kerncred);
    status = root_ucred_create_carrier(callerPid, targetUcred, !targetIsKerncred, &carrierPid);
    if (status != 0) {
        free(newTransaction);
        goto out_with_target;
    }

    uint64_t newCarrierProc = proc_find(carrierPid);
    if (!newCarrierProc) {
        free(newTransaction);
        (void)root_ucred_retire_carrier(carrierPid);
        status = ESRCH;
        goto out_with_target;
    }
    status = root_ucred_exchange_slots(callerProc, callerOriginal, newCarrierProc, targetUcred, &callerOriginal);
    if (status != 0) {
        proc_rele(newCarrierProc);
        free(newTransaction);
        (void)root_ucred_retire_carrier(carrierPid);
        goto out_with_target;
    }
    *originalUcredOut = callerOriginal;

    if (preserveOriginal) {
        newTransaction->callerPid = callerPid;
        newTransaction->callerPidVersion = callerPidVersion;
        newTransaction->originalUcred = callerOriginal;
        newTransaction->carrierPid = carrierPid;
        newTransaction->next = gRootUcredTransactions;
        gRootUcredTransactions = newTransaction;
    } else {
        (void)root_ucred_retire_carrier(carrierPid);
    }
    proc_rele(newCarrierProc);

out_with_target:
    if (carrierProc)
        proc_rele(carrierProc);
    if (kernproc)
        proc_rele(kernproc);
out:
    if (callerProc)
        proc_rele(callerProc);
out_without_caller:
    pthread_mutex_unlock(&gRootUcredLock);
    return status;
}

int root_ucred_escrow_begin(audit_token_t *clientToken,
                            uint64_t requestedUcred,
                            bool preserveOriginal,
                            uint64_t *originalUcredOut,
                            uint64_t *sourceRuidOut,
                            uint64_t *targetRuidOut,
                            bool *transitionRequiredOut) {
    return root_ucred_escrow_exchange_internal(clientToken,
                                               requestedUcred,
                                               preserveOriginal,
                                               0,
                                               0,
                                               originalUcredOut,
                                               sourceRuidOut,
                                               targetRuidOut,
                                               transitionRequiredOut);
}

int root_ucred_escrow_exchange_expected(audit_token_t *clientToken,
                                        uint64_t requestedUcred,
                                        bool preserveOriginal,
                                        uint64_t expectedCurrentUcred,
                                        uint64_t *originalUcredOut) {
    if (!expectedCurrentUcred)
        return EINVAL;
    uint64_t sourceRuid = 0;
    uint64_t targetRuid = 0;
    bool transitionRequired = false;
    return root_ucred_escrow_exchange_internal(clientToken,
                                               requestedUcred,
                                               preserveOriginal,
                                               expectedCurrentUcred,
                                               EXDEV,
                                               originalUcredOut,
                                               &sourceRuid,
                                               &targetRuid,
                                               &transitionRequired);
}

int root_ucred_escrow_commit(audit_token_t *clientToken, uint64_t *originalUcredOut) {
    if (!clientToken || !originalUcredOut)
        return EINVAL;
    *originalUcredOut = 0;

    pid_t callerPid = audit_token_to_pid(*clientToken);
    int callerPidVersion = audit_token_to_pidversion(*clientToken);

    pthread_mutex_lock(&gRootUcredLock);
    root_ucred_prune_state();
    int status = 0;
    struct root_ucred_pending **pendingLink = root_ucred_find_pending(callerPid, callerPidVersion);
    if (!pendingLink) {
        status = ENOENT;
        goto out;
    }

    struct root_ucred_pending *pending = *pendingLink;
    if (pending->committed) {
        uint64_t callerProc = proc_find(callerPid);
        uint64_t callerUcred = callerProc ? proc_ucred(callerProc) : 0;
        if (!callerProc || !root_ucred_equal(callerUcred, pending->targetUcred)
            || proc_get_pidversion(callerPid) != callerPidVersion) {
            status = EAGAIN;
        } else {
            *originalUcredOut = pending->sourceUcred;
        }
        if (callerProc)
            proc_rele(callerProc);
        goto out;
    }

    uint64_t callerProc = proc_find(callerPid);
    if (!callerProc || proc_get_pidversion(callerPid) != callerPidVersion) {
        status = ESRCH;
        if (callerProc)
            proc_rele(callerProc);
        goto out;
    }

    uint64_t callerUcred = proc_ucred(callerProc);
    uid_t callerRuid = 0;
    status = callerUcred ? root_ucred_read_ruid(callerUcred, &callerRuid) : ESRCH;
    if (status != 0 || callerRuid != pending->targetRuid) {
        status = status != 0 ? status : EAGAIN;
        proc_rele(callerProc);
        goto out;
    }

    uint64_t sourceCarrierProc = proc_find(pending->sourceCarrierPid);
    uint64_t sourceCarrierUcred = sourceCarrierProc ? proc_ucred(sourceCarrierProc) : 0;
    if (!sourceCarrierProc || !root_ucred_equal(sourceCarrierUcred, pending->sourceUcred)) {
        status = ESRCH;
        if (sourceCarrierProc)
            proc_rele(sourceCarrierProc);
        proc_rele(callerProc);
        goto out;
    }

    uint64_t targetCarrierProc = proc_find(pending->targetCarrierPid);
    uint64_t targetCarrierUcred = targetCarrierProc ? proc_ucred(targetCarrierProc) : 0;
    if (!targetCarrierProc || !root_ucred_equal(targetCarrierUcred, pending->targetUcred)) {
        status = ESRCH;
        if (targetCarrierProc)
            proc_rele(targetCarrierProc);
        proc_rele(sourceCarrierProc);
        proc_rele(callerProc);
        goto out;
    }

    status = root_ucred_exchange_slots(callerProc, callerUcred, targetCarrierProc, pending->targetUcred, NULL);
    proc_rele(targetCarrierProc);
    proc_rele(sourceCarrierProc);
    proc_rele(callerProc);
    if (status != 0)
        goto out;

    if (pending->preserveOriginal) {
        struct root_ucred_transaction *transaction = pending->sourceTransaction;
        transaction->callerPid = pending->callerPid;
        transaction->callerPidVersion = pending->callerPidVersion;
        transaction->originalUcred = pending->sourceUcred;
        transaction->carrierPid = pending->sourceCarrierPid;
        transaction->next = gRootUcredTransactions;
        gRootUcredTransactions = transaction;
        pending->sourceTransaction = NULL;
    } else {
        (void)root_ucred_retire_carrier(pending->sourceCarrierPid);
    }
    (void)root_ucred_retire_carrier(pending->targetCarrierPid);
    free(pending->targetTransaction);
    pending->targetTransaction = NULL;
    pending->committed = true;
    *originalUcredOut = pending->sourceUcred;

out:
    pthread_mutex_unlock(&gRootUcredLock);
    return status;
}

int root_ucred_escrow_cancel(audit_token_t *clientToken) {
    if (!clientToken)
        return EINVAL;

    pid_t callerPid = audit_token_to_pid(*clientToken);
    int callerPidVersion = audit_token_to_pidversion(*clientToken);

    pthread_mutex_lock(&gRootUcredLock);
    root_ucred_prune_state();
    int status = 0;
    struct root_ucred_pending **pendingLink = root_ucred_find_pending(callerPid, callerPidVersion);
    if (!pendingLink) {
        goto out;
    }

    struct root_ucred_pending *pending = *pendingLink;
    if (pending->committed) {
        status = EALREADY;
        goto out;
    }
    uint64_t callerProc = proc_find(callerPid);
    uint64_t callerUcred = callerProc ? proc_ucred(callerProc) : 0;
    if (!callerProc || !callerUcred || proc_get_pidversion(callerPid) != callerPidVersion) {
        status = ESRCH;
        if (callerProc)
            proc_rele(callerProc);
        goto out;
    }

    if (!root_ucred_equal(callerUcred, pending->sourceUcred)) {
        uid_t callerRuid = 0;
        status = root_ucred_read_ruid(callerUcred, &callerRuid);
        if (status != 0 || callerRuid != pending->sourceRuid) {
            status = status != 0 ? status : EAGAIN;
            proc_rele(callerProc);
            goto out;
        }

        uint64_t sourceCarrierProc = proc_find(pending->sourceCarrierPid);
        uint64_t sourceCarrierUcred = sourceCarrierProc ? proc_ucred(sourceCarrierProc) : 0;
        if (!sourceCarrierProc || !root_ucred_equal(sourceCarrierUcred, pending->sourceUcred)) {
            status = ESRCH;
            if (sourceCarrierProc)
                proc_rele(sourceCarrierProc);
            proc_rele(callerProc);
            goto out;
        }

        status = root_ucred_exchange_slots(callerProc, callerUcred, sourceCarrierProc, pending->sourceUcred, NULL);
        proc_rele(sourceCarrierProc);
        if (status != 0) {
            proc_rele(callerProc);
            goto out;
        }
    }
    proc_rele(callerProc);

    *pendingLink = pending->next;
    if (pending->targetTransaction) {
        pending->targetTransaction->next = gRootUcredTransactions;
        gRootUcredTransactions = pending->targetTransaction;
        pending->targetTransaction = NULL;
    } else {
        (void)root_ucred_retire_carrier(pending->targetCarrierPid);
    }
    (void)root_ucred_retire_carrier(pending->sourceCarrierPid);
    free(pending->sourceTransaction);
    free(pending);

out:
    pthread_mutex_unlock(&gRootUcredLock);
    return status;
}

int root_ucred_escrow_finish(audit_token_t *clientToken) {
    if (!clientToken)
        return EINVAL;

    pid_t callerPid = audit_token_to_pid(*clientToken);
    int callerPidVersion = audit_token_to_pidversion(*clientToken);

    pthread_mutex_lock(&gRootUcredLock);
    root_ucred_prune_state();
    struct root_ucred_pending **pendingLink = root_ucred_find_pending(callerPid, callerPidVersion);
    if (!pendingLink) {
        pthread_mutex_unlock(&gRootUcredLock);
        return 0;
    }
    if (!(*pendingLink)->committed) {
        pthread_mutex_unlock(&gRootUcredLock);
        return EBUSY;
    }

    struct root_ucred_pending *pending = *pendingLink;
    *pendingLink = pending->next;
    free(pending);
    pthread_mutex_unlock(&gRootUcredLock);
    return 0;
}

int root_ucred_escrow_abandon(audit_token_t *clientToken, uint64_t originalUcred) {
    if (!clientToken || !originalUcred)
        return EINVAL;

    pid_t callerPid = audit_token_to_pid(*clientToken);
    int callerPidVersion = audit_token_to_pidversion(*clientToken);

    pthread_mutex_lock(&gRootUcredLock);
    root_ucred_prune_state();
    struct root_ucred_transaction **transactionLink = root_ucred_find_transaction(callerPid,
                                                                                  callerPidVersion,
                                                                                  originalUcred);
    if (!transactionLink) {
        pthread_mutex_unlock(&gRootUcredLock);
        return ENOENT;
    }

    struct root_ucred_transaction *transaction = *transactionLink;
    *transactionLink = transaction->next;
    free(transaction);
    pthread_mutex_unlock(&gRootUcredLock);

    /*
     * The carrier now intentionally outlives the server transaction. It keeps
     * the original credential (and its label-owned objects) alive until its
     * NOTE_EXIT monitor observes the caller's process generation ending.
     */
    return 0;
}
