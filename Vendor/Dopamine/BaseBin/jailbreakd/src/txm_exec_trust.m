#import <Foundation/Foundation.h>

#include <choma/CSBlob.h>
#include <choma/Fat.h>
#include <choma/FileStream.h>
#include <choma/Host.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/loader.h>

#include <libjailbreak/libjailbreak.h>
#include <libjailbreak/log.h>

#include "txm_exec_trust.h"

static NSString *const kCustomTrustEntitlement = @"jb.pmap_cs.custom_trust";

struct txm_exec_trust_lease {
    struct txm_exec_trust_lease *next;
    struct cs_trust_state state;
    size_t holderCount;
};

struct txm_exec_trust_record {
    pid_t ownerPID;
    int ownerPIDVersion;
    uint64_t ownerUniqueID;
    dispatch_source_t ownerExitSource;
    uint64_t requestID;
    int executableFD;
    uint64_t vnode;
    char *path;
    struct txm_exec_trust_lease *lease;
};

static dispatch_queue_t gTXMExecTrustDataQueue;
static NSMutableDictionary *gTXMExecTrustRecordsByRequest;
static struct txm_exec_trust_lease *gTXMExecTrustLeases;

static bool txm_exec_trust_macho_is_executable(MachO *macho) {
    return macho && !macho->is32Bit && macho->machHeader.cputype == CPU_TYPE_ARM64
        && macho->machHeader.filetype == MH_EXECUTE;
}

static bool txm_exec_trust_prepare_macho(MachO *macho, fsignatures_t *signatureOut) {
    if (!txm_exec_trust_macho_is_executable(macho) || !signatureOut || macho->archDescriptor.offset > INT64_MAX)
        return false;

    code_signature_range_t signatureRange = {0};
    void *plistBytes = NULL;
    size_t plistSize = 0;
    if (macho_copy_xml_entitlements(macho, &signatureRange, &plistBytes, &plistSize) != 0) {
        return false;
    }

    NSData *data = [NSData dataWithBytesNoCopy:plistBytes length:plistSize freeWhenDone:YES];
    id plist = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:NULL
                                                           error:nil];
    id value = [plist isKindOfClass:NSDictionary.class] ? plist[kCustomTrustEntitlement] : nil;
    if (![value isKindOfClass:NSString.class]
        || pmap_cs_trust_string_to_int([value UTF8String]) != pmap_cs_trust_string_to_int("PMAP_CS_APP_STORE")) {
        return false;
    }

    *signatureOut = (fsignatures_t){
        .fs_file_start = (off_t)macho->archDescriptor.offset,
        .fs_blob_start = (void *)(uintptr_t)signatureRange.offset,
        .fs_blob_size = signatureRange.size,
    };
    return true;
}

static int txm_exec_trust_prepare_target(const char *path,
                                         const preferredArchInfo *preferredArch,
                                         int *fdOut,
                                         uint64_t *vnodeOut,
                                         uint64_t *addressOut) {
    *fdOut = -1;
    *vnodeOut = 0;
    *addressOut = 0;
    if (!system_info_supports_txm_exec_trust_lease())
        return 0;

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;

    MemoryStream *stream = file_stream_init_from_file_descriptor(fd, 0, FILE_STREAM_SIZE_AUTO, 0);
    Fat *fat = stream ? fat_init_from_memory_stream(stream) : NULL;
    if (!fat) {
        if (stream)
            memory_stream_free(stream);
        close(fd);
        return 0;
    }
    fsignatures_t signature = {0};
    bool prepared = txm_exec_trust_prepare_macho(fat_find_slice_for_arch_preferences(fat, preferredArch), &signature);
    fat_free(fat);
    if (!prepared) {
        close(fd);
        return 0;
    }

    uint64_t vnode = proc_fd_vnode(proc_self(), fd);
    int status = vnode ? 0 : EFAULT;
    if (status == 0 && fcntl(fd, F_ADDFILESIGS, &signature) != 0)
        status = errno ? errno : EIO;
    uint64_t address = 0;
    if (status == 0)
        status = cs_vnode_trust_pair_address(vnode, signature.fs_file_start, &address);
    if (status != 0 || address == 0) {
        close(fd);
        return status != 0 ? status : ENOENT;
    }

    *fdOut = fd;
    *vnodeOut = vnode;
    *addressOut = address;
    return 0;
}

static struct txm_exec_trust_lease **txm_exec_trust_lease_slot(uint64_t address) {
    struct txm_exec_trust_lease **slot = &gTXMExecTrustLeases;
    while (*slot && (*slot)->state.trust_pair_address != address)
        slot = &(*slot)->next;
    return slot;
}

static int txm_exec_trust_acquire_locked(struct txm_exec_trust_record *record, uint64_t address) {
    struct txm_exec_trust_lease **slot = txm_exec_trust_lease_slot(address);
    struct txm_exec_trust_lease *lease = *slot;
    if (lease) {
        lease->holderCount++;
    } else {
        lease = calloc(1, sizeof(*lease));
        if (!lease)
            return ENOMEM;
        int status = cs_trust_prepare(address, &lease->state);
        if (status != 0) {
            free(lease);
            return status;
        }
        lease->holderCount = 1;
        lease->next = gTXMExecTrustLeases;
        gTXMExecTrustLeases = lease;
    }

    record->lease = lease;
    return 0;
}

static int txm_exec_trust_release_locked(struct txm_exec_trust_record *record) {
    struct txm_exec_trust_lease *lease = record->lease;
    record->lease = NULL;
    if (!lease)
        return 0;
    if (lease->holderCount == 0)
        return EFAULT;
    if (lease->holderCount > 1) {
        lease->holderCount--;
        return 0;
    }

    struct txm_exec_trust_lease **slot = txm_exec_trust_lease_slot(lease->state.trust_pair_address);
    if (*slot != lease)
        return EFAULT;

    int status = cs_trust_restore(&lease->state);
    *slot = lease->next;
    free(lease);
    return status;
}

static void txm_exec_trust_record_destroy(struct txm_exec_trust_record *record) {
    if (!record)
        return;
    if (record->ownerExitSource) {
        dispatch_source_cancel(record->ownerExitSource);
        record->ownerExitSource = nil;
    }
    if (record->executableFD >= 0)
        close(record->executableFD);
    free(record->path);
    free(record);
}

// The data queue owns every transition, including validation and owner exit.
static int txm_exec_trust_finish_locked(struct txm_exec_trust_record *record) {
    int status = txm_exec_trust_release_locked(record);
    if (status != 0) {
        JBLogError("TXM exec trust restoration failed owner=%d request=%llu path=%s status=%d",
                   record->ownerPID,
                   (unsigned long long)record->requestID,
                   record->path,
                   status);
    }
    [gTXMExecTrustRecordsByRequest removeObjectForKey:@(record->requestID)];
    txm_exec_trust_record_destroy(record);
    return status;
}

static bool txm_exec_trust_record_contains(const struct txm_exec_trust_record *record, uint64_t address) {
    return record->lease && record->lease->state.trust_pair_address == address;
}

static int txm_exec_trust_validate_association(const struct txm_exec_trust_record *record, pid_t targetPID) {
    // pidversion changes on exec; uniqueid identifies the process for its lifetime.
    if (proc_get_uniqueid(record->ownerPID) != record->ownerUniqueID)
        return ESRCH;
    if (targetPID != record->ownerPID) {
        if (proc_get_ppid(targetPID) != record->ownerPID)
            return EPERM;
        if (proc_get_pidversion(targetPID) <= 0)
            return ESRCH;
    }

    uint64_t proc = proc_find(targetPID);
    if (!proc)
        return ESRCH;

    uint64_t textVnode = kread_ptr(proc + koffsetof(proc, textvp));
    int status = textVnode == record->vnode ? 0 : ESTALE;
    uint64_t mainTrustAddress = 0;
    uint8_t pmapTrust = 0;
    if (status == 0)
        status = cs_process_main_trust(proc, &mainTrustAddress, &pmapTrust);
    if (status == 0 && !txm_exec_trust_record_contains(record, mainTrustAddress))
        status = EPROTO;
    if (status == 0 && pmapTrust != TXM_LOCAL_SIGNING_TRUST_LEVEL)
        status = EACCES;
    proc_rele(proc);
    return status;
}

static void txm_exec_trust_initialize(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        gTXMExecTrustRecordsByRequest = [[NSMutableDictionary alloc] init];
        gTXMExecTrustDataQueue = dispatch_queue_create("jailbreakd.txm-exec-trust.data", DISPATCH_QUEUE_SERIAL);
    });
}

static uint64_t txm_exec_trust_new_request_id_locked(void) {
    uint64_t requestID = 0;
    do {
        arc4random_buf(&requestID, sizeof(requestID));
    } while (requestID == 0 || gTXMExecTrustRecordsByRequest[@(requestID)] != nil);
    return requestID;
}

int txm_exec_trust_begin(pid_t ownerPID,
                         int ownerPIDVersion,
                         const char *path,
                         const preferredArchInfo *preferredArch,
                         uint64_t *requestIDOut) {
    if (ownerPID <= 0 || ownerPIDVersion <= 0 || !path || !requestIDOut)
        return EINVAL;
    *requestIDOut = 0;

    int executableFD = -1;
    uint64_t vnode = 0;
    uint64_t address = 0;
    __block int status = txm_exec_trust_prepare_target(path, preferredArch, &executableFD, &vnode, &address);
    if (status != 0) {
        JBLogError("TXM exec trust preflight failed owner=%d path=%s status=%d", ownerPID, path, status);
        return status;
    }
    if (address == 0)
        return 0;

    struct txm_exec_trust_record *record = calloc(1, sizeof(*record));
    if (!record) {
        close(executableFD);
        return ENOMEM;
    }
    record->ownerPID = ownerPID;
    record->ownerPIDVersion = ownerPIDVersion;
    record->executableFD = executableFD;
    record->vnode = vnode;
    record->path = strdup(path);
    if (!record->path) {
        txm_exec_trust_record_destroy(record);
        return ENOMEM;
    }

    txm_exec_trust_initialize();
    __block uint64_t requestID = 0;
    dispatch_sync(gTXMExecTrustDataQueue, ^{
        record->ownerUniqueID = proc_get_uniqueid(ownerPID);
        if (record->ownerUniqueID == 0 || proc_get_pidversion(ownerPID) != ownerPIDVersion) {
            status = ESRCH;
            txm_exec_trust_record_destroy(record);
            return;
        }
        record->requestID = txm_exec_trust_new_request_id_locked();
        status = txm_exec_trust_acquire_locked(record, address);
        if (status != 0) {
            txm_exec_trust_record_destroy(record);
            return;
        }
        gTXMExecTrustRecordsByRequest[@(record->requestID)] = [NSValue valueWithPointer:record];

        uint64_t observedRequestID = record->requestID;
        record->ownerExitSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_PROC,
                                                         ownerPID,
                                                         DISPATCH_PROC_EXIT,
                                                         gTXMExecTrustDataQueue);
        if (!record->ownerExitSource) {
            status = ENOMEM;
            txm_exec_trust_finish_locked(record);
            return;
        }
        dispatch_source_set_event_handler(record->ownerExitSource, ^{
            struct txm_exec_trust_record *exited = [gTXMExecTrustRecordsByRequest[@(observedRequestID)] pointerValue];
            if (exited)
                txm_exec_trust_finish_locked(exited);
        });
        dispatch_resume(record->ownerExitSource);
        // Close the identity/registration race before returning the lease to the caller.
        if (proc_get_uniqueid(ownerPID) != record->ownerUniqueID || proc_get_pidversion(ownerPID) != ownerPIDVersion) {
            status = ESRCH;
            txm_exec_trust_finish_locked(record);
            return;
        }
        requestID = record->requestID;
    });

    if (status != 0)
        return status;
    *requestIDOut = requestID;
    JBLogDebug("TXM exec trust lease prepared owner=%d request=%llu path=%s",
               ownerPID,
               (unsigned long long)requestID,
               path);
    return 0;
}

int txm_exec_trust_end(pid_t ownerPID, int ownerPIDVersion, uint64_t requestID, pid_t spawnedPID) {
    if (requestID == 0)
        return 0;
    if (ownerPID <= 0 || ownerPIDVersion <= 0 || spawnedPID < 0)
        return EINVAL;
    txm_exec_trust_initialize();

    __block int status = 0;
    dispatch_sync(gTXMExecTrustDataQueue, ^{
        struct txm_exec_trust_record *record = [gTXMExecTrustRecordsByRequest[@(requestID)] pointerValue];
        if (!record) {
            status = ENOENT;
            return;
        }
        if (record->ownerPID != ownerPID || record->ownerPIDVersion != ownerPIDVersion) {
            status = ESTALE;
            return;
        }
        if (spawnedPID > 0)
            status = txm_exec_trust_validate_association(record, spawnedPID);
        if (status != 0) {
            JBLogError("TXM exec trust completion failed owner=%d target=%d request=%llu path=%s status=%d",
                       ownerPID,
                       spawnedPID,
                       (unsigned long long)requestID,
                       record->path,
                       status);
        }
        int restoreStatus = txm_exec_trust_finish_locked(record);
        if (status == 0)
            status = restoreStatus;
    });
    return status;
}

int txm_exec_trust_complete_exec(pid_t ownerPID, bool didExec, uint64_t requestID) {
    if (requestID == 0)
        return 0;
    txm_exec_trust_initialize();

    __block int status = 0;
    dispatch_sync(gTXMExecTrustDataQueue, ^{
        struct txm_exec_trust_record *record = [gTXMExecTrustRecordsByRequest[@(requestID)] pointerValue];
        if (!record) {
            status = ENOENT;
            return;
        }
        if (record->ownerPID != ownerPID) {
            status = ESTALE;
            return;
        }
        if (didExec)
            status = txm_exec_trust_validate_association(record, ownerPID);
        if (status != 0) {
            JBLogError("TXM exec trust SETEXEC completion failed pid=%d path=%s status=%d",
                       ownerPID,
                       record->path,
                       status);
        }
        int restoreStatus = txm_exec_trust_finish_locked(record);
        if (status == 0)
            status = restoreStatus;
    });
    return status;
}
