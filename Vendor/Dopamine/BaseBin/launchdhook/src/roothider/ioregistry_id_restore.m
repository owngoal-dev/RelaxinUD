#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>

#include <bsm/libbsm.h>
#include <errno.h>
#include <libproc.h>
#include <pthread.h>
#include <sys/param.h>

#include "ioregistry_id_restore.h"

#include <libjailbreak/info.h>
#include <libjailbreak/kernel.h>
#include <libjailbreak/log.h>
#include <libjailbreak/primitives.h>
#include <libjailbreak/roothider/ioregistry_id_store.h>
#include <libjailbreak/util.h>

// iOS 17+ wraps IOKit IPC kobjects in IOMachPort. The wrapper's object offset
// is already versioned in system_info; the registry-entry fields remain stable.
enum {
    kEntryReservedOffset = 0x10,
    kReservedIDOffset = 0x08,
    kIORegistryAttemptLimit = 3,
};

static pthread_mutex_t gRestoreLock = PTHREAD_MUTEX_INITIALIZER;
static NSDictionary *gSnapshot;
static NSDictionary<NSArray<NSString *> *, NSArray<NSNumber *> *> *gCandidateIDsByKey;

static NSArray<NSString *> *rhid_key(NSDictionary *record) {
    if ([record[@"parentCount"] unsignedLongLongValue] != 1)
        return nil;
    return
        @[ record[@"fullPath"], record[@"concreteClass"], record[@"directParentClass"], record[@"directParentPath"] ];
}

int rhid_ioregistry_restore_initialize(void) {
    if (!rhid_ioregistry_supported_kernel())
        return 0;
    NSString *bootUUID = rhid_ioregistry_boot_uuid();
    if (!bootUUID)
        return EIO;
    pthread_mutex_lock(&gRestoreLock);
    int status = 0;
    NSMutableDictionary<NSArray<NSString *> *, NSMutableArray<NSNumber *> *> *candidateIDsByKey = nil;
    NSDictionary *snapshot = rhid_ioregistry_load_snapshot(bootUUID, &status);
    if (!snapshot)
        goto done;
    candidateIDsByKey = [NSMutableDictionary dictionary];
    for (NSDictionary *record in snapshot[@"entries"]) {
        NSNumber *oldID = record[@"oldID"];
        NSArray *key = rhid_key(record);
        if (!key)
            continue;
        NSMutableArray *ids = candidateIDsByKey[key];
        if (!ids)
            candidateIDsByKey[key] = ids = [NSMutableArray array];
        [ids addObject:oldID];
    }
    for (NSMutableArray *ids in candidateIDsByKey.allValues)
        [ids sortUsingSelector:@selector(compare:)];
    gSnapshot = snapshot;
    gCandidateIDsByKey = [candidateIDsByKey copy];
done:
    JBLogDebug("ioregistry restore load uuid=%s snapshot=%s entries=%lu status=%d",
               bootUUID.UTF8String,
               rhid_ioregistry_store_path([NSString stringWithFormat:@"snapshot-%@.plist", bootUUID]).UTF8String,
               (unsigned long)[snapshot[@"entries"] count],
               status);
    pthread_mutex_unlock(&gRestoreLock);
    return status;
}

static io_registry_entry_t rhid_find_entry_once(uint64_t wantedID, int *statusOut) {
    *statusOut = 0;
    io_iterator_t iterator = IO_OBJECT_NULL;
    if (IORegistryCreateIterator(kIOMainPortDefault, kIOServicePlane, kIORegistryIterateRecursively, &iterator)
        != KERN_SUCCESS) {
        *statusOut = EIO;
        return IO_OBJECT_NULL;
    }
    io_registry_entry_t found = IO_OBJECT_NULL;
    io_registry_entry_t entry = IO_OBJECT_NULL;
    while ((entry = IOIteratorNext(iterator))) {
        uint64_t identifier = 0;
        if (IORegistryEntryGetRegistryEntryID(entry, &identifier) != KERN_SUCCESS) {
            *statusOut = EIO;
            IOObjectRelease(entry);
            break;
        }
        if (identifier == wantedID) {
            found = entry;
            break;
        }
        IOObjectRelease(entry);
    }
    if (!IOIteratorIsValid(iterator))
        *statusOut = EAGAIN;
    IOObjectRelease(iterator);
    if (*statusOut != 0 && found) {
        IOObjectRelease(found);
        found = IO_OBJECT_NULL;
    }
    return found;
}

static io_registry_entry_t rhid_find_entry(uint64_t wantedID, int *statusOut) {
    for (int attempt = 1; attempt <= kIORegistryAttemptLimit; attempt++) {
        io_registry_entry_t entry = rhid_find_entry_once(wantedID, statusOut);
        if (*statusOut != EAGAIN || attempt == kIORegistryAttemptLimit)
            return entry;
        JBLogDebug("ioregistry restore retry operation=find-entry attempt=%d/%d", attempt + 1, kIORegistryAttemptLimit);
    }
    return IO_OBJECT_NULL;
}

static int rhid_find_live_candidate_ids_once(NSArray<NSString *> *key,
                                             NSSet<NSNumber *> *candidateIDs,
                                             NSMutableSet<NSNumber *> *liveOut) {
    io_iterator_t iterator = IO_OBJECT_NULL;
    if (IORegistryCreateIterator(kIOMainPortDefault, kIOServicePlane, kIORegistryIterateRecursively, &iterator)
        != KERN_SUCCESS)
        return EIO;
    int status = 0;
    io_registry_entry_t entry = IO_OBJECT_NULL;
    while ((entry = IOIteratorNext(iterator))) {
        uint64_t identifier = 0;
        if (IORegistryEntryGetRegistryEntryID(entry, &identifier) != KERN_SUCCESS) {
            status = EIO;
        } else if ([candidateIDs containsObject:@(identifier)]) {
            NSDictionary *record = rhid_ioregistry_record(entry, &status);
            if (status == 0 && record && [rhid_key(record) isEqual:key])
                [liveOut addObject:@(identifier)];
        }
        IOObjectRelease(entry);
        if (status != 0)
            break;
    }
    if (!IOIteratorIsValid(iterator))
        status = EAGAIN;
    IOObjectRelease(iterator);
    return status;
}

static int rhid_find_live_candidate_ids(NSArray<NSString *> *key,
                                        NSSet<NSNumber *> *candidateIDs,
                                        NSMutableSet<NSNumber *> *liveOut) {
    int status = 0;
    for (int attempt = 1; attempt <= kIORegistryAttemptLimit; attempt++) {
        [liveOut removeAllObjects];
        status = rhid_find_live_candidate_ids_once(key, candidateIDs, liveOut);
        if (status != EAGAIN || attempt == kIORegistryAttemptLimit)
            return status;
        JBLogDebug("ioregistry restore retry operation=sibling-live attempt=%d/%d",
                   attempt + 1,
                   kIORegistryAttemptLimit);
    }
    return status;
}

static NSDictionary *rhid_record_with_retry(io_registry_entry_t entry, int *statusOut) {
    for (int attempt = 1; attempt <= kIORegistryAttemptLimit; attempt++) {
        NSDictionary *record = rhid_ioregistry_record(entry, statusOut);
        if (*statusOut != EAGAIN || attempt == kIORegistryAttemptLimit)
            return record;
        JBLogDebug("ioregistry restore retry operation=record attempt=%d/%d", attempt + 1, kIORegistryAttemptLimit);
    }
    return nil;
}

static uint64_t rhid_port_object(uint64_t task, mach_port_t name) {
    uint64_t object = task_get_ipc_port_kobject(task, name);
    uint32_t objectOffset = koffsetof(IOMachPort, object);
    return object && objectOffset ? kread_ptr(object + objectOffset) : object;
}

static int rhid_user_client_id_address(uint64_t task,
                                       mach_port_t connection,
                                       uint64_t *clientOut,
                                       uint64_t *idAddressOut,
                                       uint64_t *idOut) {
    uint64_t client = rhid_port_object(task, connection);
    if (!client)
        return EINVAL;
    uint64_t expansion = client ? kread_ptr(client + kEntryReservedOffset) : 0;
    if (!expansion)
        return EINVAL;
    uint64_t address = expansion + kReservedIDOffset;
    int status = kreadbuf_protected(address, idOut, sizeof(*idOut));
    if (status == 0) {
        *clientOut = client;
        *idAddressOut = address;
    }
    return status;
}

int rhid_ioregistry_restore_connection(audit_token_t *callerToken, uint64_t connectionName, uint64_t providerName) {
    if (!callerToken || connectionName > UINT32_MAX || providerName > UINT32_MAX
        || !MACH_PORT_VALID((mach_port_t)connectionName) || !MACH_PORT_VALID((mach_port_t)providerName))
        return EINVAL;

    pthread_mutex_lock(&gRestoreLock);
    int status = 0;
    const char *reason __attribute__((unused)) = "unmatched";
    uint64_t currentID = 0;
    uint64_t candidateID = 0;
    uint64_t idAddress = 0;
    uint64_t initialIDAddress = 0;
    io_registry_entry_t entry = IO_OBJECT_NULL;
    uint64_t client = 0;
    uint64_t observed = 0;
#if DEBUG
    char callerPath[PATH_MAX] = {0};
#endif
    NSDictionary *record = nil;
    NSArray *key = nil;
    NSArray<NSNumber *> *candidates = nil;
    NSNumber *candidate = nil;
    NSSet<NSNumber *> *candidateIDs = nil;
    NSMutableSet<NSNumber *> *liveCandidateIDs = nil;
    if (!gSnapshot) {
        status = ENOENT;
        reason = "snapshot-unavailable";
        goto done;
    }
    pid_t callerPID = audit_token_to_pid(*callerToken);
    uint64_t callerProc = proc_find(callerPID);
    uint64_t callerTask = callerProc ? proc_task(callerProc) : 0;
    if (!callerTask || !rhid_port_object(callerTask, (mach_port_t)providerName)) {
        status = EINVAL;
        reason = "provider-unavailable";
        goto done;
    }
    status = rhid_user_client_id_address(callerTask,
                                         (mach_port_t)connectionName,
                                         &client,
                                         &initialIDAddress,
                                         &currentID);
    if (status != 0 || currentID == 0) {
        reason = "client-unavailable";
        goto done;
    }
    if (currentID <= [gSnapshot[@"watermark"] unsignedLongLongValue]) {
        reason = "at-or-before-watermark";
        goto done;
    }
    entry = rhid_find_entry(currentID, &status);
    if (status != 0 || !entry) {
        reason = "not-visible-in-ioservice";
        goto done;
    }
    if (rhid_port_object(task_self(), entry) != client) {
        status = EINVAL;
        reason = "connection-object-mismatch";
        goto done;
    }
    record = rhid_record_with_retry(entry, &status);
    key = record ? rhid_key(record) : nil;
    if (status != 0 || !key) {
        reason = "no-stable-structure-key";
        goto done;
    }
    candidates = gCandidateIDsByKey[key];
    if (!candidates) {
        reason = "no-snapshot-match";
        goto done;
    }
    candidateIDs = [NSSet setWithArray:candidates];
    liveCandidateIDs = [NSMutableSet set];
    status = rhid_find_live_candidate_ids(key, candidateIDs, liveCandidateIDs);
    JBLogDebug("ioregistry restore sibling-live candidates=%lu live=%lu complete=%u status=%d",
               (unsigned long)candidateIDs.count,
               (unsigned long)liveCandidateIDs.count,
               status == 0,
               status);
    if (status != 0) {
        reason = "sibling-scan-incomplete";
        goto done;
    }
    for (NSNumber *value in candidates) {
        if (![liveCandidateIDs containsObject:value]) {
            candidate = value;
            break;
        }
    }
    if (!candidate) {
        reason = "all-candidates-live";
        goto done;
    }
    candidateID = candidate.unsignedLongLongValue;
    JBLogDebug("ioregistry restore write-prepare pid=%d current=0x%llx old=0x%llx address=0x%llx",
               callerPID,
               currentID,
               candidateID,
               initialIDAddress);
    uint64_t confirmedClient = 0;
    uint64_t confirmedCurrentID = 0;
    uint64_t entryID = 0;
    status = rhid_user_client_id_address(task_self(), entry, &confirmedClient, &idAddress, &confirmedCurrentID);
    if (status != 0 || confirmedClient != client || idAddress != initialIDAddress || confirmedCurrentID != currentID
        || IORegistryEntryGetRegistryEntryID(entry, &entryID) != KERN_SUCCESS || entryID != currentID) {
        status = status == 0 ? EAGAIN : status;
        reason = "target-changed-before-write";
        goto done;
    }
    status = kwritebuf_protected(idAddress, &candidateID, sizeof(candidateID));
    if (status == 0 && IORegistryEntryGetRegistryEntryID(entry, &observed) == KERN_SUCCESS && observed == candidateID) {
        reason = "restored";
    } else {
        status = status == 0 ? EIO : status;
        reason = "readback-failed";
    }
done:
#if DEBUG
    proc_pidpath(audit_token_to_pid(*callerToken), callerPath, sizeof(callerPath));
    JBLogDebug(
        "ioregistry restore pid=%d caller=%s class=%s path=%s parentClass=%s parentPath=%s current=0x%llx candidate=0x%llx observed=0x%llx reason=%s status=%d",
        audit_token_to_pid(*callerToken),
        callerPath,
        [record[@"concreteClass"] UTF8String] ?: "-",
        [record[@"fullPath"] UTF8String] ?: "-",
        [record[@"directParentClass"] UTF8String] ?: "-",
        [record[@"directParentPath"] UTF8String] ?: "-",
        currentID,
        candidateID,
        observed,
        reason,
        status);
#endif
    if (entry)
        IOObjectRelease(entry);
    pthread_mutex_unlock(&gRestoreLock);
    return status;
}
