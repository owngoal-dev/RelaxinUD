#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>

#include <errno.h>
#include <libjailbreak/info.h>
#include <libjailbreak/log.h>
#include <libjailbreak/primitives.h>
#include <libjailbreak/roothider/ioregistry_id_store.h>

#include "ioregistry_id_snapshot.h"

int rhid_ioregistry_take_snapshot(const char **stageOut) {
    *stageOut = "unsupported_kernel";
    if (!rhid_ioregistry_supported_kernel())
        return 0; // A profile without this symbol leaves the existing reboot path unchanged.
    *stageOut = "boot_uuid";
    NSString *bootUUID = rhid_ioregistry_boot_uuid();
    if (!bootUUID)
        return EIO;

    *stageOut = "load_existing";
    int status = 0;
    NSDictionary *existing = rhid_ioregistry_load_snapshot(bootUUID, &status);
    if (existing) {
        *stageOut = "reused";
        JBLogDebug("ioregistry snapshot reused uuid=%s entries=%lu watermark=0x%llx",
                   bootUUID.UTF8String,
                   (unsigned long)[existing[@"entries"] count],
                   [existing[@"watermark"] unsignedLongLongValue]);
        return 0;
    }
    if (status != ENOENT) {
        JBLogError("ioregistry snapshot existing-file failure uuid=%s status=%d", bootUUID.UTF8String, status);
        return status;
    }

    *stageOut = "iterator_create";
    io_iterator_t iterator = IO_OBJECT_NULL;
    if (IORegistryCreateIterator(kIOMainPortDefault, kIOServicePlane, kIORegistryIterateRecursively, &iterator)
        != KERN_SUCCESS)
        return EIO;
    *stageOut = "record";
    NSMutableArray<NSDictionary *> *entries = [NSMutableArray array];
    NSMutableSet<NSNumber *> *seen = [NSMutableSet set];
    io_registry_entry_t entry = IO_OBJECT_NULL;
    while ((entry = IOIteratorNext(iterator))) {
        NSDictionary *record = rhid_ioregistry_record(entry, &status);
        IOObjectRelease(entry);
        if (status != 0)
            break;
        NSNumber *identifier = record[@"oldID"];
        if (identifier && ![seen containsObject:identifier]) {
            [seen addObject:identifier];
            [entries addObject:record];
        }
    }
    BOOL valid = IOIteratorIsValid(iterator);
    IOObjectRelease(iterator);
    if (status == 0 && !valid) {
        *stageOut = "iterator_invalid";
        status = EAGAIN;
    }
    if (status != 0) {
        JBLogError("ioregistry snapshot enumeration failed uuid=%s stage=%s status=%d",
                   bootUUID.UTF8String,
                   *stageOut,
                   status);
        return status;
    }

    [entries sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        return [a[@"oldID"] compare:b[@"oldID"]];
    }];
    *stageOut = "watermark_read";
    uint64_t watermark = 0;
    uint64_t watermarkAddress = ksymbol(gIORegistryLastID);
    if (!watermarkAddress)
        return ENOTSUP;
    status = kreadbuf_protected(watermarkAddress, &watermark, sizeof(watermark));
    if (status != 0)
        return status;
    NSDictionary *snapshot =
        @{@"bootSessionUUID" : bootUUID,
          @"plane" : @"IOService",
          @"watermark" : @(watermark),
          @"entries" : entries};
    *stageOut = "publish";
    status = rhid_ioregistry_publish_snapshot(snapshot, bootUUID);
    JBLogDebug("ioregistry snapshot uuid=%s entries=%lu watermark=0x%llx status=%d",
               bootUUID.UTF8String,
               (unsigned long)entries.count,
               watermark,
               status);
    if (status == 0)
        *stageOut = "published";
    else
        JBLogError("ioregistry snapshot publication failed uuid=%s status=%d", bootUUID.UTF8String, status);
    return status;
}
