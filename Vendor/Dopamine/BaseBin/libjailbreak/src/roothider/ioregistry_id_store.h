#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>

NS_ASSUME_NONNULL_BEGIN

// Available on iOS 16 when the runtime/table profile contains the registry ID symbol.
BOOL rhid_ioregistry_supported_kernel(void);
NSString *_Nullable rhid_ioregistry_boot_uuid(void);
NSString *_Nullable rhid_ioregistry_store_path(NSString *filename);
int rhid_ioregistry_ensure_store_directory(void);
int rhid_ioregistry_validate_snapshot(NSDictionary *snapshot, NSString *bootUUID);
NSDictionary *_Nullable rhid_ioregistry_load_snapshot(NSString *bootUUID, int *statusOut);
int rhid_ioregistry_publish_snapshot(NSDictionary *snapshot, NSString *bootUUID);
NSDictionary *_Nullable rhid_ioregistry_record(io_registry_entry_t entry, int *statusOut);

NS_ASSUME_NONNULL_END
