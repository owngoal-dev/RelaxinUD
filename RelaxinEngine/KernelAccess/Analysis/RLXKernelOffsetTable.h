//
//  RLXKernelOffsetTable.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

#include <xpc/xpc.h>

NS_ASSUME_NONNULL_BEGIN

/// The offsets of one kernelcache, read from it in advance.
@interface RLXKernelOffsetProfile : NSObject

@property(nonatomic, copy, readonly) NSString *deviceIdentifier;
@property(nonatomic, copy, readonly) NSString *osBuild;
/// Digest of the kernelcache the offsets were read from, for diagnostics.
@property(nonatomic, copy, readonly) NSString *kernelcacheDigest;
@property(nonatomic, copy, readonly) NSString *xnuBuild;

/// The values themselves, by their names in libjailbreak's info_fields.h: what
/// RLXXPFSession returns for the same kernelcache.
@property(nonatomic, strong, readonly) xpc_object_t offsets;

- (instancetype)init NS_UNAVAILABLE;

@end

/// The offset table in the resource bundle. A stub: it has no entries, so a run uses a kernelcache.
@interface RLXKernelOffsetTable : NSObject

- (instancetype)initWithResourceBundle:(NSBundle *)resourceBundle NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;
+ (instancetype)new NS_UNAVAILABLE;

/// The profile for this device and build, or nil when the table has none.
- (nullable RLXKernelOffsetProfile *)profileForDeviceIdentifier:(NSString *)deviceIdentifier
                                                        osBuild:(NSString *)osBuild;

/// Number of device/build pairs the bundled table covers. Zero when absent.
@property(nonatomic, readonly) NSUInteger coverageCount;

/// When the bundled table was generated, or nil when there is no table.
@property(nonatomic, readonly, nullable) NSString *generatedAt;

@end

NS_ASSUME_NONNULL_END
