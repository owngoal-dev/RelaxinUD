//
//  RLXKernelOffsetTable.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

#import "RLXKernelInfo.h"

NS_ASSUME_NONNULL_BEGIN

/// The offsets of one kernelcache, read from it in advance.
@interface RLXKernelOffsetProfile : NSObject

@property(nonatomic, copy, readonly) NSString *deviceIdentifier;
@property(nonatomic, copy, readonly) NSString *osBuild;
/// Digest of the kernelcache the offsets were read from, for diagnostics.
@property(nonatomic, copy, readonly) NSString *kernelcacheDigest;
/// Digests of the separately extracted firmware images used for SPTM-only offsets.
@property(nonatomic, copy, readonly) NSString *SPTMDigest;
@property(nonatomic, copy, readonly) NSString *TXMDigest;
@property(nonatomic, copy, readonly) NSString *xnuBuild;
@property(nonatomic, copy, readonly) NSString *osVersion;

@property(nonatomic, readonly) uint64_t staticKernelBase;
@property(nonatomic, readonly) uint64_t SPTMArgumentsAddress;
@property(nonatomic, readonly, getter=isArm64eKernel) BOOL arm64eKernel;
@property(nonatomic, readonly, getter=isSPTMDevice) BOOL SPTMDevice;

/// The patchfinder snapshot stage 04 would otherwise have built from XPF.
@property(nonatomic, readonly) rlx_kernel_patchfinder_info patchfinderInfo;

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
