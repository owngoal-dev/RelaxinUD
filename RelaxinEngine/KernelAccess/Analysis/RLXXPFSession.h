//
//  RLXXPFSession.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

#include <xpc/xpc.h>

@class RLXKernelAccessFailure;

NS_ASSUME_NONNULL_BEGIN

/// Reads the offsets of a kernelcache with XPF. Changes nothing else: neither
/// libjailbreak's `gSystemInfo` nor the running kernel is involved.
@interface RLXXPFSession : NSObject

/**
 * Returns the values by their names in libjailbreak's info_fields.h, or nil
 * with the failure. They go to `kernel_access_init` and `jbinfo_build`.
 *
 * `sets` names the XPF sets that have to be found. For a kernel with SPTM those
 * about SPTM are required as well, so the result has `kernelSymbol.sptm_args`
 * exactly if the kernel has SPTM. The IOSurface set and the Developer Mode
 * storage of TXM are added where XPF finds them. SPTM and TXM images are only
 * needed for what is in them: without the one of TXM, `trustcache` cannot be
 * found on such a kernel.
 *
 * Only one analysis can run at a time, because XPF keeps its state in globals.
 */
+ (nullable xpc_object_t)offsetsOfKernelcacheAtPath:(NSString *)kernelcachePath
                                           SPTMPath:(nullable NSString *)SPTMPath
                                            TXMPath:(nullable NSString *)TXMPath
                                               sets:(NSArray<NSString *> *)sets
                                     resourceBundle:(NSBundle *)resourceBundle
                                            failure:(RLXKernelAccessFailure *_Nullable *_Nullable)failure;

- (instancetype)init NS_UNAVAILABLE;

@end

NS_ASSUME_NONNULL_END
