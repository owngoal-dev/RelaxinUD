//
//  RLXKernelAccess.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

@class RLXKernelAccessFailure;
@class RLXKernelOffsetProfile;

NS_ASSUME_NONNULL_BEGIN

/// Access to the running kernel, for one run of the engine.
///
/// What is known about the kernel is in libjailbreak's `gSystemInfo` once the access is open.
/// There is no other copy.
@interface RLXKernelAccess : NSObject

/// Whether the kernel can be read and written.
@property(nonatomic, readonly, getter=isActive) BOOL active;
/// Whether the process has adopted the XNU-owned root bootstrap identity.
/// The answer is derived from the process IDs; kernel-access finalization does
/// not edit or restore credential fields.
@property(nonatomic, readonly, getter=isBootstrapIdentityActive) BOOL bootstrapIdentityActive;

/**
 * Prepares a run that knows the kernel from offsets the app ships, or else from a kernelcache on disk.
 *
 * The profile wins when both are given. With neither there is no source for the kernel layout, and
 * `-build` fails rather than starting.
 */
- (instancetype)initWithKernelcachePath:(nullable NSString *)kernelcachePath
                          offsetProfile:(nullable RLXKernelOffsetProfile *)offsetProfile
                         resourceBundle:(NSBundle *)resourceBundle
                       dataDirectoryURL:(NSURL *)dataDirectoryURL NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

/// Opens the access. Returns zero or an errno: ENOTSUP where the device provides none.
- (int)build;

/// Why the last `-build` failed, in KernelAccess terms. The kernel stage is
/// what turns it into an engine error.
@property(nonatomic, strong, readonly, nullable) RLXKernelAccessFailure *buildFailure;

/// Closes the access. EALREADY if none is open.
- (int)finalizeAccess;

/// Both return zero or an errno, and ENOTSUP while no access is open.
- (int)readKernelAtAddress:(uint64_t)address output:(void *)output size:(size_t)size;
- (int)writeKernelAtAddress:(uint64_t)address input:(const void *)input size:(size_t)size;

@end

NS_ASSUME_NONNULL_END
