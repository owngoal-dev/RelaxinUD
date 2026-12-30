//
//  RLXKernelAccess.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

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
 * Builds a run against a kernelcache on disk using host-owned resources.
 *
 * The path is nullable because a run may instead be given precomputed offsets
 * through the internal initializer; an instance with neither has no source for
 * the kernel layout and fails its `-build` rather than starting one.
 */
- (instancetype)initWithKernelcachePath:(nullable NSString *)kernelcachePath
                         resourceBundle:(NSBundle *)resourceBundle
                       dataDirectoryURL:(NSURL *)dataDirectoryURL NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

/// Opens the access. Returns zero or an errno: ENOTSUP where the device provides none.
- (int)build;

@end

NS_ASSUME_NONNULL_END
