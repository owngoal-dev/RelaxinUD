//
//  RLXKernelAccess.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#ifndef RLX_KERNEL_ACCESS_H
#define RLX_KERNEL_ACCESS_H

#include <RelaxinEngine/RLXKernelLayout.h>

#ifdef __OBJC__

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Access to the running kernel, for one run of the engine.
@interface RLXKernelAccess : NSObject

/// The kernelcache the run reads its layout from, or nil when the run was
/// given a bundled offset profile instead. Exactly one of the two is set.
@property(nonatomic, copy, readonly, nullable) NSString *kernelcachePath;
/// Whether the kernel can be read and written.
@property(nonatomic, readonly, getter=isActive) BOOL active;
/// An owned, immutable-by-contract value snapshot. It remains valid after
/// `active` becomes false during finalization.
@property(nonatomic, readonly) rlx_kernel_layout layout;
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

#endif /* __OBJC__ */

#endif /* RLX_KERNEL_ACCESS_H */
