//
//  RLXFirmwareImageFile.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

#pragma GCC visibility push(hidden)

/// Zero if `path` is a file with content that can be read, or else an errno: EPROTO if it is empty or no file.
int rlx_firmware_image_status(NSString *path);

/**
 * Finds a kernelcache, or an image of SPTM or TXM, that is already on the device.
 *
 * Prefers `name`, then takes the first usable file in alphabetical order whose name starts with
 * `prefix`. Leaves out what a download or an update has not finished. `nameStatus` gets why the file
 * called `name` was not taken, or zero.
 */
NSString *_Nullable rlx_find_firmware_image(NSString *directory,
                                            NSString *name,
                                            NSString *prefix,
                                            int *_Nullable nameStatus);

#pragma GCC visibility pop

NS_ASSUME_NONNULL_END
