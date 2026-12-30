//
//  RLXRuntimeFirmwareExtraction.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Raw Mach-O images used to analyze the SPTM/TXM pair for this run.
@interface RLXRuntimeFirmwareImages : NSObject

@property(nonatomic, copy, readonly) NSString *SPTMPath;
@property(nonatomic, copy, readonly) NSString *TXMPath;

- (instancetype)init NS_UNAVAILABLE;

@end

/**
 * Resolves the SPTM and TXM images for a table-miss run.
 *
 * Writable data-directory lookup mirrors kernelcache acquisition: prefer the runtime output
 * name, then the first readable non-transient entry with the matching image
 * prefix. Each missing image is reconstructed from the loaded firmware and
 * synchronously written before XPF consumes the stable path.
 */
FOUNDATION_EXPORT RLXRuntimeFirmwareImages *_Nullable rlx_extract_runtime_firmware_images(
    uint64_t SPTMArgumentsStaticAddress,
    uint64_t kernelSlide,
    NSURL *dataDirectoryURL,
    NSString *_Nullable *_Nullable failureOperation,
    int *_Nullable failureStatus);

NS_ASSUME_NONNULL_END
