//
//  RLXCommand.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Runs `arguments[0]`, waits for it, and returns a status as libjailbreak's status.h
/// describes it. `output` gets what the program wrote, errors included, or nil.
///
/// An exit code says little without that output, so pass it on in the diagnostic.
FOUNDATION_EXTERN __attribute__((visibility("hidden"))) int rlx_run_command(char *const _Nonnull arguments[_Nonnull],
                                                                            NSString *_Nullable *_Nullable output);

/// Runs `icli` from BaseBin the same way. It takes real paths, not paths inside the root.
FOUNDATION_EXTERN __attribute__((visibility("hidden"))) int rlx_run_icli(NSArray<NSString *> *arguments,
                                                                         NSString *_Nullable *_Nullable output);

NS_ASSUME_NONNULL_END
