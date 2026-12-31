//
//  RLXBootstrapFinalizationError.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

#pragma GCC visibility push(hidden)

extern const char *const RLXBootstrapFinalizationLogCategory;

/// Logs and builds the error that every step of bootstrap finalization reports.
NSError *rlx_finalization_error(NSString *phase, int status, NSString *_Nullable detail, NSError *_Nullable underlying);

#pragma GCC visibility pop

NS_ASSUME_NONNULL_END
