//
//  RLXStagedJbctl.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

#include <libjailbreak/trustcache_runtime.h>

NS_ASSUME_NONNULL_BEGIN

#pragma GCC visibility push(hidden)

/// Unpacks the jbctl of the app into a new directory in `root`.
int rlx_stage_jbctl(NSString *root, NSString *_Nullable *_Nonnull directoryOut);

/// Lets the staged jbctl run. The caller restores the trust cache with what `restoreOut` gets.
int rlx_trust_staged_jbctl(NSString *directory, trustcache_bootstrap_restore *_Nullable *_Nonnull restoreOut);

/// Has the staged jbctl take the apps in `applications`, which are directories, out of LaunchServices.
int rlx_run_staged_jbctl(NSString *directory, NSArray<NSString *> *applications);

#pragma GCC visibility pop

NS_ASSUME_NONNULL_END
