//
//  RLXSysctl.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// The string a sysctl holds, or nil when it cannot be read.
NSString *_Nullable rlx_sysctl_string(const char *name);

NS_ASSUME_NONNULL_END
