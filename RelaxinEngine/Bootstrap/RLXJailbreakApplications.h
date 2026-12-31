//
//  RLXJailbreakApplications.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

#pragma GCC visibility push(hidden)

/// The `Applications` directory of every root that LaunchServices still has an app from.
NSArray<NSString *> *rlx_jailbreak_application_directories_with_records(void);

/// Takes the apps of every root in `directory` out of LaunchServices, and adds how many to the count.
void rlx_unregister_jailbreak_root_applications(NSString *directory, NSUInteger *unregisteredCount);

#pragma GCC visibility pop

NS_ASSUME_NONNULL_END
