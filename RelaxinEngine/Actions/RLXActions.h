//
//  RLXActions.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

#import "RLXEngine+Actions.h"

NS_ASSUME_NONNULL_BEGIN

#pragma GCC visibility push(hidden)

NSError *_Nullable RLXReinstallPackageManager(RLXEngineAction action,
                                              NSBundle *resourceBundle,
                                              NSString *_Nullable __strong *_Nullable failurePhase);

#pragma GCC visibility pop

NS_ASSUME_NONNULL_END
