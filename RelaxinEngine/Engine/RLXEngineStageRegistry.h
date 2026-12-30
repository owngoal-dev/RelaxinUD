//
//  RLXEngineStageRegistry.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

@class RLXEngineRunContext;
@class RLXEngineTask;

NS_ASSUME_NONNULL_BEGIN

/// Owns the ordered stage table.
@interface RLXEngineStageRegistry : NSObject

/// Builds the run's task list.
+ (NSArray<RLXEngineTask *> *)tasksForContext:(RLXEngineRunContext *)context;

@end

NS_ASSUME_NONNULL_END
