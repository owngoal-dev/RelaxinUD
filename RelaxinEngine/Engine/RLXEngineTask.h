//
//  RLXEngineTask.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

#import "RLXEngine.h"

@class RLXEngineRunContext;

NS_ASSUME_NONNULL_BEGIN

/// One synchronous unit of work executed by RLXEngineTaskQueue. Which stage it is
/// and what that is called comes from the table in RLXEngineStageRegistry.
@interface RLXEngineTask : NSObject

@property(nonatomic, readonly) RLXEngineStage stage;
@property(nonatomic, copy, readonly) NSString *name;
@property(nonatomic, strong, readonly) RLXEngineRunContext *context;

- (instancetype)initWithStage:(RLXEngineStage)stage
                         name:(NSString *)name
                      context:(RLXEngineRunContext *)context NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

/// Returns nil on success. Subclasses must override.
- (nullable NSError *)execute;

@end

NS_ASSUME_NONNULL_END
