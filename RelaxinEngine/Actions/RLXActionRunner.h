//
//  RLXActionRunner.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

#import "RLXEngine+Actions.h"

NS_ASSUME_NONNULL_BEGIN

/* Internal to the framework's compatibility façade and the Irisin reinstall. */
#pragma GCC visibility push(hidden)

NSString *_Nullable RLXEngineActionName(RLXEngineAction action);
NSString *_Nullable RLXEngineActionIdentifier(RLXEngineAction action);

NSError *RLXInvalidActionError(void);
NSError *RLXUnavailableActionError(RLXEngineAction action, NSString *reason);
void RLXCompleteAction(NSError *_Nullable error, RLXEngineCompletionHandler completion);
void RLXLogActionResult(RLXEngineAction action, NSError *_Nullable error);

NSError *RLXActionExecutionError(RLXEngineAction action,
                                 NSString *phase,
                                 int status,
                                 NSError *_Nullable underlyingError);
void RLXPublishActionOutput(NSString *message, RLXEngineOutputHandler outputHandler);

#pragma GCC visibility pop

NS_ASSUME_NONNULL_END
