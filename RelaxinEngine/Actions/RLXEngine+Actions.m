//
//  RLXEngine+Actions.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXEngine+Actions.h"

#import <RelaxinPostJailbreak/RLXPostJailbreakExecution.h>

#import "RLXActionRunner.h"
#import "RLXActions.h"

@implementation RLXEngine (Actions)

- (void)performAction:(RLXEngineAction)action
             arguments:(NSDictionary<RLXEngineActionArgumentKey, NSString *> *)arguments
         outputHandler:(RLXEngineOutputHandler)outputHandler
    completionCallback:(RLXEngineCompletionHandler)completionCallback {
    (void)arguments;
    NSString *name = RLXEngineActionName(action);
    if (!name) {
        NSError *error = RLXInvalidActionError();
        RLXLogActionResult(action, error);
        RLXCompleteAction(error, completionCallback);
        return;
    }

    dispatch_async(RLXPostJailbreakActionQueue(), ^{
        @autoreleasepool {
            NSError *error = nil;
            if (![self.postJailbreakController isAvailable]) {
                error = RLXUnavailableActionError(action,
                                                  @"The App is not running inside an active RootHide jailbreak.");
            } else {
                NSString *failurePhase = nil;
                int rootStatus = RLXPostJailbreakLoadRoot(&failurePhase);
                if (rootStatus != 0) {
                    error = RLXActionExecutionError(action, failurePhase ?: @"jailbreak_root", rootStatus, nil);
                } else {
                    RLXPublishActionOutput(name, outputHandler);
                    error = RLXReinstallPackageManager(action, self.runtimeEnvironment.resourceBundle, &failurePhase);
                }
            }
            RLXLogActionResult(action, error);
            RLXCompleteAction(error, completionCallback);
        }
    });
}

@end
