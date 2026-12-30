//
//  RLXPostJailbreakActionRunner.h
//  RelaxinPostJailbreak
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

#import <RelaxinPostJailbreak/RLXPostJailbreakController.h>
#import <RelaxinPostJailbreak/RLXPostJailbreakExecution.h>

NS_ASSUME_NONNULL_BEGIN

#pragma GCC visibility push(hidden)

/// The failure phase when the packages for setting a password are not installed.
extern NSString *const RLXPostJailbreakPasswordToolsPhase;

NSString *_Nullable RLXPostJailbreakActionName(RLXPostJailbreakAction action);
NSString *_Nullable RLXPostJailbreakActionLocalizedName(RLXPostJailbreakAction action, NSBundle *resourceBundle);
NSString *_Nullable RLXPostJailbreakActionIdentifier(RLXPostJailbreakAction action);

NSError *RLXPostJailbreakInvalidActionError(NSBundle *resourceBundle);
NSError *RLXPostJailbreakUnavailableActionError(RLXPostJailbreakAction action,
                                                NSBundle *resourceBundle,
                                                NSString *reason);
NSError *RLXPostJailbreakActionExecutionError(RLXPostJailbreakAction action,
                                              NSBundle *resourceBundle,
                                              NSString *phase,
                                              int status,
                                              NSError *_Nullable underlyingError);
void RLXPostJailbreakCompleteAction(NSError *_Nullable error, RLXPostJailbreakCompletionHandler _Nullable completion);
void RLXPostJailbreakLogActionResult(RLXPostJailbreakAction action, NSError *_Nullable error);
void RLXPostJailbreakPublishActionOutput(NSString *message, RLXPostJailbreakOutputHandler _Nullable outputHandler);

void RLXPostJailbreakSetFailurePhase(NSString *_Nullable __strong *_Nullable failurePhase, NSString *phase);

#pragma GCC visibility pop

NS_ASSUME_NONNULL_END
