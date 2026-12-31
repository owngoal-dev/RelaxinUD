//
//  RLXPostJailbreakExecutionInternal.h
//  RelaxinPostJailbreak
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <RelaxinPostJailbreak/RLXPostJailbreakExecution.h>

#include <sys/types.h>

NS_ASSUME_NONNULL_BEGIN

#pragma GCC visibility push(hidden)

/// The two halves of `RLXPostJailbreakRunPrivileged`, for an action that has to leave the
/// sandbox more than once. The sandbox can only be left as root.
int RLXPostJailbreakRunAsEffectiveRoot(RLXPostJailbreakOperation operation,
                                       NSString *_Nullable __strong *_Nullable failurePhase);
int RLXPostJailbreakRunUnsandboxed(RLXPostJailbreakOperation operation,
                                   NSString *_Nullable __strong *_Nullable failurePhase);

/// Lets a process that was spawned suspended run. If that fails, kills it and returns the errno.
int RLXPostJailbreakResumeSpawned(pid_t pid);

/// Names the phase that failed, unless an earlier one is named already.
void RLXPostJailbreakSetFailurePhase(NSString *_Nullable __strong *_Nullable failurePhase, NSString *phase);

#pragma GCC visibility pop

NS_ASSUME_NONNULL_END
