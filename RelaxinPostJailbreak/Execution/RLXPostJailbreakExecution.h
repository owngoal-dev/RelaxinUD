//
//  RLXPostJailbreakExecution.h
//  RelaxinPostJailbreak
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef int (^RLXPostJailbreakOperation)(void);

FOUNDATION_EXPORT dispatch_queue_t RLXPostJailbreakActionQueue(void);
FOUNDATION_EXPORT BOOL RLXPostJailbreakInstalledThroughTrollStore(void);
FOUNDATION_EXPORT int RLXPostJailbreakSpawnTrollStoreHelper(const char *action);
FOUNDATION_EXPORT int RLXPostJailbreakLoadRoot(NSString *_Nullable __strong *_Nullable failurePhase);
FOUNDATION_EXPORT int RLXPostJailbreakRunUnsandboxed(RLXPostJailbreakOperation operation,
                                                     NSString *_Nullable __strong *_Nullable failurePhase);
FOUNDATION_EXPORT int RLXPostJailbreakRunAsEffectiveRoot(RLXPostJailbreakOperation operation,
                                                         NSString *_Nullable __strong *_Nullable failurePhase);

NS_ASSUME_NONNULL_END
