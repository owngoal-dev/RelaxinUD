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
FOUNDATION_EXPORT int RLXPostJailbreakLoadRoot(NSString *_Nullable __strong *_Nullable failurePhase);

/// Runs `operation` as root and outside the sandbox, then goes back to what the process was before.
/// Returns the status of the operation, or of the change that failed.
FOUNDATION_EXPORT int RLXPostJailbreakRunPrivileged(RLXPostJailbreakOperation operation,
                                                    NSString *_Nullable __strong *_Nullable failurePhase);

/// Whether the root has what setting a password takes: base, dash, sed, system-cmds and uikittools.
FOUNDATION_EXPORT BOOL RLXPostJailbreakPasswordToolsInstalled(void);

/// The launchd label of the installed iDownload daemon, or nil. `daemonPathOut` gets the path of its property list.
FOUNDATION_EXPORT NSString *_Nullable RLXPostJailbreakInstalledIDownloadLabel(
    NSString *_Nullable *_Nullable daemonPathOut);

NS_ASSUME_NONNULL_END
