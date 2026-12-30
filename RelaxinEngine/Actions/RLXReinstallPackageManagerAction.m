//
//  RLXReinstallPackageManagerAction.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXActions.h"

#import <RelaxinPostJailbreak/RLXPostJailbreakExecution.h>

#import "Bootstrap/RLXBootstrapFinalizer.h"
#import "RLXActionRunner.h"

#include <errno.h>

NSError *_Nullable RLXReinstallPackageManager(RLXEngineAction action,
                                              NSBundle *resourceBundle,
                                              NSString *_Nullable __strong *_Nullable failurePhase) {
    NSString *packageName = @"irisin";
    __block NSError *installationError = nil;
    int status = RLXPostJailbreakRunAsEffectiveRoot(
        ^int {
            return RLXPostJailbreakRunUnsandboxed(
                ^int {
                    installationError = [RLXBootstrapFinalizer installBundledPackageNamed:packageName
                                                                           resourceBundle:resourceBundle];
                    if (!installationError) {
                        installationError = [RLXBootstrapFinalizer writeRecommendationsForPackage:packageName
                                                                                   resourceBundle:resourceBundle];
                        if (installationError && failurePhase) {
                            *failurePhase = @"write_repos";
                        }
                    }
                    if (installationError) {
                        if (failurePhase && !*failurePhase) {
                            *failurePhase = [@"install_" stringByAppendingString:packageName];
                        }
                        return EIO;
                    }
                    return 0;
                },
                failurePhase);
        },
        failurePhase);
    if (status == 0) {
        return nil;
    }
    NSString *phase = failurePhase && *failurePhase ? *failurePhase : [@"install_" stringByAppendingString:packageName];
    return RLXActionExecutionError(action, phase, status, installationError);
}
