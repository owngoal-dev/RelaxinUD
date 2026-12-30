//
//  RLXReinstallPackageManagerAction.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXActions.h"

#import <RelaxinPostJailbreak/RLXPostJailbreakExecution.h>

#import "Bootstrap/RLXBootstrapFinalizer.h"
#import "Engine/RLXCommand.h"
#import "RLXActionRunner.h"

#include <errno.h>

#include <libjailbreak/jbroot.h>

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
                        installationError = [RLXBootstrapFinalizer
                            writeIrisinRecommendationsWithResourceBundle:resourceBundle];
                        if (installationError && failurePhase) {
                            *failurePhase = @"write_repos";
                        }
                    }
                    if (!installationError) {
                        installationError = [RLXBootstrapFinalizer
                            writeIrisinBootstrapListWithResourceBundle:resourceBundle];
                        if (installationError && failurePhase) {
                            *failurePhase = @"write_bootstrap_list";
                        }
                    }
                    if (installationError) {
                        return EIO;
                    }

                    // The package's own script would do this, but icli does not run scripts.
                    NSString *daemon = JBROOT_PATH(@"/Library/LaunchDaemons/wiki.qaq.irisind.plist");
                    (void)rlx_run_icli(@[ @"svc", @"unload", daemon ], NULL);
                    int loadStatus = rlx_run_icli(@[ @"svc", @"load", daemon ], NULL);
                    if (loadStatus != 0 && failurePhase) {
                        *failurePhase = @"load_irisind";
                    }
                    return loadStatus;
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
