//
//  RLXEngineEnvironment.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXEngineEnvironment.h"

#import <RelaxinPostJailbreak/RLXPostJailbreakExecution.h>

BOOL RLXInstalledThroughTrollStore(void) {
    return RLXPostJailbreakInstalledThroughTrollStore();
}
