//
//  RLXRestartDeviceAction.m
//  RelaxinPostJailbreak
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXPostJailbreakActions.h"

#import "RLXPostJailbreakActionRunner.h"

#include <errno.h>
#include <stdint.h>

extern int reboot3(uint64_t flags, ...);

static const uint64_t RLXFullDeviceReboot = 0x8000000000000000ULL;

int RLXPostJailbreakRestartDevice(NSString *_Nullable __strong *_Nullable failurePhase) {
    return RLXPostJailbreakRunAsEffectiveRoot(
        ^int {
            return RLXPostJailbreakRunUnsandboxed(
                ^int {
                    errno = 0;
                    if (reboot3(RLXFullDeviceReboot, 0) == 0) {
                        return 0;
                    }
                    RLXPostJailbreakSetFailurePhase(failurePhase, @"device_reboot_request");
                    return errno ?: EIO;
                },
                failurePhase);
        },
        failurePhase);
}
