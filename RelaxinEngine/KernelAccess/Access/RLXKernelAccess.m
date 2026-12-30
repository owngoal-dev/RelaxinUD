//
//  RLXKernelAccess.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "KernelAccess/RLXKernelAccess.h"
#import "RLXKernelAccessFailure.h"
#import "RLXKernelAccessInternal.h"

#import "Diagnostic/RLXEngineDiagnostic.h"

#include <errno.h>

@implementation RLXKernelAccess {
    RLXKernelOffsetProfile *_offsetProfile;
    RLXKernelAccessFailure *_buildFailure;
}

- (instancetype)initWithKernelcachePath:(NSString *)kernelcachePath
                         resourceBundle:(NSBundle *)resourceBundle
                       dataDirectoryURL:(NSURL *)dataDirectoryURL {
    self = [super init];
    if (self) {
        _kernelcachePath = [kernelcachePath copy];
    }
    return self;
}

- (instancetype)initWithKernelcachePath:(NSString *)kernelcachePath
                          offsetProfile:(RLXKernelOffsetProfile *)offsetProfile
                         resourceBundle:(NSBundle *)resourceBundle
                       dataDirectoryURL:(NSURL *)dataDirectoryURL {
    self = [self initWithKernelcachePath:kernelcachePath resourceBundle:resourceBundle
                        dataDirectoryURL:dataDirectoryURL];
    if (self) {
        _offsetProfile = offsetProfile;
    }
    return self;
}

- (BOOL)isActive {
    return NO;
}

- (nullable RLXKernelAccessFailure *)buildFailure {
    return _buildFailure;
}

- (nullable RLXKernelOffsetProfile *)offsetProfile {
    return _offsetProfile;
}

/*
 * This project has no source of kernel access yet, so there is nothing to build on. With one,
 * this gets the offsets from the profile or from RLXXPFSession, and calls kernel_access_init
 * and then jbinfo_build in libjailbreak.
 */
- (int)build {
    _buildFailure = rlx_kernel_access_failure(@"kernel_access_source",
                                              ENOTSUP,
                                              @"This device does not provide kernel access.",
                                              NO,
                                              ^(RLXEngineDiagnostic *diagnostic) {
                                                  [diagnostic appendKey:@"access" boolValue:NO];
                                              });
    return ENOTSUP;
}

- (int)readKernelAtAddress:(uint64_t)address output:(void *)output size:(size_t)size {
    return ENOTSUP;
}

- (int)writeKernelAtAddress:(uint64_t)address input:(const void *)input size:(size_t)size {
    return ENOTSUP;
}

- (int)finalizeAccess {
    return EALREADY;
}

@end
