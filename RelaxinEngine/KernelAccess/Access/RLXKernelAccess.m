//
//  RLXKernelAccess.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "KernelAccess/RLXKernelAccess.h"
#import "RLXKernelAccessFailure.h"
#import "RLXKernelAccessInternal.h"
#import "RLXRuntimeFirmwareExtraction.h"

#import "Diagnostic/RLXEngineDiagnostic.h"
#import "KernelAccess/Analysis/RLXKernelOffsetTable.h"
#import "KernelAccess/Analysis/RLXXPFSession.h"

#include <errno.h>
#include <libjailbreak/info.h>
#include <libjailbreak/kernel_access.h>
#include <libjailbreak/primitives.h>
#include <libjailbreak/status.h>

static NSArray<NSString *> *rlx_initial_xpf_sets(void) {
    return @[ @"translation" ];
}

static NSArray<NSString *> *rlx_full_xpf_sets(void) {
    return @[
        @"translation",
        @"physmap",
        @"struct",
        @"trustcache",
        @"sandbox",
        @"devmode",
        @"namecache",
    ];
}

@implementation RLXKernelAccess {
    RLXKernelOffsetProfile *_offsetProfile;
    NSBundle *_resourceBundle;
    NSURL *_dataDirectoryURL;
    RLXKernelAccessFailure *_buildFailure;
    BOOL _active;
}

- (instancetype)initWithKernelcachePath:(nullable NSString *)kernelcachePath
                         resourceBundle:(NSBundle *)resourceBundle
                       dataDirectoryURL:(NSURL *)dataDirectoryURL {
    self = [super init];
    if (self) {
        _kernelcachePath = [kernelcachePath copy];
        _resourceBundle = resourceBundle;
        _dataDirectoryURL = [dataDirectoryURL copy];
    }
    return self;
}

- (instancetype)initWithKernelcachePath:(nullable NSString *)kernelcachePath
                          offsetProfile:(nullable RLXKernelOffsetProfile *)offsetProfile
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
    return _active;
}

- (nullable RLXKernelAccessFailure *)buildFailure {
    return _buildFailure;
}

- (nullable RLXKernelOffsetProfile *)offsetProfile {
    return _offsetProfile;
}

- (int)build {
    if (_active) {
        _buildFailure = rlx_kernel_access_failure(@"precondition",
                                                  EALREADY,
                                                  @"Kernel access is already open.",
                                                  NO,
                                                  ^(RLXEngineDiagnostic *diagnostic) {
                                                      [diagnostic appendKey:@"access" boolValue:YES];
                                                  });
        return EALREADY;
    }

    _buildFailure = nil;

    NSString *kernelcachePath = _kernelcachePath;
    BOOL hasResourceBundle = _resourceBundle != nil;
    xpc_object_t profileOffsets = _offsetProfile.offsets;
    BOOL hasProfile = profileOffsets != nil;
    BOOL hasKernelcache = kernelcachePath.length > 0;
    if (!hasProfile && (!hasKernelcache || !hasResourceBundle)) {
        _buildFailure = rlx_kernel_access_failure(@"kernel_layout_source",
                                                  EINVAL,
                                                  @"Neither a kernelcache nor a bundled offset profile is available.",
                                                  NO,
                                                  ^(RLXEngineDiagnostic *diagnostic) {
                                                      [diagnostic appendKey:@"kernelcache"
                                                                      value:kernelcachePath
                                                                   fallback:@"missing"];
                                                      [diagnostic appendKey:@"offset_table" boolValue:hasProfile];
                                                      [diagnostic appendKey:@"resource_bundle"
                                                                  boolValue:hasResourceBundle];
                                                  });
        return EINVAL;
    }

    struct kernel_access_source source = {0};
    int status = kernel_access_open_vmapple(&source);
    if (status != 0) {
        NSString *reason = status == ENOTSUP
            ? @"This device does not provide kernel access."
            : [NSString stringWithFormat:@"Could not open virtual machine kernel access: %s.", jbstatus_string(status)];
        _buildFailure = rlx_kernel_access_failure(@"kernel_access_source",
                                                  status,
                                                  reason,
                                                  NO,
                                                  ^(RLXEngineDiagnostic *diagnostic) {
                                                      [diagnostic appendKey:@"access" boolValue:NO];
                                                  });
        return status;
    }

    xpc_object_t initialOffsets = nil;
    if (hasProfile) {
        initialOffsets = profileOffsets;
    } else {
        RLXKernelAccessFailure *sessionFailure = nil;
        initialOffsets = [RLXXPFSession offsetsOfKernelcacheAtPath:_kernelcachePath
                                                          SPTMPath:nil
                                                           TXMPath:nil
                                                              sets:rlx_initial_xpf_sets()
                                                    resourceBundle:_resourceBundle
                                                           failure:&sessionFailure];
        if (!initialOffsets) {
            if (source.close) {
                source.close();
            }
            _buildFailure = sessionFailure
                ? [sessionFailure failureByFoldingIntoKernelAccessBuild]
                : rlx_kernel_access_failure(@"analyze_kernelcache",
                                            ENOTSUP,
                                            @"Kernelcache translation analysis failed.",
                                            NO,
                                            nil);
            return _buildFailure.status ?: ENOTSUP;
        }
    }

    const char *failedField = NULL;
    status = kernel_access_init(&source, initialOffsets, &failedField);
    if (status != 0) {
        NSString *fieldName = failedField ? @(failedField) : nil;
        NSString *reason = fieldName
            ? [NSString stringWithFormat:@"Kernel access initialization failed at %@: %s.",
                                         fieldName,
                                         jbstatus_string(status)]
            : [NSString stringWithFormat:@"Kernel access initialization failed: %s.", jbstatus_string(status)];
        _buildFailure = rlx_kernel_access_failure(@"kernel_access_init",
                                                  status,
                                                  reason,
                                                  NO,
                                                  ^(RLXEngineDiagnostic *diagnostic) {
                                                      if (fieldName) {
                                                          [diagnostic appendKey:@"field" value:fieldName];
                                                      }
                                                      [diagnostic appendKey:@"kernel_base" hex64Value:source.kernelBase];
                                                      if (source.kernelSlide) {
                                                          [diagnostic appendKey:@"kernel_slide"
                                                                     hex64Value:source.kernelSlide];
                                                      }
                                                  });
        return status;
    }

    xpc_object_t fullOffsets = initialOffsets;
    if (!hasProfile) {
        RLXRuntimeFirmwareImages *firmwareImages = nil;
        uint64_t sptmArgs = xpc_dictionary_get_uint64(initialOffsets, jbinfo_name(kernelSymbol.sptm_args));
        if (sptmArgs != 0) {
            if (!_dataDirectoryURL) {
                kernel_access_deinit();
                _buildFailure = rlx_kernel_access_failure(@"runtime_firmware_extraction",
                                                          EINVAL,
                                                          @"Runtime firmware extraction requires a data directory.",
                                                          NO,
                                                          ^(RLXEngineDiagnostic *diagnostic) {
                                                              [diagnostic appendKey:@"sptm_args" hex64Value:sptmArgs];
                                                              [diagnostic appendKey:@"data_directory" boolValue:NO];
                                                          });
                return EINVAL;
            }
            NSString *extractOperation = nil;
            int extractStatus = 0;
            firmwareImages = rlx_extract_runtime_firmware_images(sptmArgs,
                                                                 _dataDirectoryURL,
                                                                 &extractOperation,
                                                                 &extractStatus);
            if (!firmwareImages) {
                kernel_access_deinit();
                int failureStatus = extractStatus ?: EIO;
                NSString *operation = extractOperation ?: @"extract_runtime_firmware";
                NSString *reason = [NSString stringWithFormat:@"Runtime firmware extraction failed at %@: %s.",
                                                              operation,
                                                              jbstatus_string(failureStatus)];
                _buildFailure = rlx_kernel_access_failure(@"runtime_firmware_extraction",
                                                          failureStatus,
                                                          reason,
                                                          NO,
                                                          ^(RLXEngineDiagnostic *diagnostic) {
                                                              [diagnostic appendKey:@"operation" value:operation];
                                                              [diagnostic appendKey:@"sptm_args" hex64Value:sptmArgs];
                                                          });
                return failureStatus;
            }
        }

        RLXKernelAccessFailure *sessionFailure = nil;
        fullOffsets = [RLXXPFSession offsetsOfKernelcacheAtPath:_kernelcachePath
                                                       SPTMPath:firmwareImages.SPTMPath
                                                        TXMPath:firmwareImages.TXMPath
                                                           sets:rlx_full_xpf_sets()
                                                 resourceBundle:_resourceBundle
                                                        failure:&sessionFailure];
        if (!fullOffsets) {
            kernel_access_deinit();
            _buildFailure = sessionFailure
                ? [sessionFailure failureByFoldingIntoKernelAccessBuild]
                : rlx_kernel_access_failure(@"analyze_kernelcache",
                                            ENOTSUP,
                                            @"Kernelcache full analysis failed.",
                                            NO,
                                            nil);
            return _buildFailure.status ?: ENOTSUP;
        }
    }

    failedField = NULL;
    status = jbinfo_build(fullOffsets, &failedField);
    if (status != 0) {
        kernel_access_deinit();
        NSString *fieldName = failedField ? @(failedField) : nil;
        NSString *reason = fieldName
            ? [NSString stringWithFormat:@"Kernel layout validation failed at %@: %s.",
                                         fieldName,
                                         jbstatus_string(status)]
            : [NSString stringWithFormat:@"Kernel layout validation failed: %s.", jbstatus_string(status)];
        _buildFailure = rlx_kernel_access_failure(@"kernel_layout",
                                                  status,
                                                  reason,
                                                  NO,
                                                  ^(RLXEngineDiagnostic *diagnostic) {
                                                      if (fieldName) {
                                                          [diagnostic appendKey:@"field" value:fieldName];
                                                      }
                                                      [diagnostic appendKey:@"offset_table" boolValue:hasProfile];
                                                  });
        return status;
    }

    _active = YES;
    return 0;
}

- (int)readKernelAtAddress:(uint64_t)address output:(void *)output size:(size_t)size {
    if (!_active) {
        return ENOTSUP;
    }
    if (size > 0 && !output) {
        return EINVAL;
    }
    if (size == 0) {
        return 0;
    }
    int status = kreadbuf(address, output, size);
    return status < 0 ? EIO : status;
}

- (int)writeKernelAtAddress:(uint64_t)address input:(const void *)input size:(size_t)size {
    if (!_active) {
        return ENOTSUP;
    }
    if (size > 0 && !input) {
        return EINVAL;
    }
    if (size == 0) {
        return 0;
    }
    int status = kwritebuf(address, input, size);
    return status < 0 ? EIO : status;
}

- (int)finalizeAccess {
    if (!_active) {
        return EALREADY;
    }
    kernel_access_deinit();
    _active = NO;
    return 0;
}

- (void)dealloc {
    if (_active) {
        kernel_access_deinit();
        _active = NO;
    }
}

@end
