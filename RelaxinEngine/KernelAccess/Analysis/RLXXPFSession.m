//
//  RLXXPFSession.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXXPFSession.h"

#import "Diagnostic/RLXEngineDiagnostic.h"
#import "KernelAccess/Access/RLXKernelAccessFailure.h"
#import "Log/RLXEngineLog.h"

#import <libjailbreak/info.h>
#import <xpf/xpf.h>

#include <dlfcn.h>

static BOOL rlx_xpf_kernel_matches_compiled_architecture(BOOL arm64eKernel) {
#if defined(__arm64e__)
    return arm64eKernel;
#else
    return !arm64eKernel;
#endif
}

/* Takes over the reference that XPF returns, so that ARC releases it. */
static xpc_object_t rlx_xpf_take(xpc_object_t object) {
    if (object)
        (void)CFBridgingRelease((__bridge CFTypeRef)object);
    return object;
}

/*
 * Every patchfinder failure reports the same stage; `details` appends what this
 * one knows, through the builder rather than as pre-rendered text.
 *
 * The session says nothing about whether the kernel is dirty. On its own it is
 * not — it opens a file and reads it — and whether the run around it left the
 * kernel modified is the caller's fact, folded in on receipt.
 */
static RLXKernelAccessFailure *rlx_xpf_failure(NSString *description,
                                               NSString *reason,
                                               RLXKernelAccessDiagnosticDetails details) {
    RLXEngineDiagnostic *built = [RLXEngineDiagnostic diagnosticWithStage:@"analyze_kernelcache"];
    details(built);
    // clang-format off
    return [RLXKernelAccessFailure
        failureWithKind:RLXKernelAccessFailureKindAccessUnavailable
                 status:0
            description:description
          failureReason:reason
     recoverySuggestion:@"Verify the bundled libchoma/libxpf pair and the acquired kernelcache."
             diagnostic:built];
    // clang-format on
}

@implementation RLXXPFSession {
    void *_chomaHandle;
    void *_xpfHandle;
    BOOL _started;
}

- (nullable instancetype)initWithKernelcachePath:(NSString *)kernelcachePath
                                        SPTMPath:(NSString *)SPTMPath
                                         TXMPath:(NSString *)TXMPath
                                  resourceBundle:(NSBundle *)resourceBundle
                                         failure:(RLXKernelAccessFailure *_Nullable *_Nullable)failure {
    self = [super init];
    if (!self) {
        return nil;
    }

    NSString *chomaPath = [resourceBundle pathForResource:@"libchoma" ofType:@"dylib"];
    NSString *xpfPath = [resourceBundle pathForResource:@"libxpf" ofType:@"dylib"];
    if (!chomaPath || !xpfPath) {
        if (failure) {
            *failure = rlx_xpf_failure(@"The bundled patchfinder libraries are unavailable.",
                                       @"libchoma.dylib or libxpf.dylib is missing from the resource bundle.",
                                       ^(RLXEngineDiagnostic *diagnostic) {
                                           [diagnostic appendKey:@"bundle" value:resourceBundle.bundlePath];
                                           [diagnostic appendKey:@"libchoma" value:chomaPath fallback:@"missing"];
                                           [diagnostic appendKey:@"libxpf" value:xpfPath fallback:@"missing"];
                                       });
        }
        return nil;
    }

    _chomaHandle = dlopen(chomaPath.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL);
    if (!_chomaHandle) {
        NSString *reason = [NSString stringWithUTF8String:dlerror() ?: "unknown dlopen error"];
        if (failure) {
            *failure = rlx_xpf_failure(@"The bundled ChOma library could not be loaded.",
                                       reason,
                                       ^(RLXEngineDiagnostic *diagnostic) {
                                           [diagnostic appendKey:@"library" value:@"libchoma"];
                                           [diagnostic appendKey:@"path" value:chomaPath];
                                       });
        }
        return nil;
    }

    _xpfHandle = dlopen(xpfPath.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL);
    if (!_xpfHandle) {
        NSString *reason = [NSString stringWithUTF8String:dlerror() ?: "unknown dlopen error"];
        if (failure) {
            *failure = rlx_xpf_failure(@"The bundled XPF library could not be loaded.",
                                       reason,
                                       ^(RLXEngineDiagnostic *diagnostic) {
                                           [diagnostic appendKey:@"library" value:@"libxpf"];
                                           [diagnostic appendKey:@"path" value:xpfPath];
                                       });
        }
        [self closeLibraries];
        return nil;
    }

    _started = YES;
    if (xpf_start_with_image_paths(kernelcachePath.fileSystemRepresentation,
                                   SPTMPath.fileSystemRepresentation,
                                   TXMPath.fileSystemRepresentation)
        != 0) {
        NSString *reason = [self currentXPFError];
        if (failure) {
            *failure = rlx_xpf_failure(@"The kernelcache could not be opened by XPF.",
                                       reason,
                                       ^(RLXEngineDiagnostic *diagnostic) {
                                           [diagnostic appendKey:@"kernelcache" value:kernelcachePath];
                                           [diagnostic appendKey:@"sptm" value:SPTMPath fallback:@"unused"];
                                           [diagnostic appendKey:@"txm" value:TXMPath fallback:@"unused"];
                                           [diagnostic appendKey:@"xpf_start" boolValue:NO];
                                       });
        }
        [self stopAndClose];
        return nil;
    }

    return self;
}

- (NSString *)currentXPFError {
    const char *message = xpf_get_error();
    return message ? [NSString stringWithUTF8String:message] : @"XPF did not provide an error message.";
}

- (nullable xpc_object_t)offsetsForSets:(NSArray<NSString *> *)requestedSets
                                failure:(RLXKernelAccessFailure *_Nullable *_Nullable)failure {
    if (!rlx_xpf_kernel_matches_compiled_architecture(gXPF.kernelIsArm64e)) {
        if (failure) {
            *failure = rlx_xpf_failure(@"The kernelcache does not fit this device.",
                                       @"Its architecture is not the one that the app runs with.",
                                       ^(RLXEngineDiagnostic *diagnostic) {
                                           [diagnostic appendKey:@"arm64e" boolValue:gXPF.kernelIsArm64e];
                                           [diagnostic appendKey:@"xnu" value:@(gXPF.xnuBuild ?: "")
                                                        fallback:@"unknown"];
                                       });
        }
        return nil;
    }

    NSArray<NSString *> *sets = requestedSets;
    if (gXPF.isSPTMDevice) {
        sets = [sets arrayByAddingObjectsFromArray:@[ @"sptm", @"sptm_physmap" ]];
    }
    const char *names[sets.count + 1];
    for (NSUInteger index = 0; index < sets.count; index++) {
        names[index] = sets[index].UTF8String;
    }
    names[sets.count] = NULL;
    // XPF returns a reference that ARC does not know about.
    xpc_object_t offsets = rlx_xpf_take(xpf_construct_offset_dictionary(names));
    if (!offsets) {
        if (failure) {
            *failure = rlx_xpf_failure(@"A required kernelcache value could not be resolved.",
                                       [self currentXPFError],
                                       ^(RLXEngineDiagnostic *diagnostic) {
                                           [diagnostic appendKey:@"sets" value:[sets componentsJoinedByString:@","]];
                                       });
        }
        return nil;
    }

    const char *surfaceNames[] = {"IOSurface", NULL};
    xpc_object_t surface = rlx_xpf_take(xpf_construct_offset_dictionary(surfaceNames));
    if (surface) {
        xpc_dictionary_apply(surface, ^bool(const char *key, xpc_object_t value) {
            xpc_dictionary_set_value(offsets, key, value);
            return true;
        });
    } else {
        [self logMissingSupplement:@"IOSurface kalloc"];
    }
    if (gXPF.txm) {
        xpf_clear_error();
        uint64_t storage = xpf_item_resolve(jbinfo_name(kernelSymbol.txm_developer_mode_storage));
        if (storage) {
            xpc_dictionary_set_uint64(offsets, jbinfo_name(kernelSymbol.txm_developer_mode_storage), storage);
        } else {
            [self logMissingSupplement:@"TXM Developer Mode"];
        }
    }

    xpc_dictionary_set_uint64(offsets, jbinfo_name(kernelConstant.staticBase), gXPF.kernelBase);
    if (gXPF.sptm)
        xpc_dictionary_set_uint64(offsets, jbinfo_name(kernelConstant.staticSptmBase), gXPF.sptmBase);
    if (gXPF.txm)
        xpc_dictionary_set_uint64(offsets, jbinfo_name(kernelConstant.staticTxmBase), gXPF.txmBase);
    return offsets;
}

- (void)logMissingSupplement:(NSString *)name {
    NSString *message = [NSString stringWithFormat:@"%@ unavailable: %@", name, [self currentXPFError]];
    rlx_engine_log(RLX_ENGINE_LOG_WARNING, "RLXKernelAccess", message.UTF8String);
}

- (void)stopAndClose {
    if (_started) {
        xpf_stop();
        _started = NO;
    }
    [self closeLibraries];
}

- (void)closeLibraries {
    if (_xpfHandle) {
        dlclose(_xpfHandle);
        _xpfHandle = NULL;
    }
    if (_chomaHandle) {
        dlclose(_chomaHandle);
        _chomaHandle = NULL;
    }
}

- (void)dealloc {
    [self stopAndClose];
}

/*
 * The log category stays "RLXKernelAccess" even though the code moved here:
 * category strings cross into the Swift app's log and are part of the contract.
 */
+ (nullable xpc_object_t)offsetsOfKernelcacheAtPath:(NSString *)kernelcachePath
                                           SPTMPath:(NSString *)SPTMPath
                                            TXMPath:(NSString *)TXMPath
                                               sets:(NSArray<NSString *> *)sets
                                     resourceBundle:(NSBundle *)resourceBundle
                                            failure:(RLXKernelAccessFailure *_Nullable *_Nullable)failureOut {
    RLXKernelAccessFailure *failure = nil;
    RLXXPFSession *session = [[RLXXPFSession alloc] initWithKernelcachePath:kernelcachePath SPTMPath:SPTMPath
                                                                    TXMPath:TXMPath
                                                             resourceBundle:resourceBundle
                                                                    failure:&failure];
    xpc_object_t offsets = [session offsetsForSets:sets failure:&failure];
    [session stopAndClose];
    if (!offsets) {
        rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXKernelAccess", failure.failureDescription.UTF8String);
        if (failureOut) {
            *failureOut = failure;
        }
    }
    return offsets;
}

@end
