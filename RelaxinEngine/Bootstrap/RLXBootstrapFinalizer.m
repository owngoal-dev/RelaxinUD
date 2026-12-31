//
//  RLXBootstrapFinalizer.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXBootstrapFinalizer.h"
#import "RLXBootstrapFinalizationError.h"
#import "RLXBootstrapRootScanner.h"
#import "RLXBundledPackages.h"
#import "RLXPackageDatabase.h"

#import "Engine/RLXCommand.h"
#import "Engine/RLXEngineError.h"
#import "Log/RLXEngineLog.h"

#include <errno.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

#include <libjailbreak/jbroot.h>
#include <libjailbreak/util.h>

static const NSInteger RLXBootstrapInstallVersion = 2;

static void rlx_log_finalization(NSString *message) {
    rlx_engine_log(RLX_ENGINE_LOG_INFO, RLXBootstrapFinalizationLogCategory, message.UTF8String);
}

@interface RLXBootstrapFinalizer ()

@property(nonatomic, copy) NSString *root;

@end

@implementation RLXBootstrapFinalizer {
    NSBundle *_resourceBundle;
    NSURL *_temporaryDirectoryURL;
}

- (instancetype)initWithResourceBundle:(NSBundle *)resourceBundle
                 temporaryDirectoryURL:(NSURL *)temporaryDirectoryURL {
    self = [super init];
    if (self) {
        _resourceBundle = resourceBundle;
        _temporaryDirectoryURL = [temporaryDirectoryURL copy];
    }
    return self;
}

- (nullable NSError *)finalizeBootstrap {
    const char *root = get_jbroot();
    if (!root || root[0] != '/') {
        return rlx_finalization_error(@"resolve_jbroot", ENOENT, nil, nil);
    }
    self.root = @(root);

    NSFileManager *fileManager = NSFileManager.defaultManager;
    NSString *installedMarker = [self pathInRoot:RLXInstalledMarker];
    BOOL firstFinalization = ![fileManager fileExistsAtPath:installedMarker];
    rlx_log_finalization(
        [NSString stringWithFormat:@"begin route=%@ root=%@", firstFinalization ? @"initial" : @"update", self.root]);

    NSError *error = [RLXPackageDatabase recordFirmwareVersionInRoot:self.root];
    if (error) {
        return error;
    }

    error = firstFinalization ? [self installPackageManager] : [self updateBootstrapLinks];
    if (error) {
        return error;
    }

    error = [self updateBundledPackages];
    if (error) {
        return error;
    }

    error = [self refreshLibroot];
    if (error) {
        return error;
    }

    if (!firstFinalization) {
        [self refreshJailbreakApplications];
    }

    [[NSString stringWithFormat:@"%ld", (long)RLXBootstrapInstallVersion] writeToFile:installedMarker atomically:YES
                                                                             encoding:NSUTF8StringEncoding
                                                                                error:nil];

    rlx_log_finalization(@"bootstrap finalization completed");
    return nil;
}

/// Refreshes LaunchServices registrations after the root brand was re-randomized so
/// jailbreak apps point at the active root immediately after userspace reboot.
- (void)refreshJailbreakApplications {
    if ([NSFileManager.defaultManager fileExistsAtPath:[self pathInRoot:@"/.disable_auto_uicache"]]) {
        rlx_log_finalization(@"phase=refresh_apps skipped");
        return;
    }

    rlx_log_finalization(@"phase=refresh_apps begin");
    NSString *output = nil;
    int status = rlx_run_icli(@[ @"sb", @"uicache" ], &output);
    if (status != 0) {
        NSString *message = [NSString stringWithFormat:@"phase=refresh_apps status=%s output=%@; continuing",
                                                       jbstatus_string(status),
                                                       output ?: @""];
        rlx_engine_log(RLX_ENGINE_LOG_WARNING, RLXBootstrapFinalizationLogCategory, message.UTF8String);
        return;
    }
    rlx_log_finalization(@"phase=refresh_apps completed");
}

- (nullable NSError *)installPackageManager {
    rlx_log_finalization(@"phase=install_irisin begin");
    NSError *error = [RLXBundledPackages installPackageNamed:@"irisin" resourceBundle:_resourceBundle];
    if (!error) {
        error = [RLXBundledPackages writeIrisinRecommendationsWithResourceBundle:_resourceBundle];
    }
    if (!error) {
        error = [RLXBundledPackages writeIrisinBootstrapListWithResourceBundle:_resourceBundle];
    }
    if (error) {
        return error;
    }

    [NSFileManager.defaultManager removeItemAtPath:@"/var/mobile/Library/SplashBoard/Snapshots/wiki.qaq.irisin"
                                             error:nil];
    return nil;
}

/// Points links at the root's new path. The first packages bring the tools for it.
- (nullable NSError *)updateBootstrapLinks {
    rlx_log_finalization(@"phase=update_symlinks begin");
    for (NSString *path in @[ @"/bin/sh", @"/usr/bin/sh" ]) {
        int status = [self fixBootstrapSymlink:path];
        if (status != 0) {
            return rlx_finalization_error(@"fix_bootstrap_symlink",
                                          status,
                                          [NSString stringWithFormat:@"path=%@", path],
                                          nil);
        }
    }

    NSFileManager *fileManager = NSFileManager.defaultManager;
    if (![fileManager fileExistsAtPath:[self pathInRoot:@"/bin/sh"]]
        || ![fileManager fileExistsAtPath:[self pathInRoot:@"/usr/bin/find"]]) {
        rlx_log_finalization(@"phase=update_symlinks skipped, no shell or find yet");
        return nil;
    }
    int status = exec_cmd_trusted(JBROOT_PATH("/bin/sh"), "/usr/libexec/updatelinks.sh", NULL);
    if (status != 0) {
        return rlx_finalization_error(@"updatelinks", status, nil, nil);
    }
    return nil;
}

- (nullable NSError *)updateBundledPackages {
    BOOL installLibkrw = [RLXPackageDatabase shouldInstallPackage:@"libkrw0-dopamine" bundledVersion:@"0:2.0.6:compat"
                                                           inRoot:self.root];
    BOOL installBasebinLink = [RLXPackageDatabase shouldInstallPackage:@"dopamine-basebin-link" bundledVersion:@"1.0.0"
                                                                inRoot:self.root];

    rlx_log_finalization([NSString
        stringWithFormat:@"phase=bundled_packages libkrw=%d basebin_link=%d", installLibkrw, installBasebinLink]);

    if (installLibkrw) {
        NSError *error = [RLXBundledPackages installPackageNamed:@"libkrw-relaxin" resourceBundle:_resourceBundle];
        if (error) {
            return error;
        }
    }

    if (installBasebinLink) {
        NSFileManager *fileManager = NSFileManager.defaultManager;
        for (NSString *path in @[
                 @"/usr/bin/opainject",
                 @"/usr/bin/jbctl",
                 @"/usr/lib/libjailbreak.dylib",
                 @"/usr/bin/libjailbreak.dylib",
             ]) {
            NSString *rootPath = [self pathInRoot:path];
            if ([self fileOrSymlinkExistsAtPath:rootPath]) {
                [fileManager removeItemAtPath:rootPath error:nil];
            }
        }

        NSError *error = [RLXBundledPackages installPackageNamed:@"basebin-link" resourceBundle:_resourceBundle];
        if (error) {
            return error;
        }
    }
    return nil;
}

- (nullable NSError *)refreshLibroot {
    rlx_log_finalization(@"phase=refresh_libroot begin");
    NSFileManager *fileManager = NSFileManager.defaultManager;
    NSString *destination = [self pathInRoot:@"/usr/lib/libroot.dylib"];
    if ([self fileOrSymlinkExistsAtPath:destination]) {
        [fileManager removeItemAtPath:destination error:nil];
    }

    NSString *package = [_resourceBundle pathForResource:@"libroot" ofType:@"deb"];
    if (!package) {
        return rlx_finalization_error(@"locate_libroot_package", ENOENT, nil, nil);
    }

    NSError *underlying = nil;
    if (![fileManager createDirectoryAtURL:_temporaryDirectoryURL withIntermediateDirectories:YES attributes:nil
                                     error:&underlying]) {
        return rlx_finalization_error(@"create_libroot_staging", rlx_status_for_error(underlying), nil, underlying);
    }

    NSString *unpackedPath = [_temporaryDirectoryURL.path stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    NSString *output = nil;
    int status = rlx_run_icli(@[ @"pkg", @"extract", package, unpackedPath ], &output);
    if (status != 0) {
        return rlx_finalization_error(@"unpack_libroot", status, output, nil);
    }

    NSString *source = [unpackedPath stringByAppendingPathComponent:@"/var/jb/usr/lib/libroot.dylib"];
    if (![fileManager copyItemAtPath:source toPath:destination error:&underlying]) {
        return rlx_finalization_error(@"install_libroot", rlx_status_for_error(underlying), nil, underlying);
    }
    if (![fileManager removeItemAtPath:unpackedPath error:&underlying]) {
        return rlx_finalization_error(@"remove_libroot_staging", rlx_status_for_error(underlying), nil, underlying);
    }
    return nil;
}

- (int)fixBootstrapSymlink:(NSString *)path {
    NSString *rootPath = [self pathInRoot:path];
    struct stat attributes = {0};
    if (lstat(rootPath.fileSystemRepresentation, &attributes) != 0) {
        return errno == ENOENT ? 0 : errno;
    }
    if (!S_ISLNK(attributes.st_mode)) {
        return 0;
    }

    char targetBuffer[PATH_MAX + 1] = {0};
    ssize_t targetLength = readlink(rootPath.fileSystemRepresentation, targetBuffer, sizeof(targetBuffer) - 1);
    if (targetLength <= 0) {
        return errno ?: EIO;
    }
    if (targetBuffer[0] != '/') {
        return 0;
    }

    NSString *target = [@(targetBuffer) stringByStandardizingPath].stringByResolvingSymlinksInPath;
    NSRegularExpression *pattern = [NSRegularExpression
        regularExpressionWithPattern:@"^(?:/private)?/var/containers/Bundle/Application/" "\\.jbroot-[0-9A-Z]{16}(/.+)$"
                             options:0
                               error:nil];
    NSTextCheckingResult *match = [pattern firstMatchInString:target options:0 range:NSMakeRange(0, target.length)];
    if (!match || [match rangeAtIndex:1].location == NSNotFound) {
        return EINVAL;
    }

    NSString *suffix = [target substringWithRange:[match rangeAtIndex:1]];
    NSString *newTarget = [@".jbroot" stringByAppendingPathComponent:suffix];
    if (unlink(rootPath.fileSystemRepresentation) != 0) {
        return errno ?: EIO;
    }
    if (symlink(newTarget.fileSystemRepresentation, rootPath.fileSystemRepresentation) != 0) {
        return errno ?: EIO;
    }
    if (access(rootPath.fileSystemRepresentation, F_OK) != 0) {
        return errno ?: EIO;
    }
    return 0;
}

- (BOOL)fileOrSymlinkExistsAtPath:(NSString *)path {
    struct stat attributes = {0};
    return lstat(path.fileSystemRepresentation, &attributes) == 0;
}

- (NSString *)pathInRoot:(NSString *)path {
    return [self.root stringByAppendingPathComponent:path];
}

@end
