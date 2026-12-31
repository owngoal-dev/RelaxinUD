//
//  RLXBundledPackages.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXBundledPackages.h"
#import "RLXBootstrapFinalizationError.h"

#import "Engine/RLXCommand.h"
#import "Engine/RLXEngineError.h"

#include <errno.h>
#include <sys/stat.h>

#include <libjailbreak/jbroot.h>

@implementation RLXBundledPackages

+ (nullable NSError *)installPackageNamed:(NSString *)name resourceBundle:(NSBundle *)resourceBundle {
    NSString *package = [resourceBundle pathForResource:name ofType:@"deb"];
    if (!package) {
        return rlx_finalization_error(@"locate_package", ENOENT, [NSString stringWithFormat:@"package=%@", name], nil);
    }

    NSString *output = nil;
    int status = rlx_run_icli(@[ @"pkg", @"install", package ], &output);
    if (status != 0) {
        NSString *detail = [NSString stringWithFormat:@"package=%@\nicli_output=%@", name, output ?: @""];
        return rlx_finalization_error(@"install_package", status, detail, nil);
    }
    return nil;
}

+ (nullable NSError *)writeIrisinManagedPlistNamed:(NSString *)resourceName
                                    toRelativePath:(NSString *)relativePath
                                       locatePhase:(NSString *)locatePhase
                                         readPhase:(NSString *)readPhase
                                        writePhase:(NSString *)writePhase
                                        attrsPhase:(NSString *)attrsPhase
                                    resourceBundle:(NSBundle *)resourceBundle {
    NSString *destination = JBROOT_PATH(relativePath);
    if (!destination) {
        return rlx_finalization_error(locatePhase, ENOENT, nil, nil);
    }
    struct stat metadata = {0};
    if (lstat(destination.fileSystemRepresentation, &metadata) != 0) {
        return rlx_finalization_error(writePhase, errno ?: EIO, destination, nil);
    }
    if (!S_ISREG(metadata.st_mode)) {
        return rlx_finalization_error(writePhase, EINVAL, destination, nil);
    }

    NSString *source = [resourceBundle pathForResource:resourceName ofType:@"plist"];
    if (!source) {
        return rlx_finalization_error(locatePhase, ENOENT, resourceName, nil);
    }
    NSError *underlying = nil;
    NSData *data = [NSData dataWithContentsOfFile:source options:0 error:&underlying];
    if (!data) {
        return rlx_finalization_error(readPhase, rlx_status_for_error(underlying), source, underlying);
    }
    if (![data writeToFile:destination options:NSDataWritingAtomic error:&underlying]) {
        return rlx_finalization_error(writePhase, rlx_status_for_error(underlying), destination, underlying);
    }
    if (![NSFileManager.defaultManager setAttributes:@{
            NSFilePosixPermissions : @0644,
            NSFileOwnerAccountID : @0,
            NSFileGroupOwnerAccountID : @0,
        }
                                        ofItemAtPath:destination
                                               error:&underlying]) {
        return rlx_finalization_error(attrsPhase, rlx_status_for_error(underlying), destination, underlying);
    }
    return nil;
}

+ (nullable NSError *)writeIrisinRecommendationsWithResourceBundle:(NSBundle *)resourceBundle {
    return [self writeIrisinManagedPlistNamed:@"irisin-default-list-managed"
                               toRelativePath:@"/Applications/irisin.app/default-list-managed.plist"
                                  locatePhase:@"locate_repos"
                                    readPhase:@"read_repos"
                                   writePhase:@"write_repos"
                                   attrsPhase:@"set_repo_attrs"
                               resourceBundle:resourceBundle];
}

+ (nullable NSError *)writeIrisinBootstrapListWithResourceBundle:(NSBundle *)resourceBundle {
    return [self writeIrisinManagedPlistNamed:@"irisin-bootstrap-list-managed"
                               toRelativePath:@"/Applications/irisin.app/bootstrap-list-managed.plist"
                                  locatePhase:@"locate_bootstrap_list"
                                    readPhase:@"read_bootstrap_list"
                                   writePhase:@"write_bootstrap_list"
                                   attrsPhase:@"set_bootstrap_list_attrs"
                               resourceBundle:resourceBundle];
}

@end
