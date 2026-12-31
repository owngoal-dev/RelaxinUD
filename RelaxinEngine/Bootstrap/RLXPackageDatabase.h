//
//  RLXPackageDatabase.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// The status file of dpkg in a root.
@interface RLXPackageDatabase : NSObject

/// Lists iOS as the installed package firmware, which others depend on. The package
/// darwintools has a program for this, but Irisin has to be installed before it.
+ (nullable NSError *)recordFirmwareVersionInRoot:(NSString *)root;

/// Whether the package is missing, not fully installed, or older than the one in the app.
+ (BOOL)shouldInstallPackage:(NSString *)identifier bundledVersion:(NSString *)bundledVersion inRoot:(NSString *)root;

@end

NS_ASSUME_NONNULL_END
