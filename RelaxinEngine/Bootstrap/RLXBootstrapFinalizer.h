//
//  RLXBootstrapFinalizer.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface RLXBootstrapFinalizer : NSObject

+ (nullable NSError *)installBundledPackageNamed:(NSString *)name resourceBundle:(NSBundle *)resourceBundle;
+ (nullable NSError *)writeIrisinRecommendationsWithResourceBundle:(NSBundle *)resourceBundle;
+ (nullable NSError *)writeIrisinBootstrapListWithResourceBundle:(NSBundle *)resourceBundle;

- (instancetype)initWithResourceBundle:(NSBundle *)resourceBundle
                 temporaryDirectoryURL:(NSURL *)temporaryDirectoryURL
                   skipsInitialPrompts:(BOOL)skipsInitialPrompts
                       defaultPassword:(nullable NSString *)defaultPassword NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;
+ (instancetype)new NS_UNAVAILABLE;

- (nullable NSError *)finalizeBootstrap;

@end

NS_ASSUME_NONNULL_END
