//
//  RLXBundledPackages.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// The packages that ship in the app, and the lists that Irisin reads. All of it goes to the active root.
@interface RLXBundledPackages : NSObject

+ (nullable NSError *)installPackageNamed:(NSString *)name resourceBundle:(NSBundle *)resourceBundle;
+ (nullable NSError *)writeIrisinRecommendationsWithResourceBundle:(NSBundle *)resourceBundle;
+ (nullable NSError *)writeIrisinBootstrapListWithResourceBundle:(NSBundle *)resourceBundle;

@end

NS_ASSUME_NONNULL_END
