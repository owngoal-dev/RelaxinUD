//
//  RLXBootstrapRemover.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface RLXBootstrapRemover : NSObject

+ (nullable NSError *)removeBootstrapReportingRestoreFailure:(BOOL *)restoreFailureOut;
+ (int)runTrollStoreRemovalHelper;

@end

NS_ASSUME_NONNULL_END
