//
//  RLXEngine+Actions.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <RelaxinEngine/RLXEngine.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, RLXEngineAction) {
    RLXEngineActionRestartSpringBoard,
    RLXEngineActionRestartUserspace,
    RLXEngineActionRefreshJailbreakApps,
    RLXEngineActionResetJailbreakPassword,
    RLXEngineActionRemoveJailbreak,
    RLXEngineActionReinstallIrisin,
};

typedef void (^RLXEngineOutputHandler)(NSString *message);

typedef NSString *RLXEngineActionArgumentKey NS_TYPED_EXTENSIBLE_ENUM;

FOUNDATION_EXPORT RLXEngineActionArgumentKey const RLXEngineActionArgumentBootLogoDarkAppearanceKey;

@interface RLXEngine (Actions)

- (void)performAction:(RLXEngineAction)action
             arguments:(nullable NSDictionary<RLXEngineActionArgumentKey, NSString *> *)arguments
         outputHandler:(nullable RLXEngineOutputHandler)outputHandler
    completionCallback:(nullable RLXEngineCompletionHandler)completionCallback
    NS_SWIFT_NAME(perform(action:arguments:output:completion:));

@end

NS_ASSUME_NONNULL_END
