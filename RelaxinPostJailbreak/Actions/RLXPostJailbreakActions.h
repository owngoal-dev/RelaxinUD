//
//  RLXPostJailbreakActions.h
//  RelaxinPostJailbreak
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

#pragma GCC visibility push(hidden)

int RLXPostJailbreakRestartSpringBoard(NSString *_Nullable __strong *_Nullable failurePhase);
int RLXPostJailbreakRestartUserspace(NSBundle *resourceBundle,
                                     BOOL darkAppearance,
                                     NSString *_Nullable __strong *_Nullable failurePhase);
int RLXPostJailbreakRefreshApps(NSString *_Nullable __strong *_Nullable failurePhase);
int RLXPostJailbreakResetMobilePassword(NSBundle *resourceBundle, NSString *_Nullable __strong *_Nullable failurePhase);
int RLXPostJailbreakRemove(NSString *_Nullable __strong *_Nullable failurePhase);
int RLXPostJailbreakRestartDevice(NSString *_Nullable __strong *_Nullable failurePhase);
int RLXPostJailbreakUpdateBaseBin(NSBundle *resourceBundle, NSString *_Nullable __strong *_Nullable failurePhase);

#pragma GCC visibility pop

NS_ASSUME_NONNULL_END
