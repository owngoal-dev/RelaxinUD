//
//  RLXEngineTaskUpdate.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/**
 * Engine stages.
 *
 * Declaration order is not execution order. The stage table owns execution
 * order; Swift uses these values only to match updates within a running session.
 */
typedef NS_ENUM(NSInteger, RLXEngineStage) {
    RLXEngineStageTargetConfirmation,
    RLXEngineStageKernelCacheAcquisition,
    RLXEngineStageKernelCacheLayoutAnalysis,
    RLXEngineStageKernelAccessAcquisition,
    RLXEngineStagePrivilegeEscalation,
    RLXEngineStageBootstrapPreparation,
    RLXEngineStageBaseBinTrust,
    RLXEngineStageLaunchdHandoff,
    RLXEngineStageBootstrapRemoval,
    RLXEngineStageJailbreakdCheckin,
    RLXEngineStageSystemHookActivation,
    RLXEngineStageBootstrapFinalization,
    RLXEngineStageUserspaceReboot,
};

typedef NS_ENUM(NSInteger, RLXEngineTaskStatus) {
    RLXEngineTaskStatusRunning,
    RLXEngineTaskStatusSucceeded,
    RLXEngineTaskStatusFailed,
};

@interface RLXEngineTaskUpdate : NSObject

@property(nonatomic, readonly) RLXEngineStage stage;
@property(nonatomic, copy, readonly) NSString *message;
@property(nonatomic, readonly) NSUInteger position;
@property(nonatomic, readonly) NSUInteger count;
@property(nonatomic, readonly) RLXEngineTaskStatus status;

- (instancetype)initWithStage:(RLXEngineStage)stage
                      message:(NSString *)message
                     position:(NSUInteger)position
                        count:(NSUInteger)count
                       status:(RLXEngineTaskStatus)status NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;
+ (instancetype)new NS_UNAVAILABLE;

@end

typedef void (^RLXEngineTaskUpdateHandler)(RLXEngineTaskUpdate *update);

NS_ASSUME_NONNULL_END
