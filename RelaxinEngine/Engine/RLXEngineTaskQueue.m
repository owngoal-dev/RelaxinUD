//
//  RLXEngineTaskQueue.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXEngineTaskQueue.h"

#import "Diagnostic/RLXEngineDiagnostic.h"
#import "Log/RLXEngineLog.h"
#import "RLXEngineError.h"
#import "RLXEngineRunContext.h"
#import "RLXEngineTask.h"

#include <errno.h>

#include <libjailbreak/status.h>

/// Diagnostic fields the queue contributes after a stage fails.
static NSString *const kKernelAccessFinalizePhase = @"kernel_access_finalize";
static NSString *const kCleanupStatusKey = @"cleanup_status";
static NSString *const kKernelStateMayBeDirtyKey = @"kernel_state_may_be_dirty";

@interface RLXEngineTaskQueue ()

- (void)executeTasks:(NSArray<RLXEngineTask *> *)tasks
       updateHandler:(nullable RLXEngineTaskUpdateHandler)updateHandler
          completion:(nullable RLXEngineCompletionHandler)completion;
- (void)publishUpdate:(RLXEngineTaskUpdate *)update updateHandler:(nullable RLXEngineTaskUpdateHandler)updateHandler;
- (NSError *)errorBySettingFailureStage:(RLXEngineStage)stage
                               position:(NSUInteger)position
                                  count:(NSUInteger)count
                               forError:(NSError *)error;
- (nullable NSError *)errorByFinalizingKernelAccessForContext:(RLXEngineRunContext *)context
                                                        error:(nullable NSError *)error;

@end

@implementation RLXEngineTaskQueue {
    dispatch_queue_t _queue;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        dispatch_queue_attr_t attributes
            = dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL_WITH_AUTORELEASE_POOL,
                                                      QOS_CLASS_DEFAULT,
                                                      0);
        _queue = dispatch_queue_create("com.aapl.relaxin.engine.tasks", attributes);
    }
    return self;
}

- (void)enqueueTasks:(NSArray<RLXEngineTask *> *)tasks
       updateHandler:(RLXEngineTaskUpdateHandler)updateHandler
          completion:(RLXEngineCompletionHandler)completion {
    NSArray<RLXEngineTask *> *taskSnapshot = [tasks copy];
    dispatch_async(_queue, ^{
        [self executeTasks:taskSnapshot updateHandler:updateHandler completion:completion];
    });
}

- (void)executeTasks:(NSArray<RLXEngineTask *> *)tasks
       updateHandler:(RLXEngineTaskUpdateHandler)updateHandler
          completion:(RLXEngineCompletionHandler)completion {
    NSUInteger taskCount = tasks.count;
    NSError *runError = nil;
    for (NSUInteger taskIndex = 0; taskIndex < taskCount; taskIndex++) {
        RLXEngineTask *task = tasks[taskIndex];
        NSUInteger position = taskIndex + 1;
        NSString *stageDescription = [NSString
            stringWithFormat:@"[%lu/%lu] %@", (unsigned long)position, (unsigned long)taskCount, task.name];
        RLXEngineTaskUpdate *runningUpdate = [[RLXEngineTaskUpdate alloc] initWithStage:task.stage message:task.name
                                                                               position:position
                                                                                  count:taskCount
                                                                                 status:RLXEngineTaskStatusRunning];
        [self publishUpdate:runningUpdate updateHandler:updateHandler];
        NSError *error = [task execute];
        if (error) {
            runError = [self errorBySettingFailureStage:task.stage position:position count:taskCount forError:error];
            rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXEngine", stageDescription.UTF8String);
            RLXEngineTaskUpdate *failedUpdate = [[RLXEngineTaskUpdate alloc] initWithStage:task.stage message:task.name
                                                                                  position:position
                                                                                     count:taskCount
                                                                                    status:RLXEngineTaskStatusFailed];
            [self publishUpdate:failedUpdate updateHandler:updateHandler];
            break;
        }

        rlx_engine_log(RLX_ENGINE_LOG_INFO, "RLXEngine", stageDescription.UTF8String);
        RLXEngineTaskUpdate *succeededUpdate = [[RLXEngineTaskUpdate alloc] initWithStage:task.stage message:task.name
                                                                                 position:position
                                                                                    count:taskCount
                                                                                   status:RLXEngineTaskStatusSucceeded];
        [self publishUpdate:succeededUpdate updateHandler:updateHandler];
    }

    RLXEngineRunContext *context = tasks.firstObject.context;
    if (context)
        runError = [self errorByFinalizingKernelAccessForContext:context error:runError];
    if (runError) {
        rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXEngine", runError.localizedDescription.UTF8String);
        NSString *diagnostic = runError.userInfo[RLXEngineDiagnosticKey];
        if (diagnostic)
            rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXEngine", diagnostic.UTF8String);
    }
    if (completion) {
        dispatch_async(dispatch_get_main_queue(), ^{
            completion(runError);
        });
    }
}

- (nullable NSError *)errorByFinalizingKernelAccessForContext:(RLXEngineRunContext *)context
                                                        error:(nullable NSError *)error {
    int status = 0;
    if (![context finalizeKernelAccessReturningStatus:&status]) {
        return error;
    }
    [context discardKernelAccess];
    if (status == 0 || status == EALREADY) {
        rlx_engine_log(RLX_ENGINE_LOG_INFO,
                       "RLXEngine",
                       status == 0 ? "kernel access finalized at run end"
                                   : "kernel access was already inactive at run end");
        if (!error || status == EALREADY) {
            return error;
        }

        // Finalization restores only kernel-access-owned state. Other stages
        // may have left independent mutations, such as a signed trust cache
        // carrier that failed restoration, so preserve their dirty reports.
        RLXEngineDiagnostic *diagnostic = [RLXEngineError diagnosticFromError:error];
        BOOL kernelAccessFailure = [error.domain isEqualToString:RLXEngineErrorDomain]
            && (error.code == RLXEngineErrorCodeKernelAccessUnavailable
                || error.code == RLXEngineErrorCodePrivilegeEscalationFailed);
        if (kernelAccessFailure) {
            [diagnostic setBoolValue:NO forEveryKey:kKernelStateMayBeDirtyKey];
        }
        [diagnostic appendPhase:kKernelAccessFinalizePhase];
        [diagnostic appendKey:kCleanupStatusKey integerValue:0];
        return [RLXEngineError errorFromError:error
                             revisingUserInfo:^(NSMutableDictionary<NSErrorUserInfoKey, id> *userInfo) {
                                 userInfo[RLXEngineDiagnosticKey] = diagnostic.renderedValue;
                             }];
    }

    NSString *message = [NSString
        stringWithFormat:@"kernel access finalization failed at run end status=%s", jbstatus_string(status)];
    rlx_engine_log(RLX_ENGINE_LOG_ERROR, "RLXEngine", message.UTF8String);

    if (!error) {
        RLXEngineDiagnostic *diagnostic = [RLXEngineDiagnostic diagnostic];
        [diagnostic appendPhase:kKernelAccessFinalizePhase];
        [diagnostic appendKey:kCleanupStatusKey integerValue:status];
        [diagnostic appendKernelStateMayBeDirty:YES];
        return [RLXEngineError errorWithCode:RLXEngineErrorCodeKernelAccessUnavailable
                                 description:@"Kernel access finalization failed."
                               failureReason:message
                          recoverySuggestion:@"Reboot the device before starting another jailbreak run."
                                  diagnostic:diagnostic];
    }

    /*
     * Cleanup failed, so whatever the stage reported about kernel state is now
     * superseded: the field is appended rather than rewritten, because both the
     * stage's claim and this outcome are part of the record.
     */
    RLXEngineDiagnostic *diagnostic = [RLXEngineError diagnosticFromError:error];
    [diagnostic appendPhase:kKernelAccessFinalizePhase];
    [diagnostic appendKey:kCleanupStatusKey integerValue:status];
    [diagnostic appendKernelStateMayBeDirty:YES];
    return [RLXEngineError errorFromError:error revisingUserInfo:^(
                                                    NSMutableDictionary<NSErrorUserInfoKey, id> *userInfo) {
        userInfo[RLXEngineDiagnosticKey] = diagnostic.renderedValue;
        userInfo[NSLocalizedRecoverySuggestionErrorKey] = @"Reboot the device before starting another jailbreak run.";
    }];
}

- (void)publishUpdate:(RLXEngineTaskUpdate *)update updateHandler:(RLXEngineTaskUpdateHandler)updateHandler {
    if (!updateHandler) {
        return;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        updateHandler(update);
    });
}

- (NSError *)errorBySettingFailureStage:(RLXEngineStage)stage
                               position:(NSUInteger)position
                                  count:(NSUInteger)count
                               forError:(NSError *)error {
    NSMutableDictionary<NSErrorUserInfoKey, id> *userInfo = [error.userInfo mutableCopy]
        ?: [NSMutableDictionary dictionary];
    userInfo[RLXEngineFailureStageKey] = @(stage);
    userInfo[RLXEngineFailureTaskPositionKey] = @(position);
    userInfo[RLXEngineFailureTaskCountKey] = @(count);
    return [NSError errorWithDomain:error.domain code:error.code userInfo:userInfo];
}

@end
