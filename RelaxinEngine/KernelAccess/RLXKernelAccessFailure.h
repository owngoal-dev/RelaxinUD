//
//  RLXKernelAccessFailure.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import <Foundation/Foundation.h>

@class RLXEngineDiagnostic;

NS_ASSUME_NONNULL_BEGIN

/**
 * Which of this layer's contracts the failure belongs to.
 *
 * KernelAccess sits below Engine and cannot name `RLXEngineErrorCode`, so it
 * states the kind in its own terms and the kernel stages map it one to one.
 *
 * There is deliberately no separate kind for the patchfinder. Everything the
 * XPF session reports reaches exactly one caller — the kernel-access build —
 * and one caller with one cleanup behaviour should not produce two engine error
 * codes depending on which branch inside it failed. The session states the
 * facts; `-failureByFoldingIntoKernelAccessBuild` is where the build says what
 * they mean for it.
 */
typedef NS_ENUM(NSInteger, RLXKernelAccessFailureKind) {
    RLXKernelAccessFailureKindAccessUnavailable,
    RLXKernelAccessFailureKindPrivilegeEscalation,
};

/**
 * Appends what one failure knows, on top of the fields its factory has already
 * opened.
 *
 * Taking a block rather than a rendered string keeps the ordering with the
 * factory and the `key=value` rendering in RLXEngineDiagnostic, instead of
 * putting the diagnostic format in every call site.
 */
typedef void (^RLXKernelAccessDiagnosticDetails)(RLXEngineDiagnostic *diagnostic);

/// An immutable statement of one failure: everything the stage above needs to
/// build an engine error, and nothing about how that error is shaped.
@interface RLXKernelAccessFailure : NSObject

@property(nonatomic, readonly) RLXKernelAccessFailureKind kind;
/// errno-style, or zero when the failure has no status of its own.
@property(nonatomic, readonly) int status;
@property(nonatomic, readonly, copy) NSString *failureDescription;
@property(nonatomic, readonly, copy, nullable) NSString *failureReason;
@property(nonatomic, readonly, copy) NSString *recoverySuggestion;
@property(nonatomic, readonly, strong) RLXEngineDiagnostic *diagnostic;

+ (instancetype)failureWithKind:(RLXKernelAccessFailureKind)kind
                         status:(int)status
                    description:(NSString *)description
                  failureReason:(nullable NSString *)failureReason
             recoverySuggestion:(NSString *)recoverySuggestion
                     diagnostic:(RLXEngineDiagnostic *)diagnostic;

/**
 * Restates a failure as one the kernel-access build reports.
 *
 * The build never writes to the kernel, so any failure folded into it appends
 * `kernel_state_may_be_dirty=false` and attaches the non-reboot recovery
 * suggestion.
 *
 * Takes over the receiver's diagnostic rather than copying it; a failure is
 * built once and consumed once, and the receiver is dropped here.
 */
- (RLXKernelAccessFailure *)failureByFoldingIntoKernelAccessBuild;

- (instancetype)init NS_UNAVAILABLE;

@end

/// The recovery suggestion every kernel-access build failure attaches.
NSString *rlx_kernel_access_recovery_suggestion(void);

/**
 * Builds the failure every stage of the kernel-access build reports.
 *
 * The build never writes to the kernel, so this always records
 * `kernel_state_may_be_dirty=false` (which the task queue may later supersede
 * if run-end cleanup fails) and attaches the non-reboot recovery suggestion.
 */
RLXKernelAccessFailure *rlx_kernel_access_failure(NSString *phase,
                                                  int status,
                                                  NSString *reason,
                                                  RLXKernelAccessDiagnosticDetails _Nullable details);

NS_ASSUME_NONNULL_END
