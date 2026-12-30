#import <Foundation/Foundation.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <objc/runtime.h>
#import <substrate.h>

#import "common.h"
#import "uttype_filter.h"

@interface _NSXPCDistantObject : NSProxy
- (NSXPCConnection *)_connection;
@end

// The bookmark protocol already uses NSSecureCoding. Make a separate outgoing
// object graph through that contract instead of depending on NSXPCEncoder or
// UTType's private serialization layout, or mutating shared bookmark objects.
@interface RHDocumentTypeArchiverDelegate : NSObject <NSKeyedArchiverDelegate>
@property(nonatomic) BOOL replacedType;
@end

@implementation RHDocumentTypeArchiverDelegate

- (id)archiver:(NSKeyedArchiver *)archiver willEncodeObject:(id)object {
    if (![object isKindOfClass:UTType.class])
        return object;

    NSString *identifier = rh_uttype_safe_fallback_identifier(((UTType *)object).identifier);
    if (!identifier)
        return object;

    self.replacedType = YES;
    return [UTType typeWithIdentifier:identifier] ?: UTTypeData;
}

@end

static id filtered_bookmarks(id bookmarks) {
    @try {
        RHDocumentTypeArchiverDelegate *delegate = [RHDocumentTypeArchiverDelegate new];
        NSKeyedArchiver *archiver = [[NSKeyedArchiver alloc] initRequiringSecureCoding:YES];
        archiver.delegate = delegate;
        [archiver encodeObject:bookmarks forKey:NSKeyedArchiveRootObjectKey];
        [archiver finishEncoding];
        if (archiver.error) {
            RHLogError(@"RootHide Hooks: unable to filter document bookmarks: %@", archiver.error);
            return nil;
        }
        if (!delegate.replacedType)
            return bookmarks;

        NSError *error = nil;
        NSSet *classes = [NSSet setWithObjects:NSArray.class, NSClassFromString(@"DOCItemBookmark"), nil];
        id filtered = [NSKeyedUnarchiver unarchivedObjectOfClasses:classes fromData:archiver.encodedData error:&error];
        if (!filtered)
            RHLogError(@"RootHide Hooks: unable to filter document bookmarks: %@", error);
        return filtered;
    } @catch (NSException *exception) {
        RHLogError(@"RootHide Hooks: unable to filter document bookmarks: %@", exception);
        return nil;
    }
}

@interface RHDocumentHostProxy : NSProxy {
    _NSXPCDistantObject *_target;
}
- (instancetype)initWithTarget:(_NSXPCDistantObject *)target;
@end

@implementation RHDocumentHostProxy

- (instancetype)initWithTarget:(_NSXPCDistantObject *)target {
    _target = target;
    return self;
}

- (NSMethodSignature *)methodSignatureForSelector:(SEL)selector {
    return [_target methodSignatureForSelector:selector];
}

- (BOOL)respondsToSelector:(SEL)selector {
    return [_target respondsToSelector:selector];
}

- (BOOL)conformsToProtocol:(Protocol *)protocol {
    return [_target conformsToProtocol:protocol];
}

- (void)forwardInvocation:(NSInvocation *)invocation {
    SEL selector = invocation.selector;
    NSUInteger argument = 0;
    if (selector == NSSelectorFromString(@"_didPickItemBookmarks:")
        || selector
            == NSSelectorFromString(
                @"_presentActivityViewControllerForItemBookmarks:withPopoverTracker:isContentManaged:additionalActivities:activityProxy:")) {
        argument = 2;
    } else if (selector == NSSelectorFromString(@"_didImportDocumentAtURL:toDestinationItemBookmark:")
               || selector == NSSelectorFromString(@"_didTriggerCustomActionWithIdentifier:onItemBookmarks:")) {
        argument = 3;
    }

    // The real recipient comes from the retained XPC proxy, never from the
    // caller-supplied DOCConfiguration or a process-wide cached host identity.
    if (argument && jbclient_blacklist_check_pid([_target _connection].processIdentifier)) {
        __unsafe_unretained id bookmarks;
        [invocation getArgument:&bookmarks atIndex:argument];
        if (bookmarks) {
            id filtered = filtered_bookmarks(bookmarks);
            if (!filtered)
                return; // Never fall back to disclosing the original type graph.
            [invocation setArgument:&filtered atIndex:argument];
            [invocation retainArguments];
            [invocation invokeWithTarget:_target];
            return;
        }
    }
    [invocation invokeWithTarget:_target];
}

@end

static void (*original_configure_browser)(id, SEL, id, id, id);

static void configure_browser(id self, SEL command, id hostProxy, id configuration, id completion) {
    hostProxy = [[RHDocumentHostProxy alloc] initWithTarget:hostProxy];
    original_configure_browser(self, command, hostProxy, configuration, completion);
}

static void (*original_configure_browser_with_state)(id, SEL, id, id, id, id);

static void configure_browser_with_state(id self,
                                         SEL command,
                                         id hostProxy,
                                         id configuration,
                                         id initialState,
                                         id completion) {
    hostProxy = [[RHDocumentHostProxy alloc] initWithTarget:hostProxy];
    original_configure_browser_with_state(self, command, hostProxy, configuration, initialState, completion);
}

static void (*original_configure_target_selection)(id, SEL, id, id, id);

static void configure_target_selection(id self, SEL command, id hostProxy, id configuration, id completion) {
    hostProxy = [[RHDocumentHostProxy alloc] initWithTarget:hostProxy];
    original_configure_target_selection(self, command, hostProxy, configuration, completion);
}

void documentmanager_init(void) {
    Class context = NSClassFromString(@"com_apple_DocumentManager_Service.DOCServiceContext");
    if (!context)
        context = NSClassFromString(@"Files.DOCServiceContext");

    // Prefer the iOS 17 entry, then the iOS 18 variant. The older document
    // browser uses the first signature too; its target-selection entry is separate.
    SEL configure = NSSelectorFromString(@"configureAsDocumentBrowserWithHostProxy:configuration:completionBlock:");
    SEL configureWithState = NSSelectorFromString(
        @"configureAsDocumentBrowserWithHostProxy:configuration:initialUIPBrowserState:completionBlock:");
    BOOL hasConfigure = class_getInstanceMethod(context, configure) != NULL;
    BOOL hasConfigureWithState = class_getInstanceMethod(context, configureWithState) != NULL;
    if ((!hasConfigure && !hasConfigureWithState) || !rh_uttype_filter_install()) {
        RHLogError(@"RootHide Hooks: unable to initialize DocumentManager UTType filter");
        return;
    }

    if (hasConfigure) {
        MSHookMessageEx(context, configure, (IMP)configure_browser, (IMP *)&original_configure_browser);
    } else {
        MSHookMessageEx(context,
                        configureWithState,
                        (IMP)configure_browser_with_state,
                        (IMP *)&original_configure_browser_with_state);
    }

    SEL configureTarget = NSSelectorFromString(
        @"configureAsTargetSelectionBrowserWithHostProxy:configuration:completionBlock:");
    if (class_getInstanceMethod(context, configureTarget)) {
        MSHookMessageEx(context,
                        configureTarget,
                        (IMP)configure_target_selection,
                        (IMP *)&original_configure_target_selection);
    }
}
