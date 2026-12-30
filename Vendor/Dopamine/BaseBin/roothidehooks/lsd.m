#include <Foundation/Foundation.h>

#include <fcntl.h>
#include <pthread.h>
#include <roothide.h>
#include <spawn.h>
#include <sys/stat.h>

#include "Hooking.h"
#include "common.h"
#include "uttype_filter.h"

extern char **environ;

typedef void (^LSOpenCompletionHandler)(BOOL success, NSError *error);
typedef void (^LSObjectCompletionHandler)(id result);
typedef void (^LSObjectPairCompletionHandler)(id first, id second);
typedef void (^LSObjectTripleCompletionHandler)(id first, id second, id third);
#pragma GCC diagnostic ignored "-Wobjc-method-access"
#pragma GCC diagnostic ignored "-Wunused-variable"

/* lsd can only get a normal app's path via proc_pidpath. Alternatively, use
 * xpc_connection_get_audit_token([connection _xpcConnection], &token) // _LSCopyExecutableURLForXPCConnection
 * proc_pidpath_audittoken(tokenArgument, buffer, size) // _LSCopyExecutableURLForAuditToken
 */

@interface LSApplicationProxy : NSObject
+ (id)applicationProxyForIdentifier:(id)arg1;
- (NSURL *)bundleURL;
@end

@interface LSApplicationWorkspace : NSObject
+ (LSApplicationWorkspace *)defaultWorkspace;
- (NSArray *)applicationsAvailableForHandlingURLScheme:(NSString *)scheme;
- (NSArray *)applicationsAvailableForOpeningURL:(NSURL *)url legacySPI:(BOOL)legacySPI;
- (NSArray *)applicationsAvailableForOpeningURL:(NSURL *)url;
@end

BOOL is_jailbreak_url_scheme(NSString *scheme) {
    NSArray *applications = [[NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace]
        applicationsAvailableForHandlingURLScheme:scheme];
    for (id application in applications) { // LSApplicationProxy
        NSURL *bundleURL = [application performSelector:@selector(bundleURL)];
        if (!bundleURL)
            continue;

        if (is_jailbreak_bundle_path(bundleURL.path.fileSystemRepresentation)) {
            return YES;
        }
    }
    return NO;
}

static const void *kBlockSchemeTagKey = &kBlockSchemeTagKey;
static const void *kSchemeRewrittenKey = &kSchemeRewrittenKey;
static const void *kSchemeQueryTargetKey = &kSchemeQueryTargetKey;
static _Thread_local unsigned url_request_depth;

static BOOL is_custom_scheme(id value) {
    if (![value isKindOfClass:NSString.class] || ![value length])
        return NO;
    const char *scheme = [value UTF8String];
    if (!scheme || scheme[0] < 'a' || scheme[0] > 'z')
        return NO;
    for (const char *p = scheme; *p; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '+' || *p == '-' || *p == '.'))
            return NO;
    }
    // UTF-8 must not hide a suffix after an embedded NUL.
    if (strlen(scheme) != [value lengthOfBytesUsingEncoding:NSUTF8StringEncoding])
        return NO;
    static NSSet *reserved;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        reserved = [[NSSet alloc] initWithArray:@[
            @"http",
            @"https",
            @"file",
            @"data",
            @"javascript",
            @"about",
            @"tel",
            @"telprompt",
            @"sms",
            @"mailto",
            @"facetime",
            @"facetime-audio"
        ]];
    });
    return ![reserved containsObject:value] && ![value hasPrefix:@"itms"];
}

static BOOL same_config_version(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size && a->st_mode == b->st_mode
        && a->st_mtimespec.tv_sec == b->st_mtimespec.tv_sec && a->st_mtimespec.tv_nsec == b->st_mtimespec.tv_nsec
        && a->st_ctimespec.tv_sec == b->st_ctimespec.tv_sec && a->st_ctimespec.tv_nsec == b->st_ctimespec.tv_nsec;
}

static NSDictionary *read_scheme_rules(NSString *path, struct stat *version) {
    // Bound reads in this long-lived system daemon; never wait on a FIFO.
    if (!S_ISREG(version->st_mode) || version->st_size <= 0 || version->st_size > 4 * 1024 * 1024)
        return @{};
    int descriptor = open(path.fileSystemRepresentation, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (descriptor < 0) {
        *version = (struct stat){0};
        return @{};
    }
    struct stat before, after;
    if (fstat(descriptor, &before) != 0 || !same_config_version(version, &before)) {
        close(descriptor);
        *version = (struct stat){0};
        return @{};
    }
    NSFileHandle *file = [[NSFileHandle alloc] initWithFileDescriptor:descriptor closeOnDealloc:YES];
    NSData *data = [file readDataUpToLength:(NSUInteger)before.st_size error:nil];
    BOOL stable = fstat(descriptor, &after) == 0 && same_config_version(&before, &after);
    [file closeAndReturnError:nil];
    if (!stable || data.length != (NSUInteger)before.st_size) {
        *version = (struct stat){0};
        return @{};
    }
    id config = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:NULL
                                                            error:nil];
    if (![config isKindOfClass:NSDictionary.class])
        return @{};
    id rules = config[@"urlSchemeReplacements"];
    if (![rules isKindOfClass:NSDictionary.class])
        return @{};
    NSMutableDictionary *enabled = [NSMutableDictionary dictionary];
    for (id source in rules) {
        id rule = rules[source];
        if (!is_custom_scheme(source) || ![rule isKindOfClass:NSDictionary.class])
            continue;
        id target = rule[@"target"];
        id flag = rule[@"enabled"];
        if (is_custom_scheme(target) && ![source isEqual:target] && [flag isKindOfClass:NSNumber.class]
            && CFGetTypeID((__bridge CFTypeRef)flag) == CFBooleanGetTypeID() && [flag boolValue])
            enabled[source] = target;
    }
    return enabled;
}

static NSString *redirect_scheme(NSString *source) {
    static NSString *path;
    static NSDictionary *rules;
    static struct stat version;
    // ponytail: serialize cache refreshes; split read/refresh locks only if measured contention warrants it.
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        path = [jbroot(@"/var/mobile/Library/RootHide/RootHideConfig.plist") copy];
    });
    pthread_mutex_lock(&lock);
    NSString *target;
    @try {
        struct stat current = {0};
        if (stat(path.fileSystemRepresentation, &current) != 0)
            current = (struct stat){0};
        // Metadata only on a cache hit. No timer/notification race after an atomic save.
        if (!rules || !same_config_version(&version, &current)) {
            NSDictionary *updated = [read_scheme_rules(path, &current) copy];
            rules = updated;
            version = current;
        }
        target = rules[source];
    } @finally {
        pthread_mutex_unlock(&lock);
    }
    return target;
}

static NSURL *redirect_url(NSURL *url) {
    if (url_request_depth || objc_getAssociatedObject(url, kSchemeRewrittenKey))
        return url;
    NSString *source = url.scheme.lowercaseString;
    if (!is_custom_scheme(source))
        return url;
    NSString *target = redirect_scheme(source);
    if (!target)
        return url;
    // App registration can change independently of the configuration; do not cache it.
    if (![[[NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace]
            applicationsAvailableForHandlingURLScheme:target] count])
        return url;
    NSString *original = url.absoluteString;
    NSRange colon = [original rangeOfString:@":"];
    if (colon.location == NSNotFound)
        return url;
    NSURL *redirect = [NSURL
        URLWithString:[target stringByAppendingString:[original substringFromIndex:colon.location]]];
    if (!redirect)
        return url;
    objc_setAssociatedObject(redirect, kSchemeRewrittenKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    return redirect;
}

static NSURL *tagged_url(NSURL *url, const void *key, id value) {
    // NSURL.copy may return the same object. Keep per-request state off the caller's URL.
    NSURL *tagged = [[NSURL alloc] initWithString:url.absoluteString];
    objc_setAssociatedObject(tagged, key, value, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    return tagged;
}

CHDeclareClass(_LSURLOverride);

CHMethod1(id, _LSURLOverride, initWithOriginalURL, NSURL *, url) {
    NSNumber *tag = objc_getAssociatedObject(url, kBlockSchemeTagKey);
    if (tag && tag.boolValue) {
        return nil;
    }
    return CHSuper1(_LSURLOverride, initWithOriginalURL, url);
}

CHDeclareClass(_LSCanOpenURLManager);

CHMethod3(void *,
          _LSCanOpenURLManager,
          getIsURL,
          NSURL *,
          url,
          alwaysCheckable,
          BOOL *,
          checkableOut,
          hasHandler,
          BOOL *,
          hasHandlerOut) {
    BOOL checkable = NO;
    BOOL handlerAvailable = NO;
    void *result = CHSuper3(_LSCanOpenURLManager,
                            getIsURL,
                            url,
                            alwaysCheckable,
                            &checkable,
                            hasHandler,
                            &handlerAvailable);
    // Resolve the alias here, leaving the original URL's declaration and
    // always-checkable policy to canOpenURL's normal validation.
    NSURL *target = objc_getAssociatedObject(url, kSchemeQueryTargetKey);
    if (target) {
        BOOL targetCheckable = NO;
        CHSuper3(_LSCanOpenURLManager,
                 getIsURL,
                 target,
                 alwaysCheckable,
                 &targetCheckable,
                 hasHandler,
                 &handlerAvailable);
    }
    if (checkable || handlerAvailable) {
        NSNumber *tag = objc_getAssociatedObject(url, kBlockSchemeTagKey);
        if (tag && tag.boolValue) {
            handlerAvailable = NO;
            checkable = NO;
        }
    }

    if (checkableOut)
        *checkableOut = checkable;
    if (hasHandlerOut)
        *hasHandlerOut = handlerAvailable;
    return result;
}

CHMethod5(BOOL,
          _LSCanOpenURLManager,
          canOpenURL,
          NSURL *,
          url,
          publicSchemes,
          BOOL,
          isPublic,
          privateSchemes,
          BOOL,
          isPrivate,
          XPCConnection,
          NSXPCConnection *,
          connection,
          error,
          NSError *__autoreleasing *,
          errorOut) {
    BOOL blacklisted = connection && jbclient_blacklist_check_pid(connection.processIdentifier);
    BOOL blocked = blacklisted && is_jailbreak_url_scheme(url.scheme);
    // Protected callers and lsd-internal requests keep the original URL semantics.
    NSURL *target = connection && !blacklisted ? redirect_url(url) : url;
    if (blocked)
        url = tagged_url(url, kBlockSchemeTagKey, @YES);
    else if (target != url)
        url = tagged_url(url, kSchemeQueryTargetKey, target);
    BOOL result;
    ++url_request_depth;
    @try {
        result = CHSuper5(_LSCanOpenURLManager,
                          canOpenURL,
                          url,
                          publicSchemes,
                          isPublic,
                          privateSchemes,
                          isPrivate,
                          XPCConnection,
                          connection,
                          error,
                          errorOut);
    } @finally {
        --url_request_depth;
    }

    if (blocked) {
        assert(result == NO);
    }
    return result;
}

@interface _LSDOpenClient : NSObject
@property(retain, readonly) NSXPCConnection *XPCConnection;
@end

CHDeclareClass(_LSDOpenClient);

CHMethod4(void,
          _LSDOpenClient,
          openApplicationWithIdentifier,
          NSString *,
          identifier,
          options,
          id,
          options,
          useClientProcessHandle,
          BOOL,
          useClientProcessHandle,
          completionHandler,
          LSOpenCompletionHandler,
          completionHandler) {
    BOOL blocked = NO;

    if (self.XPCConnection) {
        pid_t pid = self.XPCConnection.processIdentifier;

        if (jbclient_blacklist_check_pid(pid) == true) {
            LSApplicationProxy *appProxy = [NSClassFromString(@"LSApplicationProxy")
                applicationProxyForIdentifier:identifier];
            if (appProxy && is_jailbreak_bundle_path(appProxy.bundleURL.path.fileSystemRepresentation)) {
                useClientProcessHandle = YES;

                blocked = YES;
            }
        }
    }

    id replacementCompletionHandler = ^(BOOL success, NSError *error) {
        if (blocked) {
            assert(success == NO);
        }

        return completionHandler(success, error);
    };

    CHSuper4(_LSDOpenClient,
             openApplicationWithIdentifier,
             identifier,
             options,
             options,
             useClientProcessHandle,
             useClientProcessHandle,
             completionHandler,
             replacementCompletionHandler);
}

// iOS 16.2 and later.
CHMethod4(void,
          _LSDOpenClient,
          openURL,
          NSURL *,
          url,
          fileHandle,
          id,
          fileHandle,
          options,
          id,
          options,
          completionHandler,
          LSOpenCompletionHandler,
          completionHandler) {
    NSXPCConnection *connection = self.XPCConnection;
    BOOL blacklisted = connection && jbclient_blacklist_check_pid(connection.processIdentifier);
    BOOL blocked = blacklisted && is_jailbreak_url_scheme(url.scheme);
    if (blocked)
        url = tagged_url(url, kBlockSchemeTagKey, @YES);
    else if (connection && !blacklisted)
        url = redirect_url(url);

    id replacementCompletionHandler = ^(BOOL success, NSError *error) {
        if (blocked) {
            assert(success == NO);
        }

        if (completionHandler)
            completionHandler(success, error);
    };

    ++url_request_depth;
    @try {
        CHSuper4(_LSDOpenClient,
                 openURL,
                 url,
                 fileHandle,
                 fileHandle,
                 options,
                 options,
                 completionHandler,
                 replacementCompletionHandler);
    } @finally {
        --url_request_depth;
    }
}

// iOS 15.0 through 16.0.
CHMethod3(void,
          _LSDOpenClient,
          openURL,
          NSURL *,
          url,
          options,
          id,
          options,
          completionHandler,
          LSOpenCompletionHandler,
          completionHandler) {
    NSXPCConnection *connection = self.XPCConnection;
    BOOL blacklisted = connection && jbclient_blacklist_check_pid(connection.processIdentifier);
    BOOL blocked = blacklisted && is_jailbreak_url_scheme(url.scheme);
    if (blocked)
        url = tagged_url(url, kBlockSchemeTagKey, @YES);
    else if (connection && !blacklisted)
        url = redirect_url(url);

    id replacementCompletionHandler = ^(BOOL success, NSError *error) {
        if (blocked) {
            assert(success == NO);
        }

        if (completionHandler)
            completionHandler(success, error);
    };

    ++url_request_depth;
    @try {
        CHSuper3(_LSDOpenClient, openURL, url, options, options, completionHandler, replacementCompletionHandler);
    } @finally {
        --url_request_depth;
    }
}

@interface _LSDReadClient : NSObject
- (NSXPCConnection *)XPCConnection;
@end

static BOOL utr_client_is_blacklisted(_LSDReadClient *client) {
    NSXPCConnection *connection = client.XPCConnection;
    pid_t pid = connection ? connection.processIdentifier : -1;
    return pid > 0 && jbclient_blacklist_check_pid(pid);
}

static void utr_with_client(_LSDReadClient *client, void (^operation)(void)) {
    rh_uttype_filter_perform(utr_client_is_blacklisted(client), operation);
}

CHDeclareClass(_LSDReadClient);

CHMethod4(void,
          _LSDReadClient,
          getTypeRecordWithTag,
          id,
          tag,
          ofClass,
          id,
          typeClass,
          conformingToIdentifier,
          id,
          identifier,
          completionHandler,
          LSObjectCompletionHandler,
          handler) {
    utr_with_client(self, ^{
        CHSuper4(_LSDReadClient,
                 getTypeRecordWithTag,
                 tag,
                 ofClass,
                 typeClass,
                 conformingToIdentifier,
                 identifier,
                 completionHandler,
                 handler);
    });
}

CHMethod4(void,
          _LSDReadClient,
          getTypeRecordsWithTag,
          id,
          tag,
          ofClass,
          id,
          typeClass,
          conformingToIdentifier,
          id,
          identifier,
          completionHandler,
          LSObjectCompletionHandler,
          handler) {
    utr_with_client(self, ^{
        CHSuper4(_LSDReadClient,
                 getTypeRecordsWithTag,
                 tag,
                 ofClass,
                 typeClass,
                 conformingToIdentifier,
                 identifier,
                 completionHandler,
                 handler);
    });
}

CHMethod3(void,
          _LSDReadClient,
          getTypeRecordWithIdentifier,
          id,
          identifier,
          allowUndeclared,
          BOOL,
          allowUndeclared,
          completionHandler,
          LSObjectCompletionHandler,
          handler) {
    utr_with_client(self, ^{
        CHSuper3(_LSDReadClient,
                 getTypeRecordWithIdentifier,
                 identifier,
                 allowUndeclared,
                 allowUndeclared,
                 completionHandler,
                 handler);
    });
}

CHMethod2(void,
          _LSDReadClient,
          getTypeRecordsWithIdentifiers,
          id,
          identifiers,
          completionHandler,
          LSObjectCompletionHandler,
          handler) {
    utr_with_client(self, ^{
        CHSuper2(_LSDReadClient, getTypeRecordsWithIdentifiers, identifiers, completionHandler, handler);
    });
}

CHMethod3(void,
          _LSDReadClient,
          getTypeRecordForImportedTypeWithIdentifier,
          id,
          identifier,
          conformingToIdentifier,
          id,
          conforming,
          completionHandler,
          LSObjectCompletionHandler,
          handler) {
    utr_with_client(self, ^{
        CHSuper3(_LSDReadClient,
                 getTypeRecordForImportedTypeWithIdentifier,
                 identifier,
                 conformingToIdentifier,
                 conforming,
                 completionHandler,
                 handler);
    });
}

CHMethod3(void,
          _LSDReadClient,
          getRelatedTypesOfTypeWithIdentifier,
          id,
          identifier,
          maximumDegreeOfSeparation,
          NSInteger,
          degree,
          completionHandler,
          LSObjectPairCompletionHandler,
          handler) {
    utr_with_client(self, ^{
        CHSuper3(_LSDReadClient,
                 getRelatedTypesOfTypeWithIdentifier,
                 identifier,
                 maximumDegreeOfSeparation,
                 degree,
                 completionHandler,
                 handler);
    });
}

CHMethod3(void,
          _LSDReadClient,
          getWhetherTypeIdentifier,
          id,
          identifier,
          conformsToTypeIdentifier,
          id,
          other,
          completionHandler,
          LSObjectCompletionHandler,
          handler) {
    utr_with_client(self, ^{
        CHSuper3(_LSDReadClient,
                 getWhetherTypeIdentifier,
                 identifier,
                 conformsToTypeIdentifier,
                 other,
                 completionHandler,
                 handler);
    });
}

CHMethod4(void,
          _LSDReadClient,
          getResourceValuesForKeys,
          id,
          keys,
          URL,
          id,
          url,
          preferredLocalizations,
          id,
          localizations,
          completionHandler,
          LSObjectTripleCompletionHandler,
          handler) {
    utr_with_client(self, ^{
        CHSuper4(_LSDReadClient,
                 getResourceValuesForKeys,
                 keys,
                 URL,
                 url,
                 preferredLocalizations,
                 localizations,
                 completionHandler,
                 handler);
    });
}

CHMethod2(void,
          _LSDReadClient,
          getBoundIconInfoForDocumentProxy,
          id,
          documentProxy,
          completionHandler,
          LSObjectPairCompletionHandler,
          handler) {
    utr_with_client(self, ^{
        CHSuper2(_LSDReadClient, getBoundIconInfoForDocumentProxy, documentProxy, completionHandler, handler);
    });
}

@interface LSPlugInQueryWithUnits : NSObject
- (id)initWithPlugInUnits:(id)units forDatabaseWithUUID:(id)dbUUID;
@end

@interface _LSQueryContext : NSObject
- (NSMutableDictionary *)_resolveQueries:(NSSet *)queries
                           XPCConnection:(NSXPCConnection *)connection
                                   error:(NSError *__autoreleasing *)error;
@end

CHDeclareClass(_LSQueryContext);

CHMethod3(NSMutableDictionary *,
          _LSQueryContext,
          _resolveQueries,
          NSSet *,
          queries,
          XPCConnection,
          NSXPCConnection *,
          connection,
          error,
          NSError *__autoreleasing *,
          error) {
    NSMutableDictionary
        *result = CHSuper3(_LSQueryContext, _resolveQueries, queries, XPCConnection, connection, error, error);
    /*
     * result: @{
     *     queries[0]: @[data1, data2, ...],
     *     queries[1]: @[data1, data2, ...],
     * }
     */

    if (!result || !connection) {
        return result;
    }

    pid_t pid = connection.processIdentifier;

    if (jbclient_blacklist_check_pid(pid) == false) {
        return result;
    }

    for (id key in result) {
        if ([key isKindOfClass:NSClassFromString(@"LSPlugInQueryWithUnits")] ||
            [key isKindOfClass:NSClassFromString(@"LSPlugInQueryWithIdentifier")] ||
            [key isKindOfClass:NSClassFromString(@"LSPlugInQueryWithQueryDictionary")]) {
            NSMutableArray *plugins = result[key];

            NSMutableIndexSet *removed = [[NSMutableIndexSet alloc] init];
            for (int index = 0; index < [plugins count]; index++) {
                id plugin = plugins[index]; // LSPlugInKitProxy
                id applicationBundle = [plugin performSelector:@selector(containingBundle)];
                if (!applicationBundle)
                    continue;

                NSURL *bundleURL = [applicationBundle performSelector:@selector(bundleURL)];
                if (is_jailbreak_bundle_path(bundleURL.path.fileSystemRepresentation)) {
                    [removed addIndex:index];
                }
            }

            [plugins removeObjectsAtIndexes:removed];

            if ([key isKindOfClass:NSClassFromString(@"LSPlugInQueryWithUnits")]) {
                NSMutableArray *units = [[key valueForKey:@"_pluginUnits"] mutableCopy];
                [units removeObjectsAtIndexes:removed];
                [key setValue:[units copy] forKey:@"_pluginUnits"];
            }
        } else if ([key isKindOfClass:NSClassFromString(@"LSPlugInQueryAllUnits")]) {
            NSMutableArray *unitsArray = result[key];
            for (int index = 0; index < [unitsArray count]; index++) {
                id unitsResult = unitsArray[index]; // LSPlugInQueryAllUnitsResult

                NSUUID *databaseUUID = [unitsResult valueForKey:@"_dbUUID"];
                NSArray *pluginUnits = [unitsResult valueForKey:@"_pluginUnits"];
                id unitQuery = [[NSClassFromString(@"LSPlugInQueryWithUnits") alloc] initWithPlugInUnits:pluginUnits
                                                                                     forDatabaseWithUUID:databaseUUID];
                NSMutableDictionary *queriesResult = [self _resolveQueries:[NSMutableSet setWithObject:unitQuery]
                                                             XPCConnection:connection
                                                                     error:error];
                if (queriesResult) {
                    for (id queryKey in queriesResult) {
                        NSArray *newPluginUnits = [queryKey valueForKey:@"_pluginUnits"];
                        [unitsResult setValue:newPluginUnits forKey:@"_pluginUnits"];
                    }
                }
            }
        }
    }

    return result;
}

// Or -[Copier initWithSourceURL:uniqueIdentifier:destURL:callbackTarget:selector:options:] in transitd.
NSURL *(*orig_LSGetInboxURLForBundleIdentifier)(NSString *bundleIdentifier) = NULL;

NSURL *new_LSGetInboxURLForBundleIdentifier(NSString *bundleIdentifier) {
    NSURL *pathURL = orig_LSGetInboxURLForBundleIdentifier(bundleIdentifier);

    if (![bundleIdentifier hasPrefix:@"com.apple."] &&
        [pathURL.path hasPrefix:@"/var/mobile/Library/Application Support/Containers/"]) {
        pathURL = [NSURL
            fileURLWithPath:
                jbroot(pathURL.path)]; // Requires file read/write sandbox access to the jailbreak root under /var/.
    }

    return pathURL;
}

int (*orig_LSServer_RebuildApplicationDatabases)() = NULL;

int new_LSServer_RebuildApplicationDatabases() {
    int result = orig_LSServer_RebuildApplicationDatabases();

    if (access(jbroot("/.disable_auto_uicache"), F_OK) == 0)
        return result;

    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        // Ensure jailbreak apps are re-added to the icon cache after the system reloads it.
        char *const arguments[] = {"/usr/bin/uicache", "-a", NULL};
        const char *uicachePath = jbroot(arguments[0]);
        if (access(uicachePath, F_OK) == 0) {
            pid_t pid = 0;
            int spawnError = posix_spawn(&pid, uicachePath, NULL, NULL, arguments, environ);
            if (spawnError == 0) {
                wait_for_exit(pid);
            }
        }
    });

    return result;
}

void lsd_init(void) {
    MSImageRef coreServicesImage = MSGetImageByName("/System/Library/Frameworks/CoreServices.framework/CoreServices");

    void *lsGetInboxURLForBundleIdentifierPointer = MSFindSymbol(coreServicesImage,
                                                                 "__LSGetInboxURLForBundleIdentifier");
    if (lsGetInboxURLForBundleIdentifierPointer) {
        MSHookFunction(lsGetInboxURLForBundleIdentifierPointer,
                       (void *)&new_LSGetInboxURLForBundleIdentifier,
                       (void **)&orig_LSGetInboxURLForBundleIdentifier);
    }

    void *lsServerRebuildApplicationDatabasesPointer = MSFindSymbol(coreServicesImage,
                                                                    "__LSServer_RebuildApplicationDatabases");
    if (lsServerRebuildApplicationDatabasesPointer) {
        MSHookFunction(lsServerRebuildApplicationDatabasesPointer,
                       (void *)&new_LSServer_RebuildApplicationDatabases,
                       (void **)&orig_LSServer_RebuildApplicationDatabases);
    }

    if (rh_uttype_filter_install()) {
        RHLogDebug(@"UTType hooks initialized");
        CHLoadLateClass(_LSDReadClient);
        CHHook4(_LSDReadClient, getTypeRecordWithTag, ofClass, conformingToIdentifier, completionHandler);
        CHHook4(_LSDReadClient, getTypeRecordsWithTag, ofClass, conformingToIdentifier, completionHandler);
        CHHook3(_LSDReadClient, getTypeRecordWithIdentifier, allowUndeclared, completionHandler);
        CHHook2(_LSDReadClient, getTypeRecordsWithIdentifiers, completionHandler);
        CHHook3(_LSDReadClient, getTypeRecordForImportedTypeWithIdentifier, conformingToIdentifier, completionHandler);
        CHHook3(_LSDReadClient, getRelatedTypesOfTypeWithIdentifier, maximumDegreeOfSeparation, completionHandler);
        CHHook3(_LSDReadClient, getWhetherTypeIdentifier, conformsToTypeIdentifier, completionHandler);
        CHHook4(_LSDReadClient, getResourceValuesForKeys, URL, preferredLocalizations, completionHandler);
        CHHook2(_LSDReadClient, getBoundIconInfoForDocumentProxy, completionHandler);
    }

    CHLoadLateClass(_LSURLOverride);
    CHLoadLateClass(_LSCanOpenURLManager);
    CHLoadLateClass(_LSDOpenClient);
    CHLoadLateClass(_LSQueryContext);

    CHHook1(_LSURLOverride, initWithOriginalURL);
    CHHook3(_LSCanOpenURLManager, getIsURL, alwaysCheckable, hasHandler);
    CHHook5(_LSCanOpenURLManager, canOpenURL, publicSchemes, privateSchemes, XPCConnection, error);
    CHHook4(_LSDOpenClient, openApplicationWithIdentifier, options, useClientProcessHandle, completionHandler);
    CHHook4(_LSDOpenClient, openURL, fileHandle, options, completionHandler);
    CHHook3(_LSDOpenClient, openURL, options, completionHandler);
    CHHook3(_LSQueryContext, _resolveQueries, XPCConnection, error);

    RHLogDebug(@"lsd hooks initialized");
}
