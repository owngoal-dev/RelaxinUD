#import "uttype_filter.h"

#import <stdatomic.h>
#import <substrate.h>

#import "common.h"

@interface UTTypeRecord : NSObject
+ (id)typeRecordWithIdentifier:(id)identifier;
+ (id)typeRecordWithTag:(id)tag ofClass:(id)tagClass conformingToIdentifier:(id)identifier;
- (NSString *)identifier;
- (BOOL)isDeclared;
- (BOOL)isCoreType;
- (BOOL)isInPublicDomain;
- (id)declaringBundleRecord;
- (id)preferredTagOfClass:(id)tagClass;
- (unsigned int)tableID;
@end

@interface _UTDeclaredTypeRecord : UTTypeRecord
- (id)_initWithContext:(void *)context tableID:(unsigned int)tableID unitID:(unsigned int)unitID;
@end

@interface LSBundleRecord : NSObject
- (NSURL *)URL;
@end

static _Thread_local BOOL type_filter_hidden;
static _Thread_local unsigned type_filter_busy;

static BOOL type_filter_active(void) {
    return type_filter_hidden && !type_filter_busy;
}

void rh_uttype_filter_perform(BOOL hide, void (^operation)(void)) {
    BOOL previous = type_filter_hidden;
    type_filter_hidden = previous || hide;
    @try {
        operation();
    } @finally {
        type_filter_hidden = previous;
    }
}

static unsigned type_table_id(void) {
    static atomic_uint tableID;
    unsigned cached = atomic_load_explicit(&tableID, memory_order_relaxed);
    if (cached)
        return cached;

    unsigned previous = type_filter_busy;
    type_filter_busy = previous + 1;
    @try {
        unsigned resolved = [[NSClassFromString(@"UTTypeRecord") typeRecordWithIdentifier:@"public.data"] tableID];
        if (resolved)
            atomic_store_explicit(&tableID, resolved, memory_order_relaxed);
        return resolved;
    } @finally {
        type_filter_busy = previous;
    }
}

static BOOL record_is_from_jailbreak_app(UTTypeRecord *record) {
    unsigned previous = type_filter_busy;
    type_filter_busy = previous + 1;
    @try {
        if (![record isDeclared] || [record isCoreType] || [record isInPublicDomain])
            return NO;

        LSBundleRecord *bundleRecord = [record declaringBundleRecord];
        NSURL *URL = [bundleRecord URL];
        return [URL isKindOfClass:NSURL.class] && URL.isFileURL
            && is_jailbreak_bundle_path(URL.path.fileSystemRepresentation);
    } @finally {
        type_filter_busy = previous;
    }
}

static BOOL unit_is_from_jailbreak_app(void *database, intptr_t unitID) {
    unsigned previous = type_filter_busy;
    type_filter_busy = previous + 1;
    @try {
        unsigned tableID = type_table_id();
        if (!tableID)
            return NO;
        void *context = database;
        _UTDeclaredTypeRecord *record = [[NSClassFromString(@"_UTDeclaredTypeRecord") alloc]
            _initWithContext:&context
                     tableID:tableID
                      unitID:(unsigned)unitID];
        return record_is_from_jailbreak_app(record);
    } @finally {
        type_filter_busy = previous;
    }
}

typedef intptr_t (^UTTypeEnumerationBlock)(intptr_t argument2, intptr_t unitID, const void *unitBytes, void *argument5);
static void (*original_enumerate_types_for_tag)(void *database, void *tagClass, void *tag, id block);

static void replacement_enumerate_types_for_tag(void *database, void *tagClass, void *tag, id block) {
    if (!type_filter_active() || !block) {
        original_enumerate_types_for_tag(database, tagClass, tag, block);
        return;
    }

    UTTypeEnumerationBlock originalBlock = block;
    UTTypeEnumerationBlock replacementBlock = ^intptr_t(intptr_t argument2,
                                                        intptr_t unitID,
                                                        const void *unitBytes,
                                                        void *argument5) {
        if (unit_is_from_jailbreak_app(database, unitID))
            return 0;
        return originalBlock(argument2, unitID, unitBytes, argument5);
    };
    original_enumerate_types_for_tag(database, tagClass, tag, replacementBlock);
}

static void (*original_enumerate_types_for_identifier)(void *database, long identifierStringID, id block);

static void replacement_enumerate_types_for_identifier(void *database, long identifierStringID, id block) {
    if (!type_filter_active() || !block) {
        original_enumerate_types_for_identifier(database, identifierStringID, block);
        return;
    }

    UTTypeEnumerationBlock originalBlock = block;
    UTTypeEnumerationBlock replacementBlock = ^intptr_t(intptr_t argument2,
                                                        intptr_t unitID,
                                                        const void *unitBytes,
                                                        void *argument5) {
        if (unit_is_from_jailbreak_app(database, unitID))
            return 0;
        return originalBlock(argument2, unitID, unitBytes, argument5);
    };
    original_enumerate_types_for_identifier(database, identifierStringID, replacementBlock);
}

typedef void (^UTTypeConformanceBlock)(intptr_t unitID, const void *unitBytes, intptr_t kind, unsigned char *stop);
static void (*original_search_conforming_types)(void *database, long unitID, long flags, long argument4, id block);

static void replacement_search_conforming_types(void *database, long unitID, long flags, long argument4, id block) {
    if (!type_filter_active() || !block) {
        original_search_conforming_types(database, unitID, flags, argument4, block);
        return;
    }

    UTTypeConformanceBlock originalBlock = block;
    UTTypeConformanceBlock replacementBlock = ^(intptr_t candidateID,
                                                const void *unitBytes,
                                                intptr_t kind,
                                                unsigned char *stop) {
        if (!unit_is_from_jailbreak_app(database, candidateID))
            originalBlock(candidateID, unitBytes, kind, stop);
    };
    original_search_conforming_types(database, unitID, flags, argument4, replacementBlock);
}

static void (*original_search_parent_types)(void *database, long unitID, long flags, long argument4, id block);

static void replacement_search_parent_types(void *database, long unitID, long flags, long argument4, id block) {
    if (!type_filter_active() || !block) {
        original_search_parent_types(database, unitID, flags, argument4, block);
        return;
    }

    UTTypeConformanceBlock originalBlock = block;
    UTTypeConformanceBlock replacementBlock = ^(intptr_t candidateID,
                                                const void *unitBytes,
                                                intptr_t kind,
                                                unsigned char *stop) {
        if (!unit_is_from_jailbreak_app(database, candidateID))
            originalBlock(candidateID, unitBytes, kind, stop);
    };
    original_search_parent_types(database, unitID, flags, argument4, replacementBlock);
}

static void (*original_schema_cache_read)(void *cache, id block);

static void replacement_schema_cache_read(void *cache, id block) {
    if (!type_filter_active())
        original_schema_cache_read(cache, block);
}

static void (*original_schema_cache_write)(void *cache, id block);

static void replacement_schema_cache_write(void *cache, id block) {
    if (!type_filter_active())
        original_schema_cache_write(cache, block);
}

BOOL rh_uttype_filter_install(void) {
    static BOOL installed;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        MSImageRef image = MSGetImageByName("/System/Library/Frameworks/CoreServices.framework/CoreServices");
        if (!image)
            return;
        void *schemaCacheRead = MSFindSymbol(image, "__LSSchemaCacheRead");
        void *schemaCacheWrite = MSFindSymbol(image, "__LSSchemaCacheWrite");
        void *enumerateTypesForTag = MSFindSymbol(image, "__UTEnumerateTypesForTag");
        void *enumerateTypesForIdentifier = MSFindSymbol(image, "__UTEnumerateTypesForIdentifier");
        void *searchConformingTypes = MSFindSymbol(image, "__UTTypeSearchConformingTypesWithBlock");
        void *searchParentTypes = MSFindSymbol(image, "__UTTypeSearchConformsToTypesWithBlock");
        if (!schemaCacheRead || !schemaCacheWrite || !enumerateTypesForTag || !enumerateTypesForIdentifier
            || !searchConformingTypes || !searchParentTypes) {
            return;
        }

        MSHookFunction(schemaCacheRead, (void *)&replacement_schema_cache_read, (void **)&original_schema_cache_read);
        MSHookFunction(schemaCacheWrite,
                       (void *)&replacement_schema_cache_write,
                       (void **)&original_schema_cache_write);
        MSHookFunction(enumerateTypesForTag,
                       (void *)&replacement_enumerate_types_for_tag,
                       (void **)&original_enumerate_types_for_tag);
        MSHookFunction(enumerateTypesForIdentifier,
                       (void *)&replacement_enumerate_types_for_identifier,
                       (void **)&original_enumerate_types_for_identifier);
        MSHookFunction(searchConformingTypes,
                       (void *)&replacement_search_conforming_types,
                       (void **)&original_search_conforming_types);
        MSHookFunction(searchParentTypes,
                       (void *)&replacement_search_parent_types,
                       (void **)&original_search_parent_types);
        installed = YES;
    });
    return installed;
}

NSString *rh_uttype_safe_fallback_identifier(NSString *identifier) {
    UTTypeRecord *record;
    unsigned previousBusy = type_filter_busy;
    type_filter_busy = previousBusy + 1;
    @try {
        record = [NSClassFromString(@"UTTypeRecord") typeRecordWithIdentifier:identifier];
    } @finally {
        type_filter_busy = previousBusy;
    }
    if (!record_is_from_jailbreak_app(record))
        return nil;

    NSString *extension;
    previousBusy = type_filter_busy;
    type_filter_busy = previousBusy + 1;
    @try {
        extension = [[record preferredTagOfClass:@"public.filename-extension"] copy];
    } @finally {
        type_filter_busy = previousBusy;
    }

    __block UTTypeRecord *fallback;
    if (extension.length) {
        rh_uttype_filter_perform(YES, ^{
            fallback = [NSClassFromString(@"UTTypeRecord") typeRecordWithTag:extension
                                                                     ofClass:@"public.filename-extension"
                                                      conformingToIdentifier:nil];
        });
    }
    if (!fallback || record_is_from_jailbreak_app(fallback)) {
        previousBusy = type_filter_busy;
        type_filter_busy = previousBusy + 1;
        @try {
            fallback = [NSClassFromString(@"UTTypeRecord") typeRecordWithIdentifier:@"public.data"];
        } @finally {
            type_filter_busy = previousBusy;
        }
    }
    return fallback.identifier;
}
