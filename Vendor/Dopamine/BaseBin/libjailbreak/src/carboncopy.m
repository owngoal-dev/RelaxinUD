#import <Foundation/Foundation.h>
#import <copyfile.h>
#import <sandbox.h>
#import <sys/mount.h>
#import <sys/param.h>

NSArray *writable_file_attributes(void) {
    static NSArray *attributes = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        attributes = @[
            NSFileBusy,
            NSFileCreationDate,
            NSFileExtensionHidden,
            NSFileGroupOwnerAccountID,
            NSFileGroupOwnerAccountName,
            NSFileHFSCreatorCode,
            NSFileHFSTypeCode,
            NSFileImmutable,
            NSFileModificationDate,
            NSFileOwnerAccountID,
            NSFileOwnerAccountName,
            NSFilePosixPermissions
        ];
    });
    return attributes;
}

NSDictionary *writable_attributes(NSDictionary *attributes) {
    NSArray *writableAttributeKeys = writable_file_attributes();
    NSMutableDictionary *filteredAttributes = [NSMutableDictionary new];

    [attributes enumerateKeysAndObjectsUsingBlock:^(NSString *attributeKey, NSObject *attribute, BOOL *stop) {
        if ([writableAttributeKeys containsObject:attributeKey]) {
            filteredAttributes[attributeKey] = attribute;
        }
    }];

    return filteredAttributes.copy;
}

bool file_exists_or_symlink(NSString *path, BOOL *isDirectory) {
    if ([[NSFileManager defaultManager] fileExistsAtPath:path isDirectory:isDirectory])
        return YES;
    if ([[NSFileManager defaultManager] attributesOfItemAtPath:path error:nil])
        return YES;
    return NO;
}

int carbon_copy_single(NSString *sourcePath, NSString *targetPath) {
    BOOL isDirectory = NO;
    BOOL exists = file_exists_or_symlink(sourcePath, &isDirectory);
    if (!exists) {
        return 1;
    }

    if (file_exists_or_symlink(targetPath, nil)) {
        [[NSFileManager defaultManager] removeItemAtPath:targetPath error:nil];
    }

    NSDictionary *attributes = writable_attributes([[NSFileManager defaultManager] attributesOfItemAtPath:sourcePath
                                                                                                    error:nil]);
    if (isDirectory) {
        return [[NSFileManager defaultManager] createDirectoryAtPath:targetPath withIntermediateDirectories:NO
                                                          attributes:attributes
                                                               error:nil]
            != YES;
    } else {
        if ([[NSFileManager defaultManager] copyItemAtPath:sourcePath toPath:targetPath error:nil]) {
            [[NSFileManager defaultManager] setAttributes:attributes ofItemAtPath:targetPath error:nil];
            return 0;
        }
        return 1;
    }
}

int carbon_copy(NSString *sourcePath, NSString *targetPath) {
    int result = 0;
    BOOL isDirectory = NO;
    BOOL exists = file_exists_or_symlink(sourcePath, &isDirectory);
    if (exists) {
        if (isDirectory) {
            result = carbon_copy_single(sourcePath, targetPath);
            if (result == 0) {
                NSDirectoryEnumerator *enumerator = [[NSFileManager defaultManager] enumeratorAtPath:sourcePath];
                for (NSString *relativePath in enumerator) {
                    @autoreleasepool {
                        NSString *subSourcePath = [sourcePath stringByAppendingPathComponent:relativePath];
                        NSString *subTargetPath = [targetPath stringByAppendingPathComponent:relativePath];
                        result = carbon_copy_single(subSourcePath, subTargetPath);
                        if (result != 0)
                            break;
                    }
                }
            }

        } else {
            result = carbon_copy_single(sourcePath, targetPath);
        }
    } else {
        result = 1;
    }
    return result;
}
