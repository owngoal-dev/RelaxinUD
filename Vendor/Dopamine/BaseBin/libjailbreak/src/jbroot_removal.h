#ifndef LJB_JBROOT_REMOVAL_H
#define LJB_JBROOT_REMOVAL_H

#ifdef __OBJC__

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/**
 * Removes one validated `.jbroot-<brand>` directory. A permission-related
 * failure gets one physical metadata-repair pass and one deletion retry.
 */
BOOL JBRemoveJailbreakRoot(NSString *path, NSError *_Nullable *_Nullable error);

NS_ASSUME_NONNULL_END

#endif

#endif
