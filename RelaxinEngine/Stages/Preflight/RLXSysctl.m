//
//  RLXSysctl.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXSysctl.h"

#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>

NSString *_Nullable rlx_sysctl_string(const char *name) {
    size_t size = 0;
    if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size == 0) {
        return nil;
    }

    char *buffer = calloc(size, sizeof(char));
    if (!buffer) {
        return nil;
    }
    if (sysctlbyname(name, buffer, &size, NULL, 0) != 0) {
        free(buffer);
        return nil;
    }

    NSString *value = [[NSString alloc] initWithBytes:buffer length:strnlen(buffer, size)
                                             encoding:NSUTF8StringEncoding];
    free(buffer);
    return value;
}
