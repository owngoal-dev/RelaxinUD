#ifndef __LDH_ASL_H
#define __LDH_ASL_H

#include <os/once_private.h>

struct asl_context {
    bool aslEnabled;
    const char *programName;
    int aslFD;
#if TARGET_OS_SIMULATOR && !TARGET_OS_MACCATALYST
    const char *simulatorLogPath;
    os_unfair_lock simulatorConnectLock;
#else
    os_once_t connectOnce;
#endif
};

#endif
