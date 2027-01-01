#ifndef __LDH_ASL_H
#define __LDH_ASL_H

#include <os/once_private.h>

struct asl_context {
    bool aslEnabled;
    const char *programName;
    int aslFD;
    os_once_t connectOnce;
};

#endif
