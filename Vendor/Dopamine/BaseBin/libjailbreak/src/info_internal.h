#ifndef INFO_INTERNAL_H
#define INFO_INTERNAL_H

#include "info.h"

/*
 * The part of gSystemInfo that translating a kernel address needs, for kernel_access_init.
 * found only has to have staticBase and T1SZ_BOOT, which every kernelcache tells by itself.
 */
int jbinfo_begin(xpc_object_t found, uint64_t kernelBase, uint64_t kernelTTEP, const char **fieldOut);

/* Sets xnuVersion and every FIXED field. Some depend on FOUND fields, so those come first. */
void jbinfo_set_fixed_fields(struct system_info *info);

#endif
