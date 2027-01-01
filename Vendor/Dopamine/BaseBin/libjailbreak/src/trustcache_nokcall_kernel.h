#ifndef TRUSTCACHE_NOKCALL_KERNEL_H
#define TRUSTCACHE_NOKCALL_KERNEL_H

#include <stdint.h>

#include "trustcache_nokcall_controller.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct tcnk_kernel tcnk_kernel;
#define TCNK_INTERNAL __attribute__((visibility("hidden")))

typedef int (*tcnk_reload_signed_source)(void *context, uint8_t sourceKind);

/* Resolves the exact PPL/TXM loadable trust-cache list slot. */
TCNK_INTERNAL int tcnk_kernel_create(tcnk_reload_signed_source reload, void *reloadContext, tcnk_kernel **kernelOut);

/* Produces caller-owned value views whose context remains valid with kernel. */
TCNK_INTERNAL int tcnk_kernel_prepare(tcnk_kernel *kernel, tcnc_config *configOut, tcnc_backend *backendOut);

TCNK_INTERNAL void tcnk_kernel_destroy(tcnk_kernel *kernel);

/* Exact tcno_resources_destroy-compatible adapter for owner composition. */
TCNK_INTERNAL void tcnk_kernel_destroy_context(void *context);

#ifdef __cplusplus
}
#endif

#endif
