#ifndef TRUSTCACHE_NOKCALL_OWNER_H
#define TRUSTCACHE_NOKCALL_OWNER_H

#include <stdbool.h>

#include "trustcache_nokcall_controller.h"

typedef void (*tcno_resources_destroy)(void *context);
#define TCNO_INTERNAL __attribute__((visibility("hidden")))

TCNO_INTERNAL int tcno_start(const tcnc_config *config,
                             const tcnc_backend *backend,
                             tcno_resources_destroy resourcesDestroy,
                             void *resourcesContext,
                             bool firstLoad);
TCNO_INTERNAL int tcno_append(const tcnm_entry *entries, uint32_t entryCount);
TCNO_INTERNAL int tcno_query(const uint8_t hash[TCNM_HASH_SIZE], bool *foundOut);
TCNO_INTERNAL int tcno_copy_info(tcnc_info *infoOut);
TCNO_INTERNAL int tcno_signed_sources_present(bool *osPresentOut, bool *appPresentOut);
TCNO_INTERNAL int tcno_status(void);

#endif
