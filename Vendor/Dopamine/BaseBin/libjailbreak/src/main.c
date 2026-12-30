#include "info.h"
#include "jbclient_xpc.h"
#include "log.h"
#include "physrw.h"
#include "physrw_pte.h"
#include "primitives_IOSurface.h"
#include "translation.h"

#include <errno.h>
#include <stdlib.h>
#include <xpc/xpc.h>

int jbclient_initialize_kernel_access_internal(bool usePTETransport) {
    if (getuid() != 0)
        return -1;

    xpc_object_t xSystemInfo = NULL;
    int status = jbclient_root_get_sysinfo(&xSystemInfo);
    if (status != 0 || !xSystemInfo) {
        if (xSystemInfo)
            xpc_release(xSystemInfo);
        return status != 0 ? status : -1;
    }

    char *invalidProfileField = NULL;
    status = jbinfo_initialize_migrated_profile(xSystemInfo, &invalidProfileField);
    xpc_release(xSystemInfo);
    if (status != 0) {
        JBLogError("system-info profile migration failed status=%d field=%s recovery=%s",
                   status,
                   invalidProfileField ?: "(profile)",
                   status == ENOTSUP ? "full-rejailbreak" : "abort-userspace-reboot");
        free(invalidProfileField);
        return status;
    }
    free(invalidProfileField);

    bool singlePTE = usePTETransport || !physrw_full_handoff_enabled();
    uint64_t pageTableVirtualAddress = 0;
    if (singlePTE) {
        status = physrw_pte_preseed(&pageTableVirtualAddress);
        if (status != 0)
            return status;
    }

    uint64_t asidPtr = 0;
    status = jbclient_root_get_physrw(singlePTE, pageTableVirtualAddress, &asidPtr);
    if (status != 0)
        return status;

    status = singlePTE ? libjailbreak_physrw_pte_init(true, asidPtr) : libjailbreak_physrw_init(true);
    if (status != 0)
        return status;

    if (!libjailbreak_translation_init())
        return -1;

    if (singlePTE) {
        /* Standby handoff needs the completed translation context. */
        status = physrw_pte_prepare_standby_generation();
        if (status != 0)
            return status;
    }

    return 0;
}

int jbclient_initialize_kernel_access(void) {
    return jbclient_initialize_kernel_access_internal(false);
}

int jbclient_initialize_primitives_internal(bool usePTETransport) {
    int status = jbclient_initialize_kernel_access_internal(usePTETransport);
    if (status != 0)
        return status;

    libjailbreak_IOSurface_primitives_init();
    return 0;
}

int jbclient_initialize_primitives(void) {
    return jbclient_initialize_primitives_internal(false);
}

// Used for supporting third party legacy software that still calls this function
int jbdInitPPLRW(void) {
    return jbclient_initialize_primitives();
}
