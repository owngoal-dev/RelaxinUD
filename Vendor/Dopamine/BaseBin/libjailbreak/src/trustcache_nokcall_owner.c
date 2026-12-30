#include "trustcache_nokcall_owner.h"
#include "log.h"

#include <errno.h>
#include <pthread.h>
#include <unistd.h>

typedef struct {
    pthread_mutex_t lock;
    tcnc_controller *controller;
    tcno_resources_destroy resourcesDestroy;
    void *resourcesContext;
} tcno_owner;

static tcno_owner gOwner = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
};

static int tcno_status_value(int status) {
    return status == 0 ? 0 : (status > 0 ? status : EIO);
}

static int tcno_lock(void) {
    if (getpid() != 1)
        return EPERM;
    int status = pthread_mutex_lock(&gOwner.lock);
    if (status != 0)
        return status;
    if (!gOwner.controller) {
        pthread_mutex_unlock(&gOwner.lock);
        return ENXIO;
    }
    return 0;
}

int tcno_start(const tcnc_config *config,
               const tcnc_backend *backend,
               tcno_resources_destroy resourcesDestroy,
               void *resourcesContext,
               bool firstLoad) {
    if (getpid() != 1) {
        if (resourcesDestroy)
            resourcesDestroy(resourcesContext);
        return EPERM;
    }
    if (!config || !backend) {
        if (resourcesDestroy)
            resourcesDestroy(resourcesContext);
        return EINVAL;
    }
    int status = pthread_mutex_lock(&gOwner.lock);
    if (status != 0) {
        if (resourcesDestroy)
            resourcesDestroy(resourcesContext);
        return status;
    }
    if (gOwner.controller) {
        pthread_mutex_unlock(&gOwner.lock);
        if (resourcesDestroy)
            resourcesDestroy(resourcesContext);
        return EALREADY;
    }

    tcnc_controller *controller = NULL;
    status = tcno_status_value(tcnc_controller_create(config, backend, &controller));
    if (status != 0) {
        pthread_mutex_unlock(&gOwner.lock);
        if (resourcesDestroy)
            resourcesDestroy(resourcesContext);
        return status;
    }
    gOwner.controller = controller;
    gOwner.resourcesDestroy = resourcesDestroy;
    gOwner.resourcesContext = resourcesContext;

    if (firstLoad) {
        if (backend->reload_signed_source) {
            backend->reload_signed_source(backend->context, TCNM_SOURCE_OS);
            backend->reload_signed_source(backend->context, TCNM_SOURCE_APP);
        }
    }
    pthread_mutex_unlock(&gOwner.lock);
    return 0;
}

int tcno_append(const tcnm_entry *entries, uint32_t entryCount) {
    if (!entries || !entryCount)
        return EINVAL;
    int status = tcno_lock();
    if (status != 0)
        return status;
    status = tcno_status_value(tcnc_append(gOwner.controller, entries, entryCount));
    pthread_mutex_unlock(&gOwner.lock);
    return status;
}

int tcno_query(const uint8_t hash[TCNM_HASH_SIZE], bool *foundOut) {
    if (foundOut)
        *foundOut = false;
    if (!hash || !foundOut)
        return EINVAL;
    int status = tcno_lock();
    if (status != 0)
        return status;
    status = tcno_status_value(tcnc_query(gOwner.controller, hash, foundOut));
    pthread_mutex_unlock(&gOwner.lock);
    return status;
}

int tcno_copy_info(tcnc_info *infoOut) {
    if (!infoOut)
        return EINVAL;
    int status = tcno_lock();
    if (status != 0)
        return status;
    status = tcno_status_value(tcnc_copy_info(gOwner.controller, infoOut));
    pthread_mutex_unlock(&gOwner.lock);
    return status;
}

int tcno_signed_sources_present(bool *osPresentOut, bool *appPresentOut) {
    if (osPresentOut)
        *osPresentOut = false;
    if (appPresentOut)
        *appPresentOut = false;
    if (!osPresentOut || !appPresentOut)
        return EINVAL;
    int status = tcno_lock();
    if (status != 0)
        return status;
    status = tcno_status_value(tcnc_signed_sources_present(gOwner.controller, osPresentOut, appPresentOut));
    pthread_mutex_unlock(&gOwner.lock);
    return status;
}

int tcno_status(void) {
    if (getpid() != 1)
        return EPERM;
    int status = pthread_mutex_lock(&gOwner.lock);
    if (status != 0)
        return status;
    status = gOwner.controller ? 0 : ENXIO;
    pthread_mutex_unlock(&gOwner.lock);
    return status;
}
