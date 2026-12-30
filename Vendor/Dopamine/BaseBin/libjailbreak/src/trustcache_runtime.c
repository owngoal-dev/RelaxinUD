#include "trustcache_runtime.h"

#include <dispatch/dispatch.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

#include "info.h"
#include "jbclient_xpc.h"
#include "trustcache_dynamic.h"
#include "trustcache_nokcall_controller.h"
#include "trustcache_nokcall_kernel.h"
#include "trustcache_nokcall_model.h"
#include "trustcache_nokcall_owner.h"

static bool trustcache_uses_dynamic_backend(void) {
    static dispatch_once_t onceToken;
    static bool usesDynamicForDeviceIdentifier;
    dispatch_once(&onceToken, ^{
        char deviceIdentifier[64] = {0};
        size_t length = sizeof(deviceIdentifier);
        if (sysctlbyname("hw.machine", deviceIdentifier, &length, NULL, 0) == 0)
            usesDynamicForDeviceIdentifier = strncmp(deviceIdentifier, "AppleTV", sizeof("AppleTV") - 1) == 0
                || strncmp(deviceIdentifier, "RealityDevice", sizeof("RealityDevice") - 1) == 0;
    });
    return usesDynamicForDeviceIdentifier;
}

static int trustcache_validate_entries(const trustcache_entry_v1 *entries, uint32_t entryCount) {
    if (!entries || !entryCount)
        return EINVAL;
    for (uint32_t index = 0; index < entryCount; index++) {
        if (tcnm_hash_is_zero(entries[index].hash))
            return EINVAL;
    }
    return 0;
}

static int trustcache_serialize_info(const tcnc_info *report, xpc_object_t *infoOut) {
    xpc_object_t info = xpc_dictionary_create_empty();
    xpc_object_t sources = xpc_dictionary_create_empty();
    xpc_object_t nodes = xpc_array_create_empty();
    xpc_object_t modules = xpc_array_create_empty();
    xpc_object_t groups = xpc_array_create_empty();
    if (!info || !sources || !nodes || !modules || !groups) {
        if (info)
            xpc_release(info);
        if (sources)
            xpc_release(sources);
        if (nodes)
            xpc_release(nodes);
        if (modules)
            xpc_release(modules);
        if (groups)
            xpc_release(groups);
        return ENOMEM;
    }

    xpc_dictionary_set_uint64(info, "schema-version", report->schemaVersion);
    xpc_dictionary_set_uint64(info, "list-slot", report->listSlot);
    xpc_dictionary_set_uint64(info, "head", report->head);
    xpc_dictionary_set_bool(info, "complete", report->complete);
    xpc_dictionary_set_int64(info, "traversal-status", report->traversalStatus);
    xpc_dictionary_set_bool(sources, "os", report->osSourcePresent);
    xpc_dictionary_set_bool(sources, "app", report->appSourcePresent);
    xpc_dictionary_set_value(info, "sources", sources);
    int status = 0;

    for (uint32_t index = 0; index < report->nodeCount; index++) {
        const tcnc_node_info *node = &report->nodes[index];
        xpc_object_t value = xpc_dictionary_create_empty();
        if (!value) {
            status = ENOMEM;
            continue;
        }
        xpc_dictionary_set_uint64(value, "index", index);
        xpc_dictionary_set_uint64(value, "address", node->address);
        xpc_dictionary_set_uint64(value, "previous", node->previous);
        xpc_dictionary_set_uint64(value, "next", node->next);
        xpc_dictionary_set_uint64(value, "type", node->type);
        xpc_dictionary_set_uint64(value, "module", node->module);
        xpc_dictionary_set_uint64(value, "module-size", node->moduleSize);
        xpc_dictionary_set_uint64(value, "module-index", node->moduleIndex);
        xpc_dictionary_set_int64(value, "status", node->status);
        xpc_array_append_value(nodes, value);
        xpc_release(value);
    }
    xpc_dictionary_set_value(info, "nodes", nodes);

    for (uint32_t index = 0; index < report->moduleCount; index++) {
        const tcnc_module_info *module = &report->modules[index];
        xpc_object_t value = xpc_dictionary_create_empty();
        if (!value) {
            status = ENOMEM;
            continue;
        }
        xpc_dictionary_set_uint64(value, "index", index);
        xpc_dictionary_set_uint64(value, "address", module->address);
        xpc_dictionary_set_uint64(value, "size", module->size);
        xpc_dictionary_set_int64(value, "status", module->status);
        xpc_dictionary_set_uint64(value, "version", module->version);
        xpc_dictionary_set_data(value, "uuid", module->uuid, sizeof(module->uuid));
        xpc_dictionary_set_uint64(value, "capacity", module->capacity);
        xpc_dictionary_set_uint64(value, "stride", module->stride);
        xpc_dictionary_set_uint64(value, "used", module->usedCount);
        if (module->entries && module->entriesSize)
            xpc_dictionary_set_data(value, "entries", module->entries, module->entriesSize);
        xpc_array_append_value(modules, value);
        xpc_release(value);
    }
    xpc_dictionary_set_value(info, "modules", modules);

    for (uint32_t index = 0; index < report->groupCount; index++) {
        const tcnc_group_info *group = &report->groups[index];
        xpc_object_t value = xpc_dictionary_create_empty();
        xpc_object_t groupNodes = xpc_array_create_empty();
        xpc_object_t groupModules = xpc_array_create_empty();
        if (!value || !groupNodes || !groupModules) {
            status = ENOMEM;
            if (value)
                xpc_release(value);
            if (groupNodes)
                xpc_release(groupNodes);
            if (groupModules)
                xpc_release(groupModules);
            continue;
        }
        xpc_dictionary_set_uint64(value, "id", group->identifier);
        xpc_dictionary_set_string(value, "state", group->state);
        xpc_dictionary_set_string(value, "reason", group->reason);
        xpc_dictionary_set_int64(value, "status", group->status);
        xpc_dictionary_set_bool(value, "writable", group->writable);
        xpc_dictionary_set_uint64(value, "source-kind", group->sourceKind);
        xpc_dictionary_set_uint64(value, "capacity", group->capacity);
        xpc_dictionary_set_uint64(value, "used", group->usedCount);
        xpc_dictionary_set_uint64(value, "latest-node", group->latestNode);
        xpc_dictionary_set_uint64(value, "latest-module", group->latestModule);
        for (uint32_t item = 0; item < group->nodeCount; item++)
            xpc_array_set_uint64(groupNodes, XPC_ARRAY_APPEND, group->nodes[item]);
        for (uint32_t item = 0; item < group->moduleCount; item++)
            xpc_array_set_uint64(groupModules, XPC_ARRAY_APPEND, group->modules[item]);
        xpc_dictionary_set_value(value, "nodes", groupNodes);
        xpc_dictionary_set_value(value, "modules", groupModules);
        xpc_array_append_value(groups, value);
        xpc_release(groupNodes);
        xpc_release(groupModules);
        xpc_release(value);
    }
    xpc_dictionary_set_value(info, "groups", groups);
    xpc_release(sources);
    xpc_release(nodes);
    xpc_release(modules);
    xpc_release(groups);
    if (status != 0)
        xpc_dictionary_set_bool(info, "complete", false);
    *infoOut = info;
    return status;
}

int trustcache_owner_start(bool firstLoad, trustcache_signed_loader loader, void *loaderContext) {
    if (getpid() != 1)
        return EPERM;
    if (!trustcache_uses_dynamic_backend()) {
        if (!loader)
            return EINVAL;
        tcnk_kernel *kernel = NULL;
        int status = tcnk_kernel_create(loader, loaderContext, &kernel);
        if (status != 0)
            return status;
        tcnc_config config = {0};
        tcnc_backend backend = {0};
        status = tcnk_kernel_prepare(kernel, &config, &backend);
        if (status != 0) {
            tcnk_kernel_destroy(kernel);
            return status;
        }
        return tcno_start(&config, &backend, tcnk_kernel_destroy_context, kernel, firstLoad);
    }
    return trustcache_dynamic_owner_start();
}

int trustcache_bootstrap_append_entries(const trustcache_entry_v1 *entries,
                                        uint32_t entryCount,
                                        const cdhash_t *requiredHashes,
                                        uint32_t requiredHashCount) {
    if (getpid() == 1)
        return EPERM;
    int status = trustcache_validate_entries(entries, entryCount);
    if (status != 0 || (requiredHashCount && !requiredHashes))
        return status != 0 ? status : EINVAL;

    if (!trustcache_uses_dynamic_backend()) {
        tcnk_kernel *kernel = NULL;
        status = tcnk_kernel_create(NULL, NULL, &kernel);
        if (status != 0)
            return status;
        tcnc_config config = {0};
        tcnc_backend backend = {0};
        status = tcnk_kernel_prepare(kernel, &config, &backend);
        tcnc_controller *controller = NULL;
        if (status == 0)
            status = tcnc_controller_create(&config, &backend, &controller);
        if (status == 0) {
            status = tcnc_bootstrap_append(controller,
                                           (const tcnm_entry *)entries,
                                           entryCount,
                                           requiredHashes,
                                           requiredHashCount);
        }
        tcnc_controller_destroy(controller);
        tcnk_kernel_destroy(kernel);
        return status;
    }
    return trustcache_dynamic_bootstrap_append_entries(entries, entryCount, requiredHashes, requiredHashCount);
}

#pragma mark - Temporary bootstrap trust for IPA pre-removal

struct trustcache_bootstrap_restore {
    tcnc_bootstrap_restore *source;
};

int trustcache_bootstrap_append_entries_reversible(const trustcache_entry_v1 *entries,
                                                   uint32_t entryCount,
                                                   const cdhash_t *requiredHashes,
                                                   uint32_t requiredHashCount,
                                                   trustcache_bootstrap_restore **restoreOut) {
    if (!restoreOut)
        return EINVAL;
    *restoreOut = NULL;
    if (getpid() == 1)
        return EPERM;
    int status = trustcache_validate_entries(entries, entryCount);
    if (status != 0 || (requiredHashCount && !requiredHashes))
        return status != 0 ? status : EINVAL;
    trustcache_bootstrap_restore *restore = calloc(1, sizeof(*restore));
    if (!restore)
        return ENOMEM;

    tcnk_kernel *kernel = NULL;
    status = tcnk_kernel_create(NULL, NULL, &kernel);
    tcnc_config config = {0};
    tcnc_backend backend = {0};
    if (status == 0)
        status = tcnk_kernel_prepare(kernel, &config, &backend);
    tcnc_controller *controller = NULL;
    if (status == 0)
        status = tcnc_controller_create(&config, &backend, &controller);
    if (status == 0)
        status = tcnc_bootstrap_append_reversible(controller,
                                                  (const tcnm_entry *)entries,
                                                  entryCount,
                                                  requiredHashes,
                                                  requiredHashCount,
                                                  &restore->source);
    tcnc_controller_destroy(controller);
    tcnk_kernel_destroy(kernel);
    if (restore->source)
        *restoreOut = restore;
    else
        free(restore);
    return status;
}

int trustcache_bootstrap_restore_source(const trustcache_bootstrap_restore *restore) {
    if (!restore || !restore->source || getpid() == 1)
        return EINVAL;
    tcnk_kernel *kernel = NULL;
    int status = tcnk_kernel_create(NULL, NULL, &kernel);
    tcnc_config config = {0};
    tcnc_backend backend = {0};
    if (status == 0)
        status = tcnk_kernel_prepare(kernel, &config, &backend);
    tcnc_controller *controller = NULL;
    if (status == 0)
        status = tcnc_controller_create(&config, &backend, &controller);
    if (status == 0)
        status = tcnc_bootstrap_restore_source(controller, restore->source);
    tcnc_controller_destroy(controller);
    tcnk_kernel_destroy(kernel);
    return status;
}

void trustcache_bootstrap_restore_dispose(trustcache_bootstrap_restore *restore) {
    if (!restore)
        return;
    tcnc_bootstrap_restore_dispose(restore->source);
    free(restore);
}

#pragma mark - General trust-cache operations

int trustcache_append_entries(const trustcache_entry_v1 *entries, uint32_t entryCount) {
    int status = trustcache_validate_entries(entries, entryCount);
    if (status != 0)
        return status;
    if (getpid() != 1)
        return jbclient_root_trustcache_append_entries(entries, entryCount);
    if (!trustcache_uses_dynamic_backend())
        return tcno_append((const tcnm_entry *)entries, entryCount);
    return trustcache_dynamic_owner_append_entries(entries, entryCount);
}

int trustcache_append_cdhashes(const cdhash_t *hashes, uint32_t hashCount) {
    if (!hashes || !hashCount)
        return EINVAL;
    if ((size_t)hashCount > SIZE_MAX / sizeof(trustcache_entry_v1))
        return EOVERFLOW;
    trustcache_entry_v1 *entries = calloc(hashCount, sizeof(*entries));
    if (!entries)
        return ENOMEM;
    for (uint32_t index = 0; index < hashCount; index++) {
        memcpy(entries[index].hash, hashes[index], sizeof(entries[index].hash));
        entries[index].hash_type = 2;
    }
    int status = trustcache_append_entries(entries, hashCount);
    free(entries);
    return status;
}

int trustcache_query_cdhash(const cdhash_t hash, bool *foundOut) {
    if (foundOut)
        *foundOut = false;
    if (!hash || !foundOut || tcnm_hash_is_zero(hash))
        return EINVAL;
    if (getpid() != 1)
        return jbclient_platform_trustcache_query_cdhash(hash, foundOut);
    if (!trustcache_uses_dynamic_backend())
        return tcno_query(hash, foundOut);
    return trustcache_dynamic_owner_query_cdhash(hash, foundOut);
}

int trustcache_copy_info(xpc_object_t *infoOut) {
    if (!infoOut)
        return EINVAL;
    *infoOut = NULL;
    if (getpid() != 1)
        return jbclient_root_trustcache_info(infoOut);

    if (!trustcache_uses_dynamic_backend()) {
        tcnc_info report = {0};
        int reportStatus = tcno_copy_info(&report);
        int serializationStatus = trustcache_serialize_info(&report, infoOut);
        tcnc_info_dispose(&report);
        return reportStatus != 0 ? reportStatus : serializationStatus;
    }
    return trustcache_dynamic_owner_copy_info(infoOut);
}

int trustcache_owner_status(void) {
    if (getpid() != 1)
        return EPERM;
    if (!trustcache_uses_dynamic_backend())
        return tcno_status();
    return trustcache_dynamic_owner_status();
}
