#ifndef TRUSTCACHE_NOKCALL_CONTROLLER_H
#define TRUSTCACHE_NOKCALL_CONTROLLER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "trustcache_nokcall_layout.h"
#include "trustcache_nokcall_model.h"

typedef struct tcnc_controller tcnc_controller;
#define TCNC_INTERNAL __attribute__((visibility("hidden")))

typedef struct {
    int (*read)(void *context, uint64_t address, void *output, size_t size);
    int (*read_bulk)(void *context, uint64_t address, void *output, size_t size);
    int (*protected_compare_replace32)(void *context, uint64_t address, uint32_t expected, uint32_t desired);
    int (*write_detached)(void *context, uint64_t address, const void *bytes, size_t size);
    int (*reload_signed_source)(void *context, uint8_t sourceKind);
    int (*random_bytes)(void *context, void *output, size_t size);
    void *context;
} tcnc_backend;

typedef struct {
    uint64_t listSlot;
    uint64_t pointerMask;
    uint64_t pointerMinimum;
    uint64_t pageSize;
    tcnl_layout layout;
    uint8_t sharedType;
} tcnc_config;

typedef struct {
    uint64_t address;
    uint64_t previous;
    uint64_t next;
    uint64_t module;
    uint64_t moduleSize;
    uint32_t moduleIndex;
    uint32_t status;
    uint8_t type;
} tcnc_node_info;

typedef struct {
    uint64_t address;
    uint64_t size;
    uint32_t status;
    uint32_t version;
    uint32_t capacity;
    uint32_t stride;
    uint32_t usedCount;
    uint8_t uuid[TCNM_MARKER_SIZE];
    uint8_t *entries;
    size_t entriesSize;
} tcnc_module_info;

typedef struct {
    uint32_t identifier;
    uint32_t status;
    uint32_t usedCount;
    uint32_t capacity;
    uint64_t latestNode;
    uint64_t latestModule;
    uint8_t sourceKind;
    bool writable;
    char state[24];
    char reason[64];
    uint64_t *nodes;
    uint32_t nodeCount;
    uint64_t *modules;
    uint32_t moduleCount;
} tcnc_group_info;

typedef struct {
    uint32_t schemaVersion;
    uint64_t listSlot;
    uint64_t head;
    bool complete;
    int traversalStatus;
    bool osSourcePresent;
    bool appSourcePresent;
    tcnc_node_info *nodes;
    uint32_t nodeCount;
    tcnc_module_info *modules;
    uint32_t moduleCount;
    tcnc_group_info *groups;
    uint32_t groupCount;
} tcnc_info;

TCNC_INTERNAL int tcnc_controller_create(const tcnc_config *config,
                                         const tcnc_backend *backend,
                                         tcnc_controller **controllerOut);
TCNC_INTERNAL void tcnc_controller_destroy(tcnc_controller *controller);

TCNC_INTERNAL int tcnc_bootstrap_append(tcnc_controller *controller,
                                        const tcnm_entry *entries,
                                        uint32_t entryCount,
                                        const cdhash_t *requiredHashes,
                                        uint32_t requiredHashCount);

#pragma mark - Temporary bootstrap trust for IPA pre-removal

/* Internal snapshot of the exact signed-carrier bytes overwritten by bootstrap append. */
typedef struct tcnc_bootstrap_restore tcnc_bootstrap_restore;
TCNC_INTERNAL int tcnc_bootstrap_append_reversible(tcnc_controller *controller,
                                                   const tcnm_entry *entries,
                                                   uint32_t entryCount,
                                                   const cdhash_t *requiredHashes,
                                                   uint32_t requiredHashCount,
                                                   tcnc_bootstrap_restore **restoreOut);
TCNC_INTERNAL int tcnc_bootstrap_restore_source(tcnc_controller *controller, const tcnc_bootstrap_restore *restore);
TCNC_INTERNAL void tcnc_bootstrap_restore_dispose(tcnc_bootstrap_restore *restore);

#pragma mark - General trust-cache operations

TCNC_INTERNAL int tcnc_append(tcnc_controller *controller, const tcnm_entry *entries, uint32_t entryCount);
TCNC_INTERNAL int tcnc_query(tcnc_controller *controller, const uint8_t hash[TCNM_HASH_SIZE], bool *foundOut);
TCNC_INTERNAL int tcnc_copy_info(tcnc_controller *controller, tcnc_info *infoOut);
TCNC_INTERNAL void tcnc_info_dispose(tcnc_info *info);
TCNC_INTERNAL int tcnc_signed_sources_present(tcnc_controller *controller, bool *osPresentOut, bool *appPresentOut);

#endif
