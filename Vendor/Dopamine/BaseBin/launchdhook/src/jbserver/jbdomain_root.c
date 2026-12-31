#include "jbserver_global.h"
#include "root_mac_label.h"
#include "root_ucred_escrow.h"

#include <errno.h>
#include <libjailbreak/info.h>
#include <libjailbreak/jbserver_boomerang.h>
#include <libjailbreak/kernel.h>
#include <libjailbreak/primitives.h>
#include <libjailbreak/roothider.h>
#include <libjailbreak/roothider/crashreporter.h>
#include <libjailbreak/trustcache_runtime.h>
#include <libjailbreak/util.h>

static bool root_domain_allowed(audit_token_t clientToken) {
    return (audit_token_to_euid(clientToken) == 0);
}

static int root_get_physrw(audit_token_t *clientToken,
                           bool singlePTE,
                           uint64_t pageTableVirtualAddress,
                           uint64_t *singlePTEAsidPtr) {
    return boomerang_get_physrw(clientToken, singlePTE, pageTableVirtualAddress, singlePTEAsidPtr);
}

static int root_get_sysinfo(xpc_object_t *sysInfoOut) {
    return boomerang_get_sysinfo(sysInfoOut);
}

static int root_steal_ucred(audit_token_t *clientToken,
                            uint64_t ucred,
                            bool discardOriginal,
                            uint64_t *orgUcred,
                            uint64_t *sourceRuid,
                            uint64_t *targetRuid,
                            bool *transitionRequired) {
    // A missing discard flag preserves the returned exact handle.
    return root_ucred_escrow_begin(clientToken,
                                   ucred,
                                   !discardOriginal,
                                   orgUcred,
                                   sourceRuid,
                                   targetRuid,
                                   transitionRequired);
}

static int root_steal_ucred_commit(audit_token_t *clientToken, uint64_t *orgUcred) {
    return root_ucred_escrow_commit(clientToken, orgUcred);
}

static int root_steal_ucred_cancel(audit_token_t *clientToken) {
    return root_ucred_escrow_cancel(clientToken);
}

static int root_steal_ucred_finish(audit_token_t *clientToken) {
    return root_ucred_escrow_finish(clientToken);
}

static int root_set_mac_label(audit_token_t *clientToken, uint64_t slot, uint64_t newLabel, uint64_t *orgLabel) {
    return root_mac_label_set(clientToken, slot, newLabel, orgLabel);
}

static int root_trustcache_info(xpc_object_t *infoOut) {
    return trustcache_copy_info(infoOut);
}

int trustcache_ipc_append_entries(xpc_object_t entriesData) {
    if (!entriesData || xpc_get_type(entriesData) != XPC_TYPE_DATA) {
        return EINVAL;
    }
    size_t size = xpc_data_get_length(entriesData);
    if (size == 0 || size % JBS_TRUSTCACHE_ENTRY_SIZE != 0) {
        return EINVAL;
    }
    size_t entryCount = size / JBS_TRUSTCACHE_ENTRY_SIZE;
    if (entryCount > UINT32_MAX)
        return EOVERFLOW;
    const void *entries = xpc_data_get_bytes_ptr(entriesData);
    if (!entries)
        return EINVAL;
    _Static_assert(sizeof(trustcache_entry_v1) == JBS_TRUSTCACHE_ENTRY_SIZE,
                   "trust cache IPC entry size must stay stable");
    return trustcache_append_entries(entries, (uint32_t)entryCount);
}

int trustcache_ipc_query_cdhash(xpc_object_t hashData, bool *foundOut) {
    if (!foundOut)
        return EINVAL;
    *foundOut = false;
    if (!hashData || xpc_get_type(hashData) != XPC_TYPE_DATA
        || xpc_data_get_length(hashData) != JBS_TRUSTCACHE_HASH_SIZE) {
        return EINVAL;
    }
    const uint8_t *hash = xpc_data_get_bytes_ptr(hashData);
    return hash ? trustcache_query_cdhash(hash, foundOut) : EINVAL;
}

int trustcache_ipc_owner_status(void) {
    return trustcache_owner_status();
}

#if DEBUG
static int root_crashreporter_test(uint64_t action) {
    return crashreporter_test_trigger((CRASHREPORTER_TEST_ACTION)action);
}
#endif

struct jbserver_domain gRootDomain = {
	.permissionHandler = root_domain_allowed,
	.actions = {
		// JBS_ROOT_GET_PHYSRW
		{
			.handler = root_get_physrw,
			.args = (jbserver_arg[]){
				{ .name = "caller-token", .type = JBS_TYPE_CALLER_TOKEN, .out = false },
				{ .name = "single-pte", .type = JBS_TYPE_BOOL, .out = false },
				{ .name = "single-pte-page-table", .type = JBS_TYPE_UINT64, .out = false },
				{ .name = "single-pte-asid-ptr", .type = JBS_TYPE_UINT64, .out = true },
				{ 0 },
			},
		},
		// JBS_ROOT_RESERVED_2
		JBSERVER_RESERVED_ACTION,
		// JBS_ROOT_GET_SYSINFO
		{
			.handler = root_get_sysinfo,
			.args = (jbserver_arg[]){
				{ .name = "sysinfo", .type = JBS_TYPE_DICTIONARY, .out = true },
				{ 0 },
			},
		},
		// JBS_ROOT_STEAL_UCRED
		{
			.handler = root_steal_ucred,
			.args = (jbserver_arg[]){
				{ .name = "caller-token", .type = JBS_TYPE_CALLER_TOKEN, .out = false },
				{ .name = "ucred", .type = JBS_TYPE_UINT64, .out = false },
				{ .name = "discard-original", .type = JBS_TYPE_BOOL, .out = false },
				{ .name = "org-ucred", .type = JBS_TYPE_UINT64, .out = true },
				{ .name = "source-ruid", .type = JBS_TYPE_UINT64, .out = true },
				{ .name = "target-ruid", .type = JBS_TYPE_UINT64, .out = true },
				{ .name = "transition-required", .type = JBS_TYPE_BOOL, .out = true },
				{ 0 },
			},
		},
		// JBS_ROOT_SET_MAC_LABEL
		{
			.handler = root_set_mac_label,
			.args = (jbserver_arg[]){
				{ .name = "caller-token", .type = JBS_TYPE_CALLER_TOKEN, .out = false },
				{ .name = "slot", .type = JBS_TYPE_UINT64, .out = false },
				{ .name = "label", .type = JBS_TYPE_UINT64, .out = false },
				{ .name = "org-label", .type = JBS_TYPE_UINT64, .out = true },
				{ 0 },
			},
		},
		// JBS_ROOT_TRUSTCACHE_INFO
		{
			.handler = root_trustcache_info,
			.args = (jbserver_arg[]){
				{ .name = "tc-info", .type = JBS_TYPE_DICTIONARY, .out = true },
				{ 0 },
			},
		},
		// JBS_ROOT_TRUSTCACHE_APPEND_ENTRIES
		{
			.handler = trustcache_ipc_append_entries,
			.args = (jbserver_arg[]){
				{ .name = "entries", .type = JBS_TYPE_XPC_GENERIC, .out = false },
				{ 0 },
			},
		},
		// JBS_ROOT_TRUSTCACHE_QUERY_CDHASH
		{
			.handler = trustcache_ipc_query_cdhash,
			.args = (jbserver_arg[]){
				{ .name = "cdhash", .type = JBS_TYPE_XPC_GENERIC, .out = false },
				{ .name = "found", .type = JBS_TYPE_BOOL, .out = true },
				{ 0 },
			},
		},
		// JBS_ROOT_TRUSTCACHE_OWNER_STATUS
		{
			.handler = trustcache_ipc_owner_status,
			.args = (jbserver_arg[]){
				{ 0 },
			},
		},
		// JBS_ROOT_STEAL_UCRED_COMMIT
		{
			.handler = root_steal_ucred_commit,
			.args = (jbserver_arg[]){
				{ .name = "caller-token", .type = JBS_TYPE_CALLER_TOKEN, .out = false },
				{ .name = "org-ucred", .type = JBS_TYPE_UINT64, .out = true },
				{ 0 },
			},
		},
		// JBS_ROOT_STEAL_UCRED_CANCEL
		{
			.handler = root_steal_ucred_cancel,
			.args = (jbserver_arg[]){
				{ .name = "caller-token", .type = JBS_TYPE_CALLER_TOKEN, .out = false },
				{ 0 },
			},
		},
		// JBS_ROOT_STEAL_UCRED_FINISH
		{
			.handler = root_steal_ucred_finish,
			.args = (jbserver_arg[]){
				{ .name = "caller-token", .type = JBS_TYPE_CALLER_TOKEN, .out = false },
				{ 0 },
			},
		},
#if DEBUG
		// JBS_ROOT_CRASHREPORTER_TEST
		{
			.handler = root_crashreporter_test,
			.args = (jbserver_arg[]){
				{ .name = "test-action", .type = JBS_TYPE_UINT64, .out = false },
				{ 0 },
			},
		},
#endif
		{ 0 },
	},
};
