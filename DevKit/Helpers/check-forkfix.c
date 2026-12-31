/*
 * check-forkfix — tests the iOS 27+ fork_fix executable-page reprotect planner
 * and batched hookd client without running on a device.
 *
 * Built and run by check-kernel-info.py with ASan and UBSan enabled.
 */

#include "fork_fix_reprotect.h"
#include "hookd_provider.h"
#include <libjailbreak/hookd.h>
#include <libjailbreak/info.h>

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct system_info gSystemInfo;

static bool gProviderActive;
static int gPidVersion;
static int gRpcCalls;
static int gForceRpcStatus;
static bool gForceBadReplySize;
static bool gForceBadHookCount;
static int gFailFixupIndex = -1;
static int64_t gFailFixupResult = KERN_PROTECTION_FAILURE;

struct recorded_fixup {
    pid_t pid;
    int pidVersion;
    task_port_t taskPortInClient;
    vm_address_t address;
    vm_size_t size;
    bool setMaximum;
    vm_prot_t prot;
};

static struct recorded_fixup gRecordedFixups[512];
static size_t gRecordedFixupCount;

bool hookd_provider_is_active(void) {
    return gProviderActive;
}

int proc_get_pidversion(pid_t pid) {
    (void)pid;
    return gPidVersion;
}

static int mock_hookd_send_msg(struct hookd_mach_msg *msg, struct hookd_mach_msg_reply *reply) {
    gRpcCalls++;
    if (gForceRpcStatus != 0)
        return gForceRpcStatus;

    size_t dataSize = msg->hdr.msgh_size - sizeof(*msg);
    size_t fixupCount = dataSize / sizeof(struct hookd_encoded_fixup);

    for (size_t i = 0; i < fixupCount; i++) {
        struct hookd_encoded_fixup fixup = {0};
        memcpy(&fixup, &msg->data[i * sizeof(fixup)], sizeof(fixup));
        if (gRecordedFixupCount < sizeof(gRecordedFixups) / sizeof(gRecordedFixups[0])) {
            gRecordedFixups[gRecordedFixupCount++] = (struct recorded_fixup){
                .pid = msg->clientPid,
                .pidVersion = msg->clientPidVersion,
                .taskPortInClient = msg->taskPortInClient,
                .address = fixup.address,
                .size = fixup.size,
                .setMaximum = fixup.set_maximum,
                .prot = fixup.prot,
            };
        }

        int64_t result = KERN_SUCCESS;
        if (gFailFixupIndex >= 0 && (size_t)gFailFixupIndex == i)
            result = gFailFixupResult;
        memcpy(&reply->data[i * sizeof(result)], &result, sizeof(result));
    }

    reply->hookResultsCount = gForceBadHookCount ? 1 : 0;
    reply->fixupResultsCount = fixupCount;
    reply->hdr.msgh_size = (mach_msg_size_t)(sizeof(*reply) + fixupCount * sizeof(int64_t));
    if (gForceBadReplySize)
        reply->hdr.msgh_size -= sizeof(int64_t);
    return 0;
}

int (*hookd_send_msg)(struct hookd_mach_msg *msg, struct hookd_mach_msg_reply *reply) = mock_hookd_send_msg;

static int gFailures;

static void expect(bool ok, const char *detail) {
    if (ok)
        return;
    fprintf(stderr, "FAIL: %s\n", detail);
    gFailures++;
}

static void reset_mocks(void) {
    memset(&gSystemInfo, 0, sizeof(gSystemInfo));
    gProviderActive = true;
    gPidVersion = 4242;
    gRpcCalls = 0;
    gForceRpcStatus = 0;
    gForceBadReplySize = false;
    gForceBadHookCount = false;
    gFailFixupIndex = -1;
    gFailFixupResult = KERN_PROTECTION_FAILURE;
    gRecordedFixupCount = 0;
    hookd_send_msg = mock_hookd_send_msg;
}

static void test_gating(void) {
    reset_mocks();
    gProviderActive = false;
    gSystemInfo.xnuVersion.components[0] = 13432;
    expect(!fork_fix_needs_exec_reprotect(), "inactive hookd provider must disable exec reprotect even on iOS 27");

    gProviderActive = true;
    gSystemInfo.xnuVersion.components[0] = 11417;
    expect(!fork_fix_needs_exec_reprotect(), "iOS 18 (xnu-11417) must not require exec reprotect");

    gSystemInfo.xnuVersion.components[0] = 12377;
    expect(!fork_fix_needs_exec_reprotect(), "iOS 26 (xnu-12377) must not require exec reprotect");

    gSystemInfo.xnuVersion.components[0] = 13432;
    expect(fork_fix_needs_exec_reprotect(), "iOS 27 (xnu-13432) with active hookd provider must enable exec reprotect");

    gSystemInfo.xnuVersion.components[0] = 14000;
    expect(fork_fix_needs_exec_reprotect(),
           "future XNU (>13432) with active hookd provider must enable exec reprotect");
}

static void test_collection_and_coalescing(void) {
    struct fork_fix_reprotect_list list = {0};

    // Ignored: userDebug == false
    expect(fork_fix_reprotect_collect_entry(&list, 0x10000, 0x14000, VM_PROT_READ | VM_PROT_EXECUTE,
                                            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE, false)
               == 0,
           "non-debug entry returns 0");
    expect(list.count == 0, "non-debug entry must not be collected");

    // Ignored: not executable
    expect(fork_fix_reprotect_collect_entry(&list, 0x14000, 0x18000, VM_PROT_READ | VM_PROT_WRITE,
                                            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE, true)
               == 0,
           "non-exec entry returns 0");
    expect(list.count == 0, "non-exec entry must not be collected");

    // Ignored: maxProt not writable
    expect(fork_fix_reprotect_collect_entry(&list, 0x18000, 0x1c000, VM_PROT_READ | VM_PROT_EXECUTE,
                                            VM_PROT_READ | VM_PROT_EXECUTE, true)
               == 0,
           "non-writable maxProt returns 0");
    expect(list.count == 0, "non-writable maxProt must not be collected");

    // Invalid range
    expect(fork_fix_reprotect_collect_entry(&list, 0x20000, 0x20000, VM_PROT_READ | VM_PROT_EXECUTE,
                                            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE, true)
               == EINVAL,
           "zero-length debug exec entry must return EINVAL");

    // Collected + coalesced contiguous ranges
    expect(fork_fix_reprotect_collect_entry(&list, 0x24b9bc000ULL, 0x24b9c0000ULL, VM_PROT_READ | VM_PROT_EXECUTE,
                                            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE, true)
               == 0,
           "first hooked page collected");
    expect(fork_fix_reprotect_collect_entry(&list, 0x24b9c4000ULL, 0x24b9c8000ULL, VM_PROT_READ | VM_PROT_EXECUTE,
                                            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE, true)
               == 0,
           "second hooked page collected");
    expect(fork_fix_reprotect_collect_entry(&list, 0x24b9c8000ULL, 0x24b9cc000ULL, VM_PROT_READ | VM_PROT_EXECUTE,
                                            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE, true)
               == 0,
           "adjacent hooked page coalesced");
    expect(list.count == 2, "adjacent identical-prot entries must coalesce");
    expect(list.items[0].start == 0x24b9bc000ULL && list.items[0].size == 0x4000, "first range exact");
    expect(list.items[1].start == 0x24b9c4000ULL && list.items[1].size == 0x8000, "second coalesced range exact");
    expect(list.items[1].writeProt == (VM_PROT_READ | VM_PROT_WRITE), "writeProt is RW");
    expect(list.items[1].restoreProt == (VM_PROT_READ | VM_PROT_EXECUTE), "restoreProt is RX");

    // Adjacent range with different restoreProt (RWX) must NOT coalesce
    expect(fork_fix_reprotect_collect_entry(&list, 0x24b9cc000ULL, 0x24b9d0000ULL,
                                            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
                                            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE, true)
               == 0,
           "adjacent RWX page collected");
    expect(list.count == 3, "different restoreProt must stay separate");
    expect(list.items[2].restoreProt == (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE), "RWX restoreProt exact");

    fork_fix_reprotect_list_reset(&list);
    expect(list.count == 0, "reset clears count");
    fork_fix_reprotect_list_free(&list);
    expect(list.items == NULL && list.capacity == 0, "free releases buffer");
}

static void test_batching_and_rpc(void) {
    reset_mocks();
    struct fork_fix_reprotect_list list = {0};

    // Add 100 non-contiguous ranges so batching (>84 ranges per message) must split into 2 RPCs.
    for (size_t i = 0; i < 100; i++) {
        uint64_t start = 0x200000000ULL + (uint64_t)i * 0x8000ULL;
        expect(fork_fix_reprotect_collect_entry(&list, start, start + 0x4000ULL, VM_PROT_READ | VM_PROT_EXECUTE,
                                                VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE, true)
                   == 0,
               "collect batch range");
    }
    expect(list.count == 100, "100 non-contiguous ranges collected");

    struct fork_fix_reprotect_error err = {0};
    expect(fork_fix_reprotect_child(999, &list, &err) == 0, "batched reprotect succeeds");
    expect(gRpcCalls == 2, "100 ranges must split across exactly 2 hookd RPC batches");
    expect(gRecordedFixupCount == 200, "100 ranges must emit 200 vm_protect fixups");

    for (size_t i = 0; i < 100; i++) {
        uint64_t expectedAddr = 0x200000000ULL + (uint64_t)i * 0x8000ULL;
        const struct recorded_fixup *first = &gRecordedFixups[2 * i];
        const struct recorded_fixup *second = &gRecordedFixups[2 * i + 1];
        expect(first->pid == 999 && first->pidVersion == 4242 && first->taskPortInClient == (task_port_t)-1,
               "first fixup targets child pid/pidversion with taskPortInClient=-1");
        expect(first->address == expectedAddr && first->size == 0x4000 && !first->setMaximum
                   && first->prot == (VM_PROT_READ | VM_PROT_WRITE),
               "first fixup transitions to RW");
        expect(second->address == expectedAddr && second->size == 0x4000 && !second->setMaximum
                   && second->prot == (VM_PROT_READ | VM_PROT_EXECUTE),
               "second fixup restores RX");
    }

    fork_fix_reprotect_list_free(&list);
}

static void test_error_paths(void) {
    struct fork_fix_reprotect_list list = {0};
    expect(fork_fix_reprotect_collect_entry(&list, 0x24b9bc000ULL, 0x24b9c0000ULL, VM_PROT_READ | VM_PROT_EXECUTE,
                                            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE, true)
               == 0,
           "collect single range for error tests");

    struct fork_fix_reprotect_error err = {0};

    // Inactive provider
    reset_mocks();
    gProviderActive = false;
    expect(fork_fix_reprotect_child(100, &list, &err) == ENOTSUP, "inactive provider returns ENOTSUP");
    expect(err.stage && strcmp(err.stage, "child-reprotect-unavailable") == 0, "stage unavailable");

    // Invalid pidversion
    reset_mocks();
    gPidVersion = 0;
    expect(fork_fix_reprotect_child(100, &list, &err) == ESRCH, "invalid pidversion returns ESRCH");
    expect(err.stage && strcmp(err.stage, "child-reprotect-pidversion") == 0, "stage pidversion");

    // RPC transport failure
    reset_mocks();
    gForceRpcStatus = ETIMEDOUT;
    expect(fork_fix_reprotect_child(100, &list, &err) == ETIMEDOUT, "rpc failure propagates status");
    expect(err.stage && strcmp(err.stage, "child-reprotect-rpc") == 0 && err.address == 0x24b9bc000ULL
               && err.size == 0x4000,
           "rpc failure reports stage and range");

    // Malformed reply size
    reset_mocks();
    gForceBadReplySize = true;
    expect(fork_fix_reprotect_child(100, &list, &err) == EIO, "bad reply size returns EIO");
    expect(err.stage && strcmp(err.stage, "child-reprotect-reply") == 0, "stage reply");

    // Malformed hookResultsCount
    reset_mocks();
    gForceBadHookCount = true;
    expect(fork_fix_reprotect_child(100, &list, &err) == EIO, "non-zero hookResultsCount returns EIO");
    expect(err.stage && strcmp(err.stage, "child-reprotect-reply") == 0, "stage reply hook count");

    // Non-KERN_SUCCESS vm_protect result
    reset_mocks();
    gFailFixupIndex = 1;
    gFailFixupResult = KERN_PROTECTION_FAILURE;
    expect(fork_fix_reprotect_child(100, &list, &err) == KERN_PROTECTION_FAILURE, "apply failure propagates kr");
    expect(err.stage && strcmp(err.stage, "child-reprotect-apply") == 0 && err.address == 0x24b9bc000ULL,
           "apply failure reports stage and failing range");

    // Negative hookd error (-1 from extract_task_port) normalizes to EIO
    reset_mocks();
    gFailFixupIndex = 0;
    gFailFixupResult = -1;
    expect(fork_fix_reprotect_child(100, &list, &err) == EIO, "negative hookd result normalizes to EIO");
    expect(err.stage && strcmp(err.stage, "child-reprotect-apply") == 0, "negative apply stage");

    fork_fix_reprotect_list_free(&list);
}

int main(void) {
    test_gating();
    test_collection_and_coalescing();
    test_batching_and_rpc();
    test_error_paths();
    return gFailures != 0;
}
