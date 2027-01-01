/* Tests that the trust cache takes new hashes wherever the kernel loads the signed sources.
 *
 * The mock kernel has two windows of 4 GiB. After every single write it looks up, the way the kernel does,
 * each hash that has to be trusted at that moment. A gap would end a program that starts just then. */
#include "trustcache_nokcall_controller.h"
#include "trustcache_nokcall_model.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define WINDOW_SIZE UINT64_C(0x8000)
#define NEAR UINT64_C(0xfffffff000000000)
#define FAR UINT64_C(0xfffffff100000000)
#define LIST_SLOT NEAR
#define NODE_SIZE 0x20
#define CAPACITY 8
#define SIGNED_COUNT CAPACITY
#define MODULE_SIZE (TCNM_FILE_HEADER_SIZE + CAPACITY * TCNM_ENTRY_V1_SIZE)
#define SHARED_TYPE 2

static uint8_t gMemory[2][WINDOW_SIZE];
static uint64_t gNextFree[2];
static const uint64_t *gReloads;
static size_t gReloadCount, gReloadsUsed;
static uint8_t gTrusted[64];
static size_t gTrustedCount;
static int gGaps, gFailures;

void trustcache_diag_record_failure(const char *step, int status, const char *format, ...) {
    (void)step, (void)status, (void)format;
}

void trustcache_diag_append(const char *key, const char *format, ...) {
    (void)key, (void)format;
}

const char *jbstatus_string(int status) {
    (void)status;
    return "";
}

static void check(bool passed, const char *test, const char *what) {
    if (passed)
        return;
    fprintf(stderr, "error: trust cache: %s: %s\n", test, what);
    gFailures++;
}

static uint8_t *memory(uint64_t address, size_t size) {
    uint64_t base = address >= FAR ? FAR : NEAR;
    if (address < base || address - base > WINDOW_SIZE || size > WINDOW_SIZE - (address - base))
        return NULL;
    return gMemory[base == FAR] + (address - base);
}

static uint64_t load64(uint64_t address) {
    uint64_t value = 0;
    memcpy(&value, memory(address, sizeof(value)), sizeof(value));
    return value;
}

static void make_hash(uint8_t seed, uint8_t hash[TCNM_HASH_SIZE]) {
    memset(hash, seed, TCNM_HASH_SIZE);
}

/* What the kernel does: every module of the list, with a binary search over all its entries. */
static bool kernel_trusts(uint8_t seed) {
    uint8_t hash[TCNM_HASH_SIZE];
    make_hash(seed, hash);
    for (uint64_t node = load64(LIST_SLOT); node; node = load64(node)) {
        const uint8_t *entries = memory(load64(node + 0x18) + TCNM_FILE_HEADER_SIZE, CAPACITY * TCNM_ENTRY_V1_SIZE);
        size_t left = 0, right = CAPACITY;
        while (left < right) {
            size_t middle = left + (right - left) / 2;
            int order = memcmp(hash, entries + middle * TCNM_ENTRY_V1_SIZE, TCNM_HASH_SIZE);
            if (order == 0)
                return true;
            if (order < 0)
                right = middle;
            else
                left = middle + 1;
        }
    }
    return false;
}

static void look_for_gaps(void) {
    for (size_t index = 0; index < gTrustedCount; index++)
        gGaps += !kernel_trusts(gTrusted[index]);
}

static uint64_t add_module(uint64_t window, uint8_t type, const uint8_t uuid[TCNM_MARKER_SIZE]) {
    uint64_t node = window + gNextFree[window == FAR];
    uint64_t module = node + NODE_SIZE;
    uint64_t size = MODULE_SIZE, head = load64(LIST_SLOT);
    uint32_t version = 1, length = CAPACITY;
    gNextFree[window == FAR] += (NODE_SIZE + MODULE_SIZE + 7) & ~UINT64_C(7);
    memcpy(memory(node, 8), &head, sizeof(head));
    *memory(node + 0x8, 1) = type;
    memcpy(memory(node + 0x10, 8), &size, sizeof(size));
    memcpy(memory(node + 0x18, 8), &module, sizeof(module));
    memcpy(memory(module, 4), &version, sizeof(version));
    memcpy(memory(module + 4, TCNM_MARKER_SIZE), uuid, TCNM_MARKER_SIZE);
    memcpy(memory(module + 20, 4), &length, sizeof(length));
    memcpy(memory(LIST_SLOT, 8), &node, sizeof(node));
    return module;
}

static void add_signed_source(uint64_t window) {
    static const uint8_t uuid[TCNM_MARKER_SIZE] = "signed by Apple";
    uint64_t module = add_module(window, TCNM_SOURCE_OS, uuid);
    for (uint8_t index = 0; index < SIGNED_COUNT; index++)
        make_hash(0x10 + index, memory(module + TCNM_FILE_HEADER_SIZE + index * TCNM_ENTRY_V1_SIZE, TCNM_HASH_SIZE));
}

/* The singleton that the app has made before launchd takes over. */
static void add_own_singleton(uint64_t window, uint32_t usedCount) {
    uint8_t uuid[TCNM_MARKER_SIZE];
    tcnm_marker marker = {.usedCount = usedCount, .sourceKind = TCNM_SOURCE_OS};
    tcnm_marker_encode(&marker, uuid);
    uint64_t entries = add_module(window, SHARED_TYPE, uuid) + TCNM_FILE_HEADER_SIZE;
    for (uint32_t index = 0; index < usedCount; index++) {
        uint8_t *entry = memory(entries + (CAPACITY - usedCount + index) * TCNM_ENTRY_V1_SIZE, TCNM_ENTRY_V1_SIZE);
        make_hash((uint8_t)(0x40 + index), entry);
        entry[TCNM_HASH_SIZE] = 2;
        gTrusted[gTrustedCount++] = (uint8_t)(0x40 + index);
    }
}

static int mock_read(void *context, uint64_t address, void *output, size_t size) {
    (void)context;
    const uint8_t *source = memory(address, size);
    if (!source)
        return EFAULT;
    memcpy(output, source, size);
    return 0;
}

static int mock_compare_replace32(void *context, uint64_t address, uint32_t expected, uint32_t desired) {
    (void)context;
    uint8_t *target = memory(address, sizeof(desired));
    if (!target || memcmp(target, &expected, sizeof(expected)) != 0)
        return EAGAIN;
    memcpy(target, &desired, sizeof(desired));
    look_for_gaps();
    return 0;
}

static int mock_write_detached(void *context, uint64_t address, const void *bytes, size_t size) {
    (void)context;
    uint8_t *target = memory(address, size);
    if (!target)
        return EFAULT;
    for (size_t index = 0; index < size; index++) {
        target[index] = ((const uint8_t *)bytes)[index];
        look_for_gaps();
    }
    return 0;
}

static int mock_reload(void *context, uint8_t sourceKind) {
    (void)context;
    if (sourceKind != TCNM_SOURCE_OS || gReloadsUsed == gReloadCount)
        return ENOMEM;
    add_signed_source(gReloads[gReloadsUsed++]);
    look_for_gaps();
    return 0;
}

static int mock_random(void *context, void *output, size_t size) {
    (void)context;
    memset(output, 0x77, size);
    return 0;
}

static tcnc_controller *start(uint64_t source, uint32_t usedCount, const uint64_t *reloads, size_t reloadCount) {
    memset(gMemory, 0, sizeof(gMemory));
    gNextFree[0] = gNextFree[1] = 0x40;
    gTrustedCount = 0;
    gGaps = 0;
    gReloads = reloads;
    gReloadCount = reloadCount;
    gReloadsUsed = 0;
    add_own_singleton(NEAR, usedCount);
    add_signed_source(source);
    for (uint8_t index = 0; index < SIGNED_COUNT; index++)
        gTrusted[gTrustedCount++] = 0x10 + index;

    tcnc_config config = {
        .listSlot = LIST_SLOT,
        .pointerMask = UINT64_C(0xffffff8000000000),
        .pointerMinimum = UINT64_C(0xffff000000000000),
        .pageSize = 0x4000,
        .layout = {.nodeSize = NODE_SIZE, .typeOffset = 0x8, .moduleSizeOffset = 0x10, .moduleOffset = 0x18},
        .sharedType = SHARED_TYPE,
    };
    tcnc_backend backend = {
        .read = mock_read,
        .read_bulk = mock_read,
        .protected_compare_replace32 = mock_compare_replace32,
        .write_detached = mock_write_detached,
        .reload_signed_source = mock_reload,
        .random_bytes = mock_random,
    };
    tcnc_controller *controller = NULL;
    check(tcnc_controller_create(&config, &backend, &controller) == 0, "start", "no controller");
    return controller;
}

static void append(tcnc_controller *controller, const char *test, uint8_t first, uint8_t count) {
    tcnm_entry entries[2 * CAPACITY] = {0};
    for (uint8_t index = 0; index < count; index++) {
        make_hash(first + index, entries[index].hash);
        entries[index].hash_type = 2;
    }
    check(tcnc_append(controller, entries, count) == 0, test, "the hashes are refused");
    for (uint8_t index = 0; index < count; index++) {
        bool found = false;
        check(tcnc_query(controller, entries[index].hash, &found) == 0 && found, test, "a hash is not found by us");
        check(kernel_trusts(first + index), test, "a hash is not found by the kernel");
        gTrusted[gTrustedCount++] = first + index;
    }
    look_for_gaps();
    check(gGaps == 0, test, "a trusted hash was missing for a moment");
}

int main(void) {
    static const uint64_t near[] = {NEAR, NEAR, NEAR}, far[] = {FAR, FAR, FAR}, mixed[] = {NEAR, FAR, NEAR, FAR};

    tcnc_controller *controller = start(NEAR, 3, near, 3);
    append(controller, "source within reach", 0x80, 2);
    append(controller, "source within reach, again", 0x90, 1);
    check(gReloadsUsed == 1, "source within reach", "a pair takes more than one source");
    tcnc_controller_destroy(controller);

    controller = start(FAR, 3, far, 3);
    append(controller, "source out of reach", 0x80, 2);
    append(controller, "source out of reach, again", 0x90, 1);
    append(controller, "source out of reach, third time", 0xa0, 1);
    check(gReloadsUsed == 2, "source out of reach", "the new group does not become a pair");
    tcnc_controller_destroy(controller);

    controller = start(FAR, CAPACITY, far, 3);
    append(controller, "full, source out of reach", 0x80, 2);
    tcnc_controller_destroy(controller);

    controller = start(FAR, 1, mixed, 4);
    for (uint8_t index = 0; index < 4; index++)
        append(controller, "sources in both windows", 0x80 + index, 1);
    tcnc_controller_destroy(controller);

    controller = start(FAR, 3, NULL, 0);
    tcnm_entry entry = {.hash_type = 2};
    make_hash(0x80, entry.hash);
    check(tcnc_append(controller, &entry, 1) != 0, "no second source", "the failure is not reported");
    look_for_gaps();
    check(gGaps == 0, "no second source", "a trusted hash is lost");
    tcnc_controller_destroy(controller);

    return gFailures ? 1 : 0;
}
