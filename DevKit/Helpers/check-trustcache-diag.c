/* Host test of trustcache_diag and trustcache_nokcall failure diagnostics. */
#include "info.h"
#include "primitives.h"
#include "trustcache_diag.h"
#include "trustcache_nokcall_controller.h"
#include "trustcache_nokcall_kernel.h"
#include "trustcache_nokcall_layout.h"
#include "trustcache_nokcall_model.h"
#include "trustcache_nokcall_word32.h"

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct system_info gSystemInfo;
struct kernel_primitives gPrimitives;

uint64_t get_vm_real_kernel_page_size(void) {
    return 0x4000;
}

bool rlx_internal_scattered_read_enabled(void) {
    return false;
}

int rlx_internal_scattered_kreadbuf(uint64_t kaddr, void *output, size_t size) {
    (void)kaddr;
    (void)output;
    (void)size;
    return ENOTSUP;
}

int kwritebuf_protected(uint64_t kaddr, const void *input, size_t size) {
    (void)kaddr;
    (void)input;
    (void)size;
    return ENOTSUP;
}

static int gFailures;

static void expect(bool condition, const char *name, const char *detail) {
    if (condition)
        return;
    fprintf(stderr, "error: %s failed%s%s\n", name, detail ? ": " : "", detail ? detail : "");
    gFailures++;
}

static void expect_contains(const char *haystack, const char *needle, const char *name) {
    if (strstr(haystack, needle) != NULL)
        return;
    fprintf(stderr, "error: %s missing \"%s\" in:\n%s\n", name, needle, haystack);
    gFailures++;
}

/* Minimal mock kernel memory backed by a flat address-mapped table. */
#define MOCK_BASE UINT64_C(0xfffffff000000000)
#define MOCK_PHYS_BASE UINT64_C(0x800000000)
#define MOCK_SIZE 0x4000

typedef struct {
    uint8_t memory[MOCK_SIZE];
    int failWriteAtCall;
    int writeCalls;
} mock_backend_state;

static mock_backend_state *gKernelMock;

static int mock_read(void *context, uint64_t address, void *output, size_t size) {
    mock_backend_state *state = context;
    if (address < MOCK_BASE || address - MOCK_BASE > MOCK_SIZE || size > MOCK_SIZE - (address - MOCK_BASE))
        return EFAULT;
    memcpy(output, state->memory + (address - MOCK_BASE), size);
    return 0;
}

static int mock_compare_replace32(void *context, uint64_t address, uint32_t expected, uint32_t desired) {
    mock_backend_state *state = context;
    state->writeCalls++;
    if (state->failWriteAtCall > 0 && state->writeCalls == state->failWriteAtCall)
        return EAGAIN;
    if (address < MOCK_BASE || address - MOCK_BASE > MOCK_SIZE - sizeof(uint32_t))
        return EFAULT;
    uint32_t current = 0;
    memcpy(&current, state->memory + (address - MOCK_BASE), sizeof(current));
    if (current != expected)
        return EAGAIN;
    memcpy(state->memory + (address - MOCK_BASE), &desired, sizeof(desired));
    return 0;
}

static int mock_write_detached(void *context, uint64_t address, const void *bytes, size_t size) {
    mock_backend_state *state = context;
    if (address < MOCK_BASE || address - MOCK_BASE > MOCK_SIZE || size > MOCK_SIZE - (address - MOCK_BASE))
        return EFAULT;
    memcpy(state->memory + (address - MOCK_BASE), bytes, size);
    return 0;
}

static int mock_kreadbuf(uint64_t kaddr, void *output, size_t size) {
    return mock_read(gKernelMock, kaddr, output, size);
}

static uint64_t mock_kvtophys(uint64_t va) {
    if (va < MOCK_BASE || va - MOCK_BASE >= MOCK_SIZE)
        return 0;
    return MOCK_PHYS_BASE + (va - MOCK_BASE);
}

uint64_t kvtophys(uint64_t va) {
    return mock_kvtophys(va);
}

static int mock_physreadbuf(uint64_t pa, void *output, size_t size) {
    if (pa < MOCK_PHYS_BASE || pa - MOCK_PHYS_BASE > MOCK_SIZE || size > MOCK_SIZE - (pa - MOCK_PHYS_BASE))
        return EFAULT;
    memcpy(output, gKernelMock->memory + (pa - MOCK_PHYS_BASE), size);
    return 0;
}

static int mock_protected_kwrite32(uint64_t kaddr, uint32_t value) {
    if (kaddr < MOCK_BASE || kaddr - MOCK_BASE > MOCK_SIZE - sizeof(uint32_t))
        return EFAULT;
    memcpy(gKernelMock->memory + (kaddr - MOCK_BASE), &value, sizeof(value));
    return 0;
}

static void write_u64(uint8_t *buffer, size_t offset, uint64_t value) {
    memcpy(buffer + offset, &value, sizeof(value));
}

static void write_u32(uint8_t *buffer, size_t offset, uint32_t value) {
    memcpy(buffer + offset, &value, sizeof(value));
}

static void test_diag_basics_and_errno(void) {
    trustcache_diag_reset();
    errno = ENOEXEC;
    trustcache_diag_append("k1", "line1\nline2\rline3");
    expect(errno == ENOEXEC, "append preserves errno", NULL);

    uint8_t sample[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    trustcache_diag_append_hex("raw", sample, sizeof(sample));
    expect(errno == ENOEXEC, "append_hex preserves errno", NULL);

    trustcache_diag_set_signature_failure("not_adhoc", "decoded=%d", 0);
    expect(errno == ENOEXEC, "set_signature_failure preserves errno", NULL);
    expect_contains(trustcache_diag_signature_failure(), "not_adhoc (decoded=0)", "signature failure string");

    char out[TRUSTCACHE_DIAG_CAPACITY];
    size_t len = trustcache_diag_copy(out, sizeof(out));
    expect(len > 0 && errno == ENOEXEC, "copy preserves errno", NULL);
    expect_contains(out, "k1=line1 line2 line3", "newline sanitized");
    expect_contains(out, "raw=0011223344556677 8899aabbccddeeff", "hex grouped by 8 bytes");

    /* Truncation should remain clean and emit marker. */
    trustcache_diag_reset();
    for (int i = 0; i < 200; i++) {
        trustcache_diag_append("pad", "0123456789abcdef0123456789abcdef0123456789abcdef");
    }
    len = trustcache_diag_copy(out, sizeof(out));
    expect(len < sizeof(out), "truncated copy stays within buffer", NULL);
    expect_contains(out, "tc_diag_truncated=true", "truncation marker present");
}

static void test_layout_diagnostics(void) {
    char out[TRUSTCACHE_DIAG_CAPACITY];

    trustcache_diag_reset();
    tcnl_layout badRequired = {.nodeSize = 0x20, .nextOffset = 0, .typeOffset = 0, .moduleOffset = 0x18};
    expect(tcnl_layout_validate(&badRequired) == EPROTO, "missing typeOffset returns EPROTO", NULL);
    trustcache_diag_copy(out, sizeof(out));
    expect_contains(out, "tc_fail_step=layout.validate.required", "layout required step");
    expect_contains(out, "Protocol error (errno 100)", "layout required status");

    trustcache_diag_reset();
    tcnl_layout badBounds = {.nodeSize = 0x18, .nextOffset = 0, .typeOffset = 0x8, .moduleOffset = 0x18};
    expect(tcnl_layout_validate(&badBounds) == EPROTO, "out-of-bounds moduleOffset returns EPROTO", NULL);
    trustcache_diag_copy(out, sizeof(out));
    expect_contains(out, "tc_fail_step=layout.validate.bounds", "layout bounds step");
    expect_contains(out, "field=module", "layout bounds field");

    trustcache_diag_reset();
    uint64_t moduleSize = 0;
    expect(tcnl_resolve_module_size(0x20, 10, 22, 24, &moduleSize) == EPROTO,
           "module size mismatch returns EPROTO",
           NULL);
    trustcache_diag_copy(out, sizeof(out));
    expect_contains(out, "tc_fail_step=layout.module_size.mismatch", "module size mismatch step");
    expect_contains(out, "declared=0x20", "module size declared");
}

static void setup_kernel_mock(mock_backend_state *state) {
    memset(state, 0, sizeof(*state));
    memset(&gSystemInfo, 0, sizeof(gSystemInfo));
    memset(&gPrimitives, 0, sizeof(gPrimitives));
    gKernelMock = state;

    gSystemInfo.kernelConstant.T1SZ_BOOT = 25;
    gSystemInfo.kernelConstant.txmBase = MOCK_BASE;
    gSystemInfo.kernelConstant.staticTxmBase = MOCK_BASE;
    gSystemInfo.kernelSymbol.sptm_args = MOCK_BASE + 0x10;
    gSystemInfo.kernelSymbol.txm_trustcache_root = MOCK_BASE + 0x40;
    gSystemInfo.kernelStruct.trustcache.struct_size = 0x20;
    gSystemInfo.kernelStruct.trustcache.nextptr = 0x0;
    gSystemInfo.kernelStruct.trustcache.prevptr = 0x0;
    gSystemInfo.kernelStruct.trustcache.type = 0x8;
    gSystemInfo.kernelStruct.trustcache.size = 0x10;
    gSystemInfo.kernelStruct.trustcache.fileptr = 0x18;

    gPrimitives.kreadbuf = mock_kreadbuf;
    gPrimitives.physreadbuf = mock_physreadbuf;
    gPrimitives.kvtophys = mock_kvtophys;
    gPrimitives.protectedKwrite32 = mock_protected_kwrite32;

    /* runtime[0..4] at +0x40 */
    write_u64(state->memory, 0x40 + 0x00, 1);                 /* rt0 non-zero */
    write_u64(state->memory, 0x40 + 0x08, 0x00010101);        /* rt1 valid config */
    write_u64(state->memory, 0x40 + 0x10, MOCK_BASE + 0x100); /* rt2 static node */
    write_u64(state->memory, 0x40 + 0x18, 0);                 /* rt3 optional eng */
    write_u64(state->memory, 0x40 + 0x20, MOCK_BASE + 0x80);  /* rt4 list slot */

    /* static node at +0x100, module at +0x200 */
    state->memory[0x100 + 0x8] = 0; /* static type 0 */
    write_u64(state->memory, 0x100 + 0x10, TCNM_FILE_HEADER_SIZE + TCNM_ENTRY_V1_SIZE);
    write_u64(state->memory, 0x100 + 0x18, MOCK_BASE + 0x200);
    write_u32(state->memory, 0x200 + 0x0, 1);
    write_u32(state->memory, 0x200 + 0x14, 1);

    /* list_head at +0x140, module at +0x300 */
    write_u64(state->memory, 0x80, MOCK_BASE + 0x140);
    state->memory[0x140 + 0x8] = TCNM_SOURCE_OS;
    write_u64(state->memory, 0x140 + 0x10, TCNM_FILE_HEADER_SIZE + 2 * TCNM_ENTRY_V1_SIZE);
    write_u64(state->memory, 0x140 + 0x18, MOCK_BASE + 0x300);
    write_u32(state->memory, 0x300 + 0x0, 1);
    write_u32(state->memory, 0x300 + 0x14, 2);
}

static void test_kernel_and_word32_diagnostics(void) {
    mock_backend_state state;
    char out[TRUSTCACHE_DIAG_CAPACITY];
    tcnk_kernel *kernel = NULL;

    /* 1. Wrong static node type (the iOS 18.1+ EPROTO scenario) dumps raw node bytes. */
    setup_kernel_mock(&state);
    state.memory[0x100 + 0x8] = 0x55;
    trustcache_diag_reset();
    int status = tcnk_kernel_create(NULL, NULL, &kernel);
    expect(status == EPROTO && kernel == NULL, "bad static node type returns EPROTO", NULL);
    trustcache_diag_copy(out, sizeof(out));
    expect_contains(out, "tc_env=protection=sptm", "env recorded");
    expect_contains(out, "tc_anchor=source=txm_trustcache_root", "anchor recorded");
    expect_contains(out, "tc_runtime=addr=0xfffffff000000040", "runtime recorded");
    expect_contains(out, "tc_fail_step=kernel.validate_node.type", "validate_node.type step");
    expect_contains(out, "role=static_node", "static_node role");
    expect_contains(out, "observed_type=0x55", "observed type");
    expect_contains(out, "tc_node_raw=", "raw node hex dump");

    /* 2. List head type above TCNK_NODE_TYPE_LAST (0x1B) returns EPROTO with list_head role. */
    setup_kernel_mock(&state);
    state.memory[0x140 + 0x8] = 0x1c;
    trustcache_diag_reset();
    status = tcnk_kernel_create(NULL, NULL, &kernel);
    expect(status == EPROTO && kernel == NULL, "head node type 0x1c returns EPROTO", NULL);
    trustcache_diag_copy(out, sizeof(out));
    expect_contains(out, "role=list_head", "list_head role");
    expect_contains(out, "observed_type=0x1c", "observed type 0x1c");
    expect_contains(out, "allowed=0x2..0x1b", "allowed type range");

    /* 3. Bad module header version returns EPROTO with tc_file_raw. */
    setup_kernel_mock(&state);
    write_u32(state.memory, 0x300 + 0x0, 99);
    trustcache_diag_reset();
    status = tcnk_kernel_create(NULL, NULL, &kernel);
    expect(status == EPROTO && kernel == NULL, "bad module version returns EPROTO", NULL);
    trustcache_diag_copy(out, sizeof(out));
    expect_contains(out, "tc_fail_step=kernel.validate_file.size", "validate_file.size step");
    expect_contains(out, "tc_file_raw=", "raw file header hex dump");
    expect_contains(out, "ver=99", "observed header version");

    /* 4. word32 compare mismatch reports expected vs observed. */
    setup_kernel_mock(&state);
    write_u32(state.memory, 0x400, 0x12345678);
    trustcache_diag_reset();
    status = tcn_word32_compare_replace(MOCK_BASE + 0x400, 0xdeadbeef, 0xabcdef01);
    expect(status == EAGAIN, "word32 mismatch returns EAGAIN", NULL);
    trustcache_diag_copy(out, sizeof(out));
    expect_contains(out, "tc_fail_step=word32.compare_mismatch", "word32 mismatch step");
    expect_contains(out, "expected=0xdeadbeef observed=0x12345678", "word32 expected vs observed");
}

static tcnc_controller *make_controller(mock_backend_state *state) {
    tcnc_config config = {
        .listSlot = MOCK_BASE + 0x0,
        .pointerMask = UINT64_C(0xffffff8000000000),
        .pointerMinimum = UINT64_C(0xffff000000000000),
        .pageSize = 0x4000,
        .layout =
            {
                .nodeSize = 0x20,
                .nextOffset = 0x0,
                .previousOffset = 0x0,
                .typeOffset = 0x8,
                .moduleSizeOffset = 0x10,
                .moduleOffset = 0x18,
            },
        .sharedType = 2,
    };
    tcnc_backend backend = {
        .read = mock_read,
        .read_bulk = mock_read,
        .protected_compare_replace32 = mock_compare_replace32,
        .write_detached = mock_write_detached,
        .context = state,
    };
    tcnc_controller *controller = NULL;
    int status = tcnc_controller_create(&config, &backend, &controller);
    expect(status == 0 && controller != NULL, "controller create", NULL);
    return controller;
}

static void setup_single_node(mock_backend_state *state, uint8_t nodeType, uint32_t capacity) {
    memset(state, 0, sizeof(*state));
    uint64_t nodeAddr = MOCK_BASE + 0x100;
    uint64_t moduleAddr = MOCK_BASE + 0x200;
    uint64_t moduleSize = TCNM_FILE_HEADER_SIZE + (uint64_t)capacity * TCNM_ENTRY_V1_SIZE;

    write_u64(state->memory, 0x0, nodeAddr);
    write_u64(state->memory, 0x100 + 0x0, 0);
    state->memory[0x100 + 0x8] = nodeType;
    write_u64(state->memory, 0x100 + 0x10, moduleSize);
    write_u64(state->memory, 0x100 + 0x18, moduleAddr);

    write_u32(state->memory, 0x200 + 0x0, 1); /* v1 */
    write_u32(state->memory, 0x200 + 0x14, capacity);
}

static void test_controller_diagnostics(void) {
    mock_backend_state state;
    char out[TRUSTCACHE_DIAG_CAPACITY];
    tcnm_entry entry = {.hash_type = 2, .flags = 0};
    memset(entry.hash, 0x42, sizeof(entry.hash));

    /* 1. ENOSPC when no type 13/14 node is present still dumps scanned nodes. */
    setup_single_node(&state, 0x06, 4);
    tcnc_controller *controller = make_controller(&state);
    trustcache_diag_reset();
    int status = tcnc_bootstrap_append(controller, &entry, 1, &entry.hash, 1);
    expect(status == ENOSPC, "missing source returns ENOSPC", NULL);
    trustcache_diag_copy(out, sizeof(out));
    expect_contains(out, "tc_fail_step=bootstrap.source_missing", "source missing step");
    expect_contains(out, "tc_other_node=", "non-source node listed");
    expect_contains(out, "type=0x6", "non-source node type");
    expect_contains(out, "source_nodes=0", "source count summary");
    tcnc_controller_destroy(controller);

    /* 2. EAGAIN during write_payload reports exact substep. */
    setup_single_node(&state, TCNM_SOURCE_OS, 4);
    state.failWriteAtCall = 1;
    controller = make_controller(&state);
    trustcache_diag_reset();
    status = tcnc_bootstrap_append(controller, &entry, 1, &entry.hash, 1);
    expect(status == EAGAIN, "write failure returns EAGAIN", NULL);
    trustcache_diag_copy(out, sizeof(out));
    expect_contains(out, "tc_fail_step=bootstrap.consume", "consume step");
    expect_contains(out, "substep=write_payload", "consume substep");
    tcnc_controller_destroy(controller);

    /* 3. ELOOP in scan reports repeated node. */
    setup_single_node(&state, TCNM_SOURCE_OS, 4);
    write_u64(state.memory, 0x100 + 0x0, MOCK_BASE + 0x100);
    controller = make_controller(&state);
    trustcache_diag_reset();
    status = tcnc_bootstrap_append(controller, &entry, 1, &entry.hash, 1);
    expect(status == ELOOP, "loop returns ELOOP", NULL);
    trustcache_diag_copy(out, sizeof(out));
    expect_contains(out, "tc_fail_step=controller.scan.loop", "scan loop step");
    expect_contains(out, "repeated_node=0xfffffff000000100", "repeated node addr");
    tcnc_controller_destroy(controller);

    /* 4. Missing critical hash reports index and hash prefix. */
    setup_single_node(&state, TCNM_SOURCE_OS, 4);
    cdhash_t missingHash;
    memset(missingHash, 0x9a, sizeof(missingHash));
    controller = make_controller(&state);
    trustcache_diag_reset();
    status = tcnc_bootstrap_append(controller, &entry, 1, &missingHash, 1);
    expect(status == ENOENT, "missing required hash returns ENOENT", NULL);
    trustcache_diag_copy(out, sizeof(out));
    expect_contains(out, "tc_fail_step=bootstrap.critical_hash", "critical hash step");
    expect_contains(out, "index=0", "critical hash index");
    expect_contains(out, "hash_prefix=9a9a9a9a9a9a9a9a", "critical hash prefix");
    tcnc_controller_destroy(controller);
}

int main(void) {
    test_diag_basics_and_errno();
    test_layout_diagnostics();
    test_kernel_and_word32_diagnostics();
    test_controller_diagnostics();
    return gFailures != 0;
}
