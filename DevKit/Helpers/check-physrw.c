/* Tests libjailbreak's physrw.c transport policy across SoC families and PPL/SPTM kernels. See check-kernel-info.py. */
#include "info_internal.h"
#include "kernel.h"
#include "machine_info.h"
#include "physrw.h"
#include "primitives.h"
#include "private/internal_scattered_read.h"
#include "translation.h"
#include "util.h"

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define MOCK_SPTM_ARGS 0xfffffff007010000ULL
#define MOCK_PHYS_BASE 0x800000000ULL
#define MOCK_PHYS_SIZE 0x40000000ULL

struct kernel_primitives gPrimitives;

static uint32_t gCpuFamily;
static bool gFailSysctl;
static int gFailures;

int uname(struct utsname *name) {
    memset(name, 0, sizeof(*name));
    strcpy(name->release, "27.0.0");
    strcpy(name->version, "Darwin Kernel Version 27.0.0: root:xnu-13432.2.10~2/RELEASE_ARM64_T8030");
    return 0;
}

int sysctlbyname(const char *name, void *value, size_t *size, void *newValue, size_t newSize) {
    (void)newValue, (void)newSize;
    if (gFailSysctl) {
        errno = ENOENT;
        return -1;
    }
    memset(value, 0, *size);
    if (strcmp(name, "hw.cpufamily") == 0 && *size == sizeof(gCpuFamily)) {
        memcpy(value, &gCpuFamily, sizeof(gCpuFamily));
        return 0;
    }
    errno = ENOENT;
    return -1;
}

uint64_t proc_find(pid_t pidToFind) {
    (void)pidToFind;
    return 0;
}

uint64_t proc_task(uint64_t proc) {
    (void)proc;
    return 0;
}

int proc_rele(uint64_t proc) {
    (void)proc;
    return 0;
}

int kreadbuf(uint64_t address, void *output, size_t size) {
    (void)address;
    if (output && size)
        memset(output, 0, size);
    return EFAULT;
}

uint64_t kread64(uint64_t address) {
    (void)address;
    return 0;
}

uint64_t kread_ptr(uint64_t va) {
    (void)va;
    return 0;
}

int pmap_map_in(uint64_t pmap, uint64_t uaStart, uint64_t paStart, uint64_t size) {
    (void)pmap, (void)uaStart, (void)paStart, (void)size;
    return 0;
}

uint64_t kernel_l1_index_mask(void) {
    return 0x7000000000ULL;
}

uint64_t kvtophys(uint64_t va) {
    (void)va;
    return 0;
}

static void expect(bool ok, const char *what, const char *detail) {
    if (ok)
        return;
    printf("error: %s (%s)\n", what, detail ?: "mismatch");
    gFailures++;
}

static void reset_system_info(bool usesSptm) {
    memset(&gSystemInfo, 0, sizeof(gSystemInfo));
    gSystemInfo.kernelConstant.physBase = MOCK_PHYS_BASE;
    gSystemInfo.kernelConstant.physSize = MOCK_PHYS_SIZE;
    if (usesSptm)
        gSystemInfo.kernelSymbol.sptm_args = MOCK_SPTM_ARGS;
}

static void verify_sptm_rejects_full_transport(const char *label) {
    reset_system_info(true);
    expect(!physrw_full_handoff_enabled(), label, "SPTM must disable full physrw handoff");
    expect(physrw_handoff(1) == ENOTSUP, label, "physrw_handoff must return ENOTSUP on SPTM");
    expect(libjailbreak_physrw_init(false) == ENOTSUP, label, "libjailbreak_physrw_init(false) must return ENOTSUP");
    expect(libjailbreak_physrw_init(true) == ENOTSUP, label, "libjailbreak_physrw_init(true) must return ENOTSUP");

    errno = 0;
    expect(physrw_phystouaddr(MOCK_PHYS_BASE) == NULL && errno == ENOTSUP,
           label,
           "physrw_phystouaddr must fail with ENOTSUP on SPTM");

    uint8_t byte = 0xAA;
    expect(physrw_physreadbuf(MOCK_PHYS_BASE, &byte, sizeof(byte)) == ENOTSUP && byte == 0,
           label,
           "physrw_physreadbuf must fail with ENOTSUP on SPTM");
    expect(physrw_physwritebuf(MOCK_PHYS_BASE, &byte, sizeof(byte)) == ENOTSUP,
           label,
           "physrw_physwritebuf must fail with ENOTSUP on SPTM");

    __block bool accessorCalled = false;
    expect(physrw_physaccess_mapped(MOCK_PHYS_BASE, sizeof(byte), ^(void *ptr) {
               (void)ptr;
               accessorCalled = true;
           }) == ENOTSUP
               && !accessorCalled,
           label,
           "physrw_physaccess_mapped must fail with ENOTSUP on SPTM");

    gPrimitives.kreadbuf = NULL;
    gPrimitives.physreadbuf = physrw_physreadbuf;
    expect(!rlx_internal_scattered_read_enabled(), label, "scattered read must be disabled on SPTM");
    gPrimitives.physreadbuf = NULL;
}

static bool wait_child_ok(pid_t pid) {
    int status = 0;
    pid_t waited = -1;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    return waited == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/* Each case runs in a child process so pthread_once in physrw.c starts fresh. */
static void run_case(const char *label, uint32_t cpuFamily, bool failSysctl, bool expectedOnPPL) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        printf("error: fork failed for %s: %d\n", label, errno);
        gFailures++;
        return;
    }
    if (pid == 0) {
        gCpuFamily = cpuFamily;
        gFailSysctl = failSysctl;

        /* 1. Verify PPL result and then transition to SPTM in the same process. */
        reset_system_info(false);
        expect(physrw_full_handoff_enabled() == expectedOnPPL, label, "PPL full physrw policy");
        verify_sptm_rejects_full_transport(label);

        _exit(gFailures != 0 ? 1 : 0);
    }

    if (!wait_child_ok(pid))
        gFailures++;

    /* 2. Also verify starting directly in SPTM mode before any PPL query. */
    fflush(stdout);
    pid = fork();
    if (pid < 0) {
        printf("error: fork failed for %s (sptm-first): %d\n", label, errno);
        gFailures++;
        return;
    }
    if (pid == 0) {
        gCpuFamily = cpuFamily;
        gFailSysctl = failSysctl;

        verify_sptm_rejects_full_transport(label);

        /* Switching back to PPL still honors the SoC's PPL policy. */
        reset_system_info(false);
        expect(physrw_full_handoff_enabled() == expectedOnPPL, label, "PPL policy after SPTM-first query");

        _exit(gFailures != 0 ? 1 : 0);
    }

    if (!wait_child_ok(pid))
        gFailures++;
}

int main(void) {
    const bool a15PlusFullOnPPL = RELAXIN_DISABLE_A15_PLUS_FULL_PHYSRW == 0;
#if defined(__arm64__) && !defined(__arm64e__)
    const bool arm64OnlyFullOnPPL = true;
#else
    const bool arm64OnlyFullOnPPL = a15PlusFullOnPPL;
#endif

    run_case("A10", CPUFAMILY_ARM_HURRICANE, false, arm64OnlyFullOnPPL);
    run_case("A11", CPUFAMILY_ARM_MONSOON_MISTRAL, false, arm64OnlyFullOnPPL);
    run_case("A12", CPUFAMILY_ARM_VORTEX_TEMPEST, false, true);
    run_case("A13", CPUFAMILY_ARM_LIGHTNING_THUNDER, false, true);
    run_case("A14/M1", CPUFAMILY_ARM_FIRESTORM_ICESTORM, false, true);
    run_case("A15/M2", CPUFAMILY_ARM_BLIZZARD_AVALANCHE, false, a15PlusFullOnPPL);
    run_case("A16", CPUFAMILY_ARM_EVEREST_SAWTOOTH, false, a15PlusFullOnPPL);
    run_case("A17", CPUFAMILY_ARM_COLL, false, a15PlusFullOnPPL);
    run_case("unknown-soc", 0x12345678U, false, a15PlusFullOnPPL);
    run_case("sysctl-error", CPUFAMILY_ARM_LIGHTNING_THUNDER, true, false);

    return gFailures != 0;
}
