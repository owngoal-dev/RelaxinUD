/* Tests that hookd changes code only while all threads of the client stand still. See check-kernel-info.py.
 *
 * While hookd writes, the page cannot be executed. And a thread that opainject froze inside a system call returned into
 * the middle of the new instructions. If launchd crashes on that, it is a panic. */
#include <mach/mach.h>
#include <stdbool.h>
#include <stdio.h>
#include <unistd.h>

#define TARGET 0x1A2B3C000ULL
#define TOKEN 0x5003

static bool gSuspendFails, gUnprotectFails, gWriteFails;
static bool gRanOnClosedPage, gExecutable, gWroteWithThreadInside;
static int gSuspended, gSuspends, gWrites, gFailures, gThreadPorts;
/* The second thread: how often others froze it, and how long it has to run until it is out of the code. */
static int gFrozen, gStepsInside, gFrozenAtStart;
static uint64_t gProgramCounter;

static void client_runs(void) {
    if (gSuspended == 0 && !gExecutable)
        gRanOnClosedPage = true;
}

static kern_return_t test_task_suspend2(task_t task, task_suspension_token_t *token) {
    (void)task;
    if (gSuspendFails)
        return KERN_FAILURE;
    gSuspended++, gSuspends++;
    *token = TOKEN;
    return KERN_SUCCESS;
}

static kern_return_t test_task_resume2(task_suspension_token_t token) {
    if (token != TOKEN || gSuspended == 0)
        gFailures++;
    gSuspended--;
    client_runs();
    return KERN_SUCCESS;
}

static kern_return_t test_task_threads(task_t task, thread_act_array_t *threads, mach_msg_type_number_t *count) {
    (void)task;
    static thread_act_t list[2] = {0x601, 0x602};
    *threads = list, *count = 2;
    gThreadPorts += 2;
    return KERN_SUCCESS;
}

static kern_return_t test_thread_get_state(thread_act_t thread,
                                           thread_state_flavor_t flavor,
                                           thread_state_t state,
                                           mach_msg_type_number_t *count) {
    (void)flavor, (void)count;
    uint64_t programCounter = thread == 0x602 && gStepsInside > 0 ? gProgramCounter : 0x1000;
    arm_thread_state64_t *registers = (arm_thread_state64_t *)state;
#if __DARWIN_OPAQUE_ARM_THREAD_STATE64
    registers->__opaque_pc = (void *)programCounter;
#else
    registers->__pc = programCounter;
#endif
    return KERN_SUCCESS;
}

static kern_return_t test_vm_protect(vm_map_t task,
                                     vm_address_t address,
                                     vm_size_t size,
                                     boolean_t max,
                                     vm_prot_t prot) {
    (void)task, (void)address, (void)size, (void)max;
    if (!(prot & VM_PROT_EXECUTE) && gUnprotectFails)
        return KERN_PROTECTION_FAILURE;
    gExecutable = (prot & VM_PROT_EXECUTE) != 0;
    client_runs();
    return KERN_SUCCESS;
}

static kern_return_t test_vm_write(vm_map_t task, vm_address_t address, vm_offset_t data, mach_msg_type_number_t size) {
    (void)task, (void)address, (void)data, (void)size;
    client_runs();
    gWrites++;
    gWroteWithThreadInside = gStepsInside > 0;
    return gWriteFails ? KERN_INVALID_ADDRESS : KERN_SUCCESS;
}

static kern_return_t test_port(ipc_space_t space, mach_port_name_t name) {
    (void)space;
    if (name == 0x601 || name == 0x602)
        gThreadPorts--;
    return KERN_SUCCESS;
}

static kern_return_t test_refs(ipc_space_t space,
                               mach_port_name_t name,
                               mach_port_right_t right,
                               mach_port_delta_t by) {
    (void)space, (void)name, (void)right, (void)by;
    return KERN_SUCCESS;
}

static kern_return_t test_vm_deallocate(vm_map_t task, vm_address_t address, vm_size_t size) {
    (void)task, (void)address, (void)size;
    return KERN_SUCCESS;
}

static kern_return_t test_thread_info(thread_act_t thread,
                                      thread_flavor_t flavor,
                                      thread_info_t info,
                                      mach_msg_type_number_t *count) {
    (void)flavor, (void)count;
    ((thread_basic_info_t)info)->suspend_count = thread == 0x602 ? gFrozen : 0;
    return KERN_SUCCESS;
}

static kern_return_t test_thread_resume(thread_act_t thread) {
    if (thread != 0x602 || gFrozen == 0)
        gFailures++;
    gFrozen--;
    return KERN_SUCCESS;
}

static kern_return_t test_thread_suspend(thread_act_t thread) {
    gFailures += thread != 0x602;
    gFrozen++;
    return KERN_SUCCESS;
}

static int test_usleep(useconds_t microseconds) {
    (void)microseconds;
    if (gSuspended == 0 && gFrozen == 0 && gStepsInside > 0)
        gStepsInside--;
    if (gSuspended != 0)
        gFailures++, printf("FAIL: hookd sleeps while the client is stopped\n");
    return 0;
}

#define task_suspend2 test_task_suspend2
#define task_resume2 test_task_resume2
#define task_threads test_task_threads
#define thread_get_state test_thread_get_state
#define vm_protect test_vm_protect
#define vm_write test_vm_write
#define vm_deallocate test_vm_deallocate
#define mach_port_deallocate test_port
#define mach_port_mod_refs test_refs
#define usleep test_usleep
#define thread_info test_thread_info
#define thread_resume test_thread_resume
#define thread_suspend test_thread_suspend
#if __has_include("client_pause.c")
#include "client_pause.c"
#endif
#define main hookd_main
#include "main.c"
#undef main

static void check(const char *name, bool passed) {
    printf("%s: %s\n", passed ? "PASS" : "FAIL", name);
    gFailures += !passed;
}

static int hook(void) {
    static const uint8_t code[20];
    gExecutable = true, gRanOnClosedPage = false, gWroteWithThreadInside = false;
    gSuspended = gSuspends = gWrites = gThreadPorts = 0;
    gFrozenAtStart = gFrozen;
    return apply_hook(0x103, (mach_port_t)-1, TARGET, code, sizeof(code));
}

static bool goes_on(void) {
    return gSuspended == 0 && gExecutable && gThreadPorts == 0 && gFrozen == gFrozenAtStart;
}

int main(void) {
    int status = hook();
    check("no thread runs while the page is closed", status == 0 && !gRanOnClosedPage && gWrites == 1);
    check("the client goes on afterwards", goes_on());

    gProgramCounter = TARGET + 8, gStepsInside = 3;
    status = hook();
    check("a thread inside leaves first", status == 0 && !gWroteWithThreadInside && !gRanOnClosedPage && goes_on());

    gFrozen = 2, gStepsInside = 3;
    status = hook();
    check("a thread that is frozen inside is let out", status == 0 && !gWroteWithThreadInside && !gRanOnClosedPage);
    check("it is frozen again afterwards", goes_on() && gFrozen == 2);

    gProgramCounter = 0x1000, gStepsInside = 1;
    status = hook();
    check("a thread that is frozen elsewhere is left alone", status == 0 && gStepsInside == 1 && gSuspends == 1);
    gFrozen = 0;

    gProgramCounter = TARGET + 8 + (0x5AULL << 48), gStepsInside = 1;
    status = hook();
    check("a signed program counter is understood", status == 0 && !gWroteWithThreadInside && gSuspends == 2);

    gProgramCounter = TARGET, gStepsInside = 1;
    status = hook();
    check("the first instruction is no obstacle", status == 0 && gSuspends == 1);

    gProgramCounter = TARGET + 8, gStepsInside = 1000000;
    status = hook();
    check("a thread that never leaves does not stop hookd", status == 0 && gWrites == 1 && goes_on());
    gStepsInside = 0;

    gUnprotectFails = true;
    status = hook();
    check("the client goes on if the page stays closed to hookd", status != 0 && gWrites == 0 && goes_on());
    gUnprotectFails = false;

    gWriteFails = true;
    status = hook();
    check("the client goes on if the write fails", status != 0 && goes_on());
    gWriteFails = false;

    gSuspendFails = true;
    status = hook();
    check("without a stop the hook is still set", status == 0 && gWrites == 1 && goes_on());
    return gFailures != 0;
}
