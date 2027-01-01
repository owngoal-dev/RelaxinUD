#include "client_pause.h"

#include <mach/arm/thread_status.h>
#include <mach/thread_info.h>
#include <stdbool.h>
#include <stdint.h>
#include <unistd.h>

// Without the authentication bits that a program counter can carry.
#define USER_ADDRESS_MASK ((1ULL << 39) - 1)

static uint64_t program_counter(thread_act_t thread) {
    arm_thread_state64_t state = {0};
    mach_msg_type_number_t count = ARM_THREAD_STATE64_COUNT;
    if (thread_get_state(thread, ARM_THREAD_STATE64, (thread_state_t)&state, &count) != KERN_SUCCESS)
        return 0;
#if __DARWIN_OPAQUE_ARM_THREAD_STATE64
    return (uint64_t)state.__opaque_pc & USER_ADDRESS_MASK;
#else
    return state.__pc & USER_ADDRESS_MASK;
#endif
}

// A thread at the first instruction runs either the old or the new code. One behind it would run a mixture of both.
static bool is_inside(thread_act_t thread, vm_address_t address, vm_size_t size) {
    uint64_t start = address & USER_ADDRESS_MASK;
    uint64_t programCounter = program_counter(thread);
    return programCounter > start && programCounter - start < size;
}

static int suspend_count(thread_act_t thread) {
    thread_basic_info_data_t info = {0};
    mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
    if (thread_info(thread, THREAD_BASIC_INFO, (thread_info_t)&info, &count) != KERN_SUCCESS)
        return 0;
    return info.suspend_count;
}

// Lets the threads inside run for a moment, also those that somebody else has suspended. Returns whether there were any.
static bool let_threads_out(task_t task, task_suspension_token_t token, vm_address_t address, vm_size_t size) {
    thread_act_array_t threads = NULL;
    mach_msg_type_number_t threadCount = 0;
    if (task_threads(task, &threads, &threadCount) != KERN_SUCCESS)
        return false;

    bool found = false;
    for (mach_msg_type_number_t index = 0; index < threadCount; index++) {
        if (is_inside(threads[index], address, size)) {
            if (!found)
                client_pause_end(token);
            found = true;

            int suspendCount = suspend_count(threads[index]);
            for (int count = 0; count < suspendCount; count++)
                (void)thread_resume(threads[index]);
            usleep(CLIENT_PAUSE_RETRY_US);
            for (int count = 0; count < suspendCount; count++)
                (void)thread_suspend(threads[index]);
        }
        mach_port_deallocate(mach_task_self(), threads[index]);
    }
    vm_deallocate(mach_task_self(), (vm_address_t)threads, threadCount * sizeof(*threads));
    return found;
}

task_suspension_token_t client_pause_begin(task_t task, vm_address_t address, vm_size_t size) {
    for (unsigned attempt = 1;; attempt++) {
        task_suspension_token_t token = MACH_PORT_NULL;
        if (task_suspend2(task, &token) != KERN_SUCCESS)
            return MACH_PORT_NULL;
        // A system call can last for good, so do not wait for it without end.
        if (attempt == CLIENT_PAUSE_ATTEMPTS || !let_threads_out(task, token, address, size))
            return token;
    }
}

void client_pause_end(task_suspension_token_t token) {
    if (token != MACH_PORT_NULL)
        (void)task_resume2(token);
}
