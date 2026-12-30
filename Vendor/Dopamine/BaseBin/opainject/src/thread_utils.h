#import <CoreFoundation/CoreFoundation.h>
#import <mach/error.h>
#import <mach/mach.h>
#import <mach/thread_status.h>

#define STACK_SIZE 65536
static uint64_t ropLoop;

struct arm64_thread_full_state {
    arm_thread_state64_t thread;
    arm_exception_state64_t exception;
    arm_neon_state64_t neon;
    arm_debug_state64_t debug;
    uint32_t thread_valid : 1, exception_valid : 1, neon_valid : 1, debug_valid : 1, cpmu_valid : 1;
};

extern struct arm64_thread_full_state *thread_save_state_arm64(thread_act_t thread);
extern bool thread_restore_state_arm64(thread_act_t thread, struct arm64_thread_full_state *state);
extern kern_return_t wait_for_thread(thread_act_t thread, uint64_t pcToWait, struct arm_unified_thread_state *stateOut);
kern_return_t suspend_threads_except_for(thread_act_array_t allThreads,
                                         mach_msg_type_number_t threadCount,
                                         thread_act_t exceptForThread);
kern_return_t resume_threads_except_for(thread_act_array_t allThreads,
                                        mach_msg_type_number_t threadCount,
                                        thread_act_t exceptForThread);
