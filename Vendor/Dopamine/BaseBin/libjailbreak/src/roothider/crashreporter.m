
#import <Foundation/Foundation.h>

#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <mach-o/dyld.h>
#include <mach/exception_types.h>
#include <mach/mach.h>
#include <mach/thread_info.h>
#include <pthread/pthread.h>
#include <pthread/stack_np.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <time.h>

#include "../log.h"
#include "common.h"
#include "crashreporter.h"

#ifndef __MigPackStructs
#define __MigPackStructs
#endif
#include "mach_exc.h" // mig -DMACH_EXC_SERVER_TASKIDTOKEN=1 -arch arm64 mach_exc.defs

#define RB_QUICK	0x400
#define RB_PANIC	0x800
int reboot_np(int howto, const char *message); //only works in launchd

#undef ABORT
#define ABORT(...) do { \
		char *message=NULL; \
		asprintf(&message, __VA_ARGS__); \
		reboot_np(RB_PANIC|RB_QUICK, message); \
		free(message); \
		JBLogError(__VA_ARGS__); \
		_exit(0); \
	} while(0)

static const char *gReportName = NULL;
static NSUncaughtExceptionHandler *defaultNSExceptionHandler = NULL;

extern CFStringRef CFCopySystemVersionString(void);

#if defined(__x86_64__)
#define ISALIGNED(a)	((((uintptr_t)(a)) & 0xf) == 0)
#elif defined(__i386__)
#define ISALIGNED(a)	((((uintptr_t)(a)) & 0xf) == 8)
#elif defined(__arm__) || defined(__arm64__)
#define ISALIGNED(a)	((((uintptr_t)(a)) & 0x1) == 0)
#endif

#define EXC_MASK_CRASH_RELATED (EXC_MASK_BAD_ACCESS | \
		EXC_MASK_BAD_INSTRUCTION |			  \
		EXC_MASK_ARITHMETIC |				  \
		EXC_MASK_EMULATION |				  \
		EXC_MASK_SOFTWARE |					  \
		EXC_MASK_BREAKPOINT)

__attribute__((noinline)) static void pthread_backtrace(pthread_t pthread,
                                                        vm_address_t *buffer,
                                                        unsigned max,
                                                        unsigned *nb,
                                                        void *startfp) {
    *nb = 0;
    if (!pthread || !startfp || max == 0)
        return;

    uintptr_t stacktop = (uintptr_t)pthread_get_stackaddr_np(pthread);
    size_t stacksize = pthread_get_stacksize_np(pthread);
    if (stacktop < stacksize || stacksize < 2 * sizeof(uintptr_t))
        return;

    uintptr_t stackbot = stacktop - stacksize;
    uintptr_t lastFrame = stacktop - 2 * sizeof(uintptr_t);
    uintptr_t frame = (uintptr_t)startfp;
    while (*nb < max) {
        if (frame < stackbot || frame > lastFrame || !ISALIGNED(frame))
            return;

        uintptr_t retaddr;
        uintptr_t next = pthread_stack_frame_decode_np(frame, &retaddr);
        buffer[*nb] = retaddr;
        (*nb)++;
        if (next <= frame)
            return;
        frame = next;
    }
}

static crash_reporter_state gCrashReporterState = kCrashReporterStateNotActive;
// Keep the exception port detached until every overlapping spawn has finished.
static unsigned int gCrashReporterPauseCount = 0;
mach_port_t gExceptionPort = MACH_PORT_NULL;
dispatch_queue_t gExceptionQueue = NULL;
pthread_t gExceptionThread = 0;

static kern_return_t crashreporter_install_exception_port(exception_behavior_t behavior);

#if DEBUG
static __attribute__((noinline, noreturn)) void crashreporter_test_bad_access(void) {
    volatile uintptr_t invalidAddress = 8;
    *(volatile uint64_t *)invalidAddress = UINT64_C(0x4352415348525054);
    _exit(254);
}

static __attribute__((noinline, noreturn)) void crashreporter_test_breakpoint(void) {
    __builtin_trap();
}

static __attribute__((noinline, noreturn)) void crashreporter_test_bad_instruction(void) {
    __asm__ volatile(".inst 0x00000000");
    _exit(252);
}

static __attribute__((noinline, noreturn)) void crashreporter_test_objc_exception(void) {
    @throw [NSException exceptionWithName:@"CrashReporterTest"
                                   reason:@"Intentional uncaught exception for crash reporter validation"
                                 userInfo:@{@"source" : @"JBS_ROOT_CRASHREPORTER_TEST"}];
}

int crashreporter_test_trigger(CRASHREPORTER_TEST_ACTION action) {
    switch (action) {
        case CRASHREPORTER_TEST_SIGNAL_ABORT:
            abort();
        case CRASHREPORTER_TEST_MACH_BAD_ACCESS:
            crashreporter_test_bad_access();
        case CRASHREPORTER_TEST_MACH_BREAKPOINT:
            crashreporter_test_breakpoint();
        case CRASHREPORTER_TEST_MACH_BAD_INSTRUCTION:
            crashreporter_test_bad_instruction();
        case CRASHREPORTER_TEST_IDENTITY_MACH_BAD_ACCESS: {
            kern_return_t status = crashreporter_install_exception_port(EXCEPTION_IDENTITY_PROTECTED
                                                                        | MACH_EXCEPTION_CODES);
            if (status != KERN_SUCCESS)
                return status;
            crashreporter_test_bad_access();
        }
        case CRASHREPORTER_TEST_OBJC_EXCEPTION:
            crashreporter_test_objc_exception();
    }
    return EINVAL;
}
#endif

static bool crashreporter_parse_xnu_version(const char *kernelVersion, uint64_t components[5]) {
    const char *cursor = strstr(kernelVersion, "xnu-");
    if (!cursor)
        return false;

    cursor += sizeof("xnu-") - 1;
    for (size_t i = 0; i < 5; i++) {
        char *end = NULL;
        components[i] = strtoull(cursor, &end, 10);
        if (end == cursor)
            return false;
        if (i == 4)
            return *end == '~' || *end == '/';
        if (*end == '.') {
            cursor = end + 1;
            continue;
        }
        if (*end == '~' || *end == '/')
            return i >= 2;
        return false;
    }
    return true;
}

static bool crashreporter_launchd_requires_protected_identity(void) {
    if (getpid() != 1)
        return false;

    static bool required = true;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        struct utsname name = {0};
        if (uname(&name) != 0)
            return;

        uint64_t actual[5] = {0};
        if (!crashreporter_parse_xnu_version(name.version, actual))
            return;

        // iOS 17.2 beta 1 (21C5029g) is the first kernel that rejects an
        // unentitled platform task's EXCEPTION_DEFAULT handler.
        const uint64_t enforced[5] = {10002, 60, 54, 502, 1};
        required = true;
        for (size_t i = 0; i < 5; i++) {
            if (actual[i] == enforced[i])
                continue;
            required = actual[i] > enforced[i];
            break;
        }
    });
    return required;
}

static exception_behavior_t crashreporter_exception_behavior(void) {
    // The protected form sends a thread ID and task identity token instead of
    // exposing launchd's immovable thread/task control ports. XNU therefore
    // permits it without com.apple.private.set-exception-port.
    if (crashreporter_launchd_requires_protected_identity())
        return EXCEPTION_IDENTITY_PROTECTED | MACH_EXCEPTION_CODES;
    return EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES;
}

static kern_return_t crashreporter_install_exception_port(exception_behavior_t behavior) {
    return task_set_exception_ports(mach_task_self_,
                                    EXC_MASK_CRASH_RELATED,
                                    gExceptionPort,
                                    behavior,
                                    ARM_THREAD_STATE64);
}

const char *crashreporter_string_for_code(int code) {
    switch (code) {
        case EXC_BAD_ACCESS:
            return "EXC_BAD_ACCESS";

        case EXC_BAD_INSTRUCTION:
            return "EXC_BAD_INSTRUCTION";

        case EXC_ARITHMETIC:
            return "EXC_ARITHMETIC";

        case EXC_EMULATION:
            return "EXC_EMULATION";

        case EXC_SOFTWARE:
            return "EXC_SOFTWARE";

        case EXC_BREAKPOINT:
            return "EXC_BREAKPOINT";

        case EXC_SYSCALL:
            return "EXC_SYSCALL";

        case EXC_MACH_SYSCALL:
            return "EXC_MACH_SYSCALL";

        case EXC_RPC_ALERT:
            return "EXC_RPC_ALERT";

        case EXC_CRASH:
            return "EXC_CRASH";

        case EXC_RESOURCE:
            return "EXC_RESOURCE";

        case EXC_GUARD:
            return "EXC_GUARD";

        case EXC_CORPSE_NOTIFY:
            return "EXC_CORPSE_NOTIFY";
    }
    return NULL;
}

void crashreporter_dump_backtrace_line(FILE *f, vm_address_t addr) {
    Dl_info info;
    if (dladdr((void *)addr, &info) != 0) {
        const char *sname = info.dli_sname;
        const char *fname = info.dli_fname;
        if (!sname) {
            sname = "<unexported>";
        }

        fprintf(f,
                "0x%lX: %s (0x%lX + 0x%lX) (%s(0x%lX) + 0x%lX)\n",
                addr,
                sname,
                (vm_address_t)info.dli_saddr,
                addr - (vm_address_t)info.dli_saddr,
                fname,
                (vm_address_t)info.dli_fbase,
                addr - (vm_address_t)info.dli_fbase);
    } else {
        fprintf(f, "0x%lX (no association)\n", addr);
    }
}

FILE *crashreporter_open_outfile(const char *source, char **nameOut) {
    struct timeval t = {0};
    gettimeofday(&t, NULL);

    char *name = NULL;
    asprintf(&name, "%s-%lu.%d-%d.ips", source, t.tv_sec, t.tv_usec, getpid());

    char dumpPath[PATH_MAX];
    strlcpy(dumpPath, "/var/mobile/Library/Logs/CrashReporter/", PATH_MAX);
    strlcat(dumpPath, name, PATH_MAX);

    if (nameOut) {
        *nameOut = name;
    } else {
        free(name);
    }

    FILE *f = fopen(dumpPath, "w");
    if (f) {
        // Persist each completed line even if reporting the original crash
        // exposes another damaged register or stack value.
        setvbuf(f, NULL, _IONBF, 0);

        struct utsname systemInfo;
        uname(&systemInfo);

        fprintf(f, "Device Model:   %s\n", systemInfo.machine);

        CFStringRef deviceVersion = CFCopySystemVersionString();
        if (deviceVersion) {
            fprintf(f, "Device Version: %s\n", CFStringGetCStringPtr(deviceVersion, kCFStringEncodingUTF8));
            CFRelease(deviceVersion);
        }

#ifdef __arm64e__
        fprintf(f, "Architecture:   arm64e\n");
#else
        fprintf(f, "Architecture:   arm64\n");
#endif
        fprintf(f, "\n");
    }

    return f;
}

void crashreporter_save_outfile(FILE *f) {
    fflush(f);
    fchown(fileno(f), 0, 250);
    fchmod(fileno(f), 00660);
    if (fcntl(fileno(f), F_FULLFSYNC) != 0) {
        fsync(fileno(f));
    }
    fclose(f);

    int dir = open("/var/mobile/Library/Logs/CrashReporter", O_RDONLY | O_DIRECTORY);
    if (dir >= 0) {
        if (fcntl(dir, F_FULLFSYNC) != 0) {
            fsync(dir);
        }
        close(dir);
    }
}

void crashreporter_dump_mach(FILE *f,
                             int exception,
                             int ncode,
                             int64_t *code,
                             kern_return_t threadStateStatus,
                             arm_thread_state64_t threadState,
                             kern_return_t exceptionStateStatus,
                             arm_exception_state64_t exceptionState,
                             pthread_t pthread) {
    fprintf(f, "Exception:            %s\n", crashreporter_string_for_code(exception));
    for (int i = 0; i < ncode; i++)
        fprintf(f, "Exception Code[%d]:    0x%016llX (%lld)\n", i, code[i], code[i]);
    fprintf(f, "\n");

    if (threadStateStatus != KERN_SUCCESS) {
        fprintf(f,
                "Register State: unavailable (0x%X, %s)\n\n",
                threadStateStatus,
                mach_error_string(threadStateStatus));
        return;
    }

    fprintf(f, "Register State:\n");

    arm_thread_state64_t strippedState = threadState;
    __darwin_arm_thread_state64_ptrauth_strip(strippedState);

#ifdef __arm64e__
    uint32_t flags = threadState.__opaque_flags;
    threadState.__opaque_flags |= __DARWIN_ARM_THREAD_STATE64_FLAGS_NO_PTRAUTH;
    threadState.__opaque_flags &= ~(__DARWIN_ARM_THREAD_STATE64_FLAGS_IB_SIGNED_LR
                                    | __DARWIN_ARM_THREAD_STATE64_FLAGS_KERNEL_SIGNED_PC
                                    | __DARWIN_ARM_THREAD_STATE64_FLAGS_KERNEL_SIGNED_LR);
#else
    uint32_t flags = threadState.__pad;
#endif

    for (int i = 0; i <= 28; i++) {
        if (i < 10) {
            fprintf(f, " ");
        }
        fprintf(f, "x%d = 0x%016llX", i, threadState.__x[i]);
        if ((i + 1) % (6 + 1) == 0) {
            fprintf(f, "\n");
        } else {
            fprintf(f, ", ");
        }
    }

    fprintf(f,
            " lr = 0x%016llX,  pc = 0x%016llX,  sp = 0x%016llX,  fp = 0x%016llX, cpsr= 0x%08X,       flags = 0x%08X\n",
            (uint64_t)__darwin_arm_thread_state64_get_lr(threadState),
            (uint64_t)__darwin_arm_thread_state64_get_pc(threadState),
            (uint64_t)__darwin_arm_thread_state64_get_sp(threadState),
            (uint64_t)__darwin_arm_thread_state64_get_fp(threadState),
            threadState.__cpsr,
            flags);
    if (exceptionStateStatus == KERN_SUCCESS) {
        fprintf(f, "esr = 0x%08X,         far = 0x%016llX\n\n", exceptionState.__esr, exceptionState.__far);
    } else {
        fprintf(f,
                "Exception State: unavailable (0x%X, %s)\n\n",
                exceptionStateStatus,
                mach_error_string(exceptionStateStatus));
    }

    fprintf(f, "Stripped State:\n");
    fprintf(f,
            " pc = 0x%016llX,  lr = 0x%016llX,  sp = 0x%016llX,  fp = 0x%016llX\n\n",
            (uint64_t)__darwin_arm_thread_state64_get_pc(strippedState),
            (uint64_t)__darwin_arm_thread_state64_get_lr(strippedState),
            (uint64_t)__darwin_arm_thread_state64_get_sp(strippedState),
            (uint64_t)__darwin_arm_thread_state64_get_fp(strippedState));

    fprintf(f, "Backtrace:\n");
    crashreporter_dump_backtrace_line(f, (vm_address_t)__darwin_arm_thread_state64_get_pc(strippedState));
    crashreporter_dump_backtrace_line(f, (vm_address_t)__darwin_arm_thread_state64_get_lr(strippedState));

    if (pthread) {
        vm_address_t bt[100] = {0};
        unsigned count = 0;
        pthread_backtrace(pthread,
                          bt,
                          sizeof(bt) / sizeof(bt[0]),
                          &count,
                          (void *)__darwin_arm_thread_state64_get_fp(strippedState));
        for (unsigned i = 0; i < count; ++i) {
            crashreporter_dump_backtrace_line(f, bt[i]);
        }
    } else {
        fprintf(f, "Additional frames unavailable: exception thread is not a pthread.\n");
    }
    fprintf(f, "\n");
}

void crashreporter_dump_image_list(FILE *f) {
    fprintf(f, "Images:\n");
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        fprintf(f, "0x%016llX\t%s\n", (uint64_t)_dyld_get_image_header(i), _dyld_get_image_name(i));
    }
}

typedef struct {
    mach_port_t thread;
    uint64_t threadID;
    kern_return_t status;
} crashreporter_exception_thread;

static crashreporter_exception_thread crashreporter_resolve_protected_thread(
    __Request__mach_exception_raise_identity_protected_t *request) {
    crashreporter_exception_thread result = {
        .thread = MACH_PORT_NULL,
        .threadID = request->thread_id,
        .status = KERN_FAILURE,
    };
    mach_port_t token = request->task_id_token_t.name;
    mach_port_t task = MACH_PORT_NULL;
    thread_act_array_t threads = NULL;
    mach_msg_type_number_t threadCount = 0;

    result.status = task_identity_token_get_task_port(token, TASK_FLAVOR_CONTROL, &task);
    if (result.status != KERN_SUCCESS)
        goto out;

    pid_t pid = 0;
    result.status = pid_for_task(task, &pid);
    if (result.status != KERN_SUCCESS)
        goto out;
    if (pid != getpid()) {
        result.status = KERN_INVALID_TASK;
        goto out;
    }

    result.status = task_threads(task, &threads, &threadCount);
    if (result.status != KERN_SUCCESS)
        goto out;

    for (mach_msg_type_number_t i = 0; i < threadCount; i++) {
        thread_identifier_info_data_t identifier = {0};
        mach_msg_type_number_t identifierCount = THREAD_IDENTIFIER_INFO_COUNT;
        if (thread_info(threads[i], THREAD_IDENTIFIER_INFO, (thread_info_t)&identifier, &identifierCount)
                == KERN_SUCCESS
            && identifier.thread_id == request->thread_id) {
            result.thread = threads[i];
            threads[i] = MACH_PORT_NULL;
            result.status = KERN_SUCCESS;
            break;
        }
    }
    if (!MACH_PORT_VALID(result.thread))
        result.status = KERN_FAILURE;

out:
    if (threads) {
        for (mach_msg_type_number_t i = 0; i < threadCount; i++) {
            if (MACH_PORT_VALID(threads[i]))
                mach_port_deallocate(mach_task_self_, threads[i]);
        }
        vm_deallocate(mach_task_self_, (vm_address_t)threads, threadCount * sizeof(*threads));
    }
    if (MACH_PORT_VALID(task))
        mach_port_deallocate(mach_task_self_, task);
    if (MACH_PORT_VALID(token))
        mach_port_deallocate(mach_task_self_, token);
    return result;
}

static __attribute__((noreturn)) void crashreporter_catch_mach(mach_port_t thread,
                                                               uint64_t threadID,
                                                               kern_return_t threadResolutionStatus,
                                                               exception_type_t exception,
                                                               mach_msg_type_number_t codeCount,
                                                               int64_t *code) {
    // A fault in this single listener must not be delivered back to itself.
    // The original exception is already in flight and the process exits after
    // saving its report, so no later task exception needs this port.
    kern_return_t disarmStatus = task_set_exception_ports(mach_task_self_,
                                                          EXC_MASK_CRASH_RELATED,
                                                          MACH_PORT_NULL,
                                                          0,
                                                          0);

    pthread_t pthread = MACH_PORT_VALID(thread) ? pthread_from_mach_thread_np(thread) : NULL;

    arm_thread_state64_t threadState = {0};
    mach_msg_type_number_t threadStateCount = ARM_THREAD_STATE64_COUNT;
    kern_return_t threadStateStatus = MACH_PORT_VALID(thread)
        ? thread_get_state(thread, ARM_THREAD_STATE64, (thread_state_t)&threadState, &threadStateCount)
        : threadResolutionStatus;

    arm_exception_state64_t exceptionState = {0};
    mach_msg_type_number_t exceptionStateCount = ARM_EXCEPTION_STATE64_COUNT;
    kern_return_t exceptionStateStatus = MACH_PORT_VALID(thread)
        ? thread_get_state(thread, ARM_EXCEPTION_STATE64, (thread_state_t)&exceptionState, &exceptionStateCount)
        : threadResolutionStatus;

    if (threadID == 0 && MACH_PORT_VALID(thread)) {
        thread_identifier_info_data_t identifier = {0};
        mach_msg_type_number_t identifierCount = THREAD_IDENTIFIER_INFO_COUNT;
        if (thread_info(thread, THREAD_IDENTIFIER_INFO, (thread_info_t)&identifier, &identifierCount) == KERN_SUCCESS) {
            threadID = identifier.thread_id;
        } else if (pthread) {
            pthread_threadid_np(pthread, &threadID);
        }
    }

    char *name = NULL;
    FILE *f = crashreporter_open_outfile(gReportName, &name);
    if (f) {
        fprintf(f, "Thread %llu crashed.\n\n", threadID);
        if (threadResolutionStatus != KERN_SUCCESS) {
            fprintf(f,
                    "Reporter warning: failed to resolve protected exception thread (0x%X, %s).\n\n",
                    threadResolutionStatus,
                    mach_error_string(threadResolutionStatus));
        }
        if (disarmStatus != KERN_SUCCESS) {
            fprintf(f,
                    "Reporter warning: failed to disarm recursive exception handling (0x%X, %s).\n\n",
                    disarmStatus,
                    mach_error_string(disarmStatus));
        }
        crashreporter_dump_mach(f,
                                exception,
                                codeCount,
                                code,
                                threadStateStatus,
                                threadState,
                                exceptionStateStatus,
                                exceptionState,
                                pthread);
        crashreporter_dump_image_list(f);
        crashreporter_save_outfile(f);
    }

    ABORT("Mach exception occurred on thread %llu. A detailed report has been written to the file %s.",
          threadID,
          name ? name : "(null)");
}

void crashreporter_dump_objc(FILE *f, NSException *e) {
    @autoreleasepool {
        fprintf(f, "Exception:         %s\n", e.name.UTF8String);
        fprintf(f, "Exception Reason:  %s\n", e.reason.UTF8String);
        fprintf(f, "User Info:         %s\n", e.userInfo.description.UTF8String);
        fprintf(f, "\n");

        if (e.callStackReturnAddresses.count) {
            fprintf(f, "Backtrace:\n");
            for (NSNumber *btAddrNum in e.callStackReturnAddresses) {
                crashreporter_dump_backtrace_line(f, [btAddrNum unsignedLongLongValue]);
            }
            fprintf(f, "\n");
        } else if (e.callStackSymbols.count) {
            fprintf(f, "Backtrace:\n");
            for (NSString *symbol in e.callStackSymbols) {
                fprintf(f, "%s\n", symbol.UTF8String);
            }
            fprintf(f, "\n");
        }
    }
}

void crashreporter_catch_objc(NSException *e) {
    @autoreleasepool {
        static BOOL hasCrashed = NO;
        if (hasCrashed) {
            exit(187);
        } else {
            hasCrashed = YES;
        }

        __uint64_t tid = 0;
        pthread_threadid_np(pthread_self(), &tid);

        char *name = NULL;
        FILE *f = crashreporter_open_outfile(gReportName, &name);
        if (f) {
            fprintf(f, "Thread %llu crashed.\n\n", tid);
            @try {
                crashreporter_dump_objc(f, e);
                crashreporter_dump_image_list(f);
            } @catch (NSException *e2) {
                exit(187);
            }
            crashreporter_save_outfile(f);
        }
        ABORT("Objective-C exception occurred on thread %llu. A detailed report has been written to the file %s.",
              tid,
              name ? name : "(null)");
    }
}

void *crashreporter_listen(void *arg) {
    int bufsize = 4096;
    mach_msg_header_t *msg = (mach_msg_header_t *)malloc(bufsize);

    while (true) {

        memset(msg, 0, bufsize);
        msg->msgh_size = bufsize;
        mach_msg_return_t ret = mach_msg(msg,
                                         MACH_RCV_MSG | MACH_RCV_LARGE,
                                         0,
                                         msg->msgh_size,
                                         gExceptionPort,
                                         MACH_MSG_TIMEOUT_NONE,
                                         MACH_PORT_NULL);

        if (ret == MACH_RCV_TOO_LARGE) {
            ABORT("msg too large: %x", msg->msgh_size);
        }

        if (ret != MACH_MSG_SUCCESS) {
            ABORT("recv mach msg failed: %x", ret);
        }

        switch (msg->msgh_id) {
            case 2405: { // mach_exception_raise
                __Request__mach_exception_raise_t *request = (__Request__mach_exception_raise_t *)msg;
                pid_t pid = 0;
                kern_return_t kr = pid_for_task(request->task.name, &pid);
                if (kr != KERN_SUCCESS || pid <= 0) {
                    ABORT("pid_for_task failed: pid=%d, error=%x,%s", pid, kr, mach_error_string(kr));
                }
                if (pid != getpid()) {
                    ABORT("Mach Exception(%d,%llx,%llx) from another process: %d",
                          request->exception,
                          request->code[0],
                          request->code[1],
                          pid);
                }
                crashreporter_catch_mach(request->thread.name,
                                         0,
                                         KERN_SUCCESS,
                                         request->exception,
                                         request->codeCnt,
                                         request->code);
            }

            case 2408: { // mach_exception_raise_identity_protected
                __Request__mach_exception_raise_identity_protected_t
                    *request = (__Request__mach_exception_raise_identity_protected_t *)msg;
                crashreporter_exception_thread exceptionThread = crashreporter_resolve_protected_thread(request);
                crashreporter_catch_mach(exceptionThread.thread,
                                         exceptionThread.threadID,
                                         exceptionThread.status,
                                         request->exception,
                                         request->codeCnt,
                                         request->code);
            }

            default:
                ABORT("unexpected Mach exception message: id=%d, size=%u", msg->msgh_id, msg->msgh_size);
        }
    }
}

static void crashreporter_activate(void) {
    kern_return_t status = crashreporter_install_exception_port(crashreporter_exception_behavior());
    if (status == KERN_SUCCESS) {
        defaultNSExceptionHandler = NSGetUncaughtExceptionHandler();
        NSSetUncaughtExceptionHandler(crashreporter_catch_objc);
        gCrashReporterState = kCrashReporterStateActive;
    } else {
        JBLogError("crashreporter activation failed: %x, %s", status, mach_error_string(status));
    }
}

void crashreporter_pause(void) {
    @synchronized(@"CrashReporterState") {
        if (gCrashReporterState == kCrashReporterStateActive) {
            kern_return_t status = task_set_exception_ports(mach_task_self_,
                                                            EXC_MASK_CRASH_RELATED,
                                                            MACH_PORT_NULL,
                                                            0,
                                                            0);
            if (status == KERN_SUCCESS) {
                NSSetUncaughtExceptionHandler(defaultNSExceptionHandler);
                defaultNSExceptionHandler = nil;
                gCrashReporterState = kCrashReporterStatePaused;
            } else {
                JBLogError("crashreporter_pause failed: %x, %s", status, mach_error_string(status));
            }
        }
        gCrashReporterPauseCount++;
    }
}

void crashreporter_resume(void) {
    @synchronized(@"CrashReporterState") {
        if (gCrashReporterPauseCount == 0) {
            JBLogError("crashreporter_resume called without a matching pause");
            return;
        }
        if (--gCrashReporterPauseCount == 0 && gCrashReporterState == kCrashReporterStatePaused)
            crashreporter_activate();
    }
}

static char gSignalReportPrefix[PATH_MAX] = {0};
static size_t gSignalReportPrefixLength = 0;
static char gSignalReportHeader[512] = {0};
static size_t gSignalReportHeaderLength = 0;
static char *gSignalImageList = NULL;
static size_t gSignalImageListLength = 0;
static volatile sig_atomic_t gSignalReportInProgress = 0;

static size_t crashreporter_format_unsigned(char *buffer,
                                            size_t capacity,
                                            uint64_t value,
                                            unsigned base,
                                            size_t minimumWidth) {
    static const char digits[] = "0123456789ABCDEF";
    char reversed[32];
    size_t count = 0;
    do {
        reversed[count++] = digits[value % base];
        value /= base;
    } while (value != 0 && count < sizeof(reversed));
    while (count < minimumWidth && count < sizeof(reversed))
        reversed[count++] = '0';
    if (count > capacity)
        return 0;
    for (size_t i = 0; i < count; i++)
        buffer[i] = reversed[count - i - 1];
    return count;
}

static bool crashreporter_append_bytes(char *buffer,
                                       size_t capacity,
                                       size_t *length,
                                       const char *bytes,
                                       size_t byteCount) {
    if (*length > capacity || byteCount > capacity - *length)
        return false;
    for (size_t i = 0; i < byteCount; i++)
        buffer[*length + i] = bytes[i];
    *length += byteCount;
    return true;
}

static bool crashreporter_append_decimal(char *buffer, size_t capacity, size_t *length, uint64_t value) {
    char digits[32];
    size_t digitCount = crashreporter_format_unsigned(digits, sizeof(digits), value, 10, 0);
    return digitCount != 0 && crashreporter_append_bytes(buffer, capacity, length, digits, digitCount);
}

static void crashreporter_write_all(int fd, const char *bytes, size_t byteCount) {
    while (byteCount != 0) {
        ssize_t written = write(fd, bytes, byteCount);
        if (written > 0) {
            bytes += written;
            byteCount -= (size_t)written;
        } else if (written < 0 && errno == EINTR) {
            continue;
        } else {
            return;
        }
    }
}

static void crashreporter_write_string(int fd, const char *string) {
    size_t length = 0;
    while (string[length] != '\0')
        length++;
    crashreporter_write_all(fd, string, length);
}

static void crashreporter_write_unsigned(int fd, uint64_t value, unsigned base, size_t minimumWidth) {
    char digits[32];
    size_t length = crashreporter_format_unsigned(digits, sizeof(digits), value, base, minimumWidth);
    crashreporter_write_all(fd, digits, length);
}

static const char *crashreporter_signal_name(int signal) {
    switch (signal) {
        case SIGILL:
            return "SIGILL";
        case SIGTRAP:
            return "SIGTRAP";
        case SIGABRT:
            return "SIGABRT";
        case SIGEMT:
            return "SIGEMT";
        case SIGFPE:
            return "SIGFPE";
        case SIGBUS:
            return "SIGBUS";
        case SIGSEGV:
            return "SIGSEGV";
        case SIGSYS:
            return "SIGSYS";
        default:
            return "UNKNOWN";
    }
}

static void crashreporter_prepare_signal_metadata(void) {
    gSignalReportPrefixLength = (size_t)snprintf(gSignalReportPrefix,
                                                 sizeof(gSignalReportPrefix),
                                                 "/var/mobile/Library/Logs/CrashReporter/%s-",
                                                 gReportName);
    if (gSignalReportPrefixLength >= sizeof(gSignalReportPrefix))
        gSignalReportPrefixLength = 0;

    struct utsname systemInfo = {0};
    uname(&systemInfo);

    char deviceVersion[256] = "unknown";
    CFStringRef version = CFCopySystemVersionString();
    if (version) {
        CFStringGetCString(version, deviceVersion, sizeof(deviceVersion), kCFStringEncodingUTF8);
        CFRelease(version);
    }

    int headerLength = snprintf(gSignalReportHeader,
                                sizeof(gSignalReportHeader),
                                "Device Model:   %s\nDevice Version: %s\nArchitecture:   %s\n\n",
                                systemInfo.machine,
                                deviceVersion,
#ifdef __arm64e__
                                "arm64e"
#else
                                "arm64"
#endif
    );
    if (headerLength > 0 && (size_t)headerLength < sizeof(gSignalReportHeader))
        gSignalReportHeaderLength = (size_t)headerLength;

    size_t capacity = 4096;
    char *imageList = malloc(capacity);
    if (!imageList)
        return;

    size_t length = 0;
    int headingLength = snprintf(imageList, capacity, "Images:\n");
    if (headingLength <= 0) {
        free(imageList);
        return;
    }
    length = (size_t)headingLength;

    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *imageName = _dyld_get_image_name(i);
        int lineLength = snprintf(NULL, 0, "0x%016llX\t%s\n", (uint64_t)_dyld_get_image_header(i), imageName);
        if (lineLength <= 0)
            continue;

        size_t required = length + (size_t)lineLength + 1;
        if (required > capacity) {
            size_t newCapacity = capacity;
            while (newCapacity < required)
                newCapacity *= 2;
            char *resized = realloc(imageList, newCapacity);
            if (!resized)
                break;
            imageList = resized;
            capacity = newCapacity;
        }

        length += (size_t)snprintf(imageList + length,
                                   capacity - length,
                                   "0x%016llX\t%s\n",
                                   (uint64_t)_dyld_get_image_header(i),
                                   imageName);
    }

    gSignalImageList = imageList;
    gSignalImageListLength = length;
}

void signal_handler(int signal, siginfo_t *info, void *context) {
    if (!__sync_bool_compare_and_swap(&gSignalReportInProgress, 0, 1))
        _exit(187);

    struct timespec time = {0};
    clock_gettime(CLOCK_REALTIME, &time);

    char path[PATH_MAX];
    size_t pathLength = 0;
    bool pathValid = gSignalReportPrefixLength != 0
        && crashreporter_append_bytes(path, sizeof(path), &pathLength, gSignalReportPrefix, gSignalReportPrefixLength)
        && crashreporter_append_decimal(path, sizeof(path), &pathLength, (uint64_t)time.tv_sec)
        && crashreporter_append_bytes(path, sizeof(path), &pathLength, ".", 1)
        && crashreporter_append_decimal(path, sizeof(path), &pathLength, (uint64_t)(time.tv_nsec / 1000))
        && crashreporter_append_bytes(path, sizeof(path), &pathLength, "-", 1)
        && crashreporter_append_decimal(path, sizeof(path), &pathLength, (uint64_t)getpid())
        && crashreporter_append_bytes(path, sizeof(path), &pathLength, ".ips", 4)
        && crashreporter_append_bytes(path, sizeof(path), &pathLength, "", 1);

    int fd = pathValid ? open(path, O_WRONLY | O_CREAT | O_TRUNC, 0666) : -1;
    if (fd >= 0) {
        crashreporter_write_all(fd, gSignalReportHeader, gSignalReportHeaderLength);
        crashreporter_write_string(fd, "Signal: ");
        crashreporter_write_string(fd, crashreporter_signal_name(signal));
        crashreporter_write_string(fd, " (");
        crashreporter_write_unsigned(fd, (uint64_t)signal, 10, 0);
        crashreporter_write_string(fd, ")\n\n");

        uint64_t threadID = 0;
        pthread_threadid_np(NULL, &threadID);
        crashreporter_write_string(fd, "Thread ");
        crashreporter_write_unsigned(fd, threadID, 10, 0);
        crashreporter_write_string(fd, " crashed.\n\n");

        if (info) {
            crashreporter_write_string(fd, "errno = ");
            crashreporter_write_unsigned(fd, (uint64_t)info->si_errno, 10, 0);
            crashreporter_write_string(fd, ", code = ");
            crashreporter_write_unsigned(fd, (uint64_t)info->si_code, 10, 0);
            crashreporter_write_string(fd, ", status = ");
            crashreporter_write_unsigned(fd, (uint64_t)info->si_status, 10, 0);
            crashreporter_write_string(fd, "\naddress = 0x");
            crashreporter_write_unsigned(fd, (uintptr_t)info->si_addr, 16, 16);
            crashreporter_write_string(fd, ", value = 0x");
            crashreporter_write_unsigned(fd, (uintptr_t)info->si_value.sival_ptr, 16, 16);
            crashreporter_write_string(fd, ", band = 0x");
            crashreporter_write_unsigned(fd, (uint64_t)info->si_band, 16, 0);
            crashreporter_write_string(fd, "\n\n");
        }

        ucontext_t *ucontext = (ucontext_t *)context;
        if (ucontext && ucontext->uc_mcontext) {
            arm_thread_state64_t threadState = ucontext->uc_mcontext->__ss;
            arm_thread_state64_t strippedState = threadState;
            __darwin_arm_thread_state64_ptrauth_strip(strippedState);

            crashreporter_write_string(fd, "Register State:\n");
            for (int i = 0; i <= 28; i++) {
                crashreporter_write_string(fd, "x");
                crashreporter_write_unsigned(fd, (uint64_t)i, 10, 0);
                crashreporter_write_string(fd, " = 0x");
                crashreporter_write_unsigned(fd, threadState.__x[i], 16, 16);
                crashreporter_write_string(fd, "\n");
            }
            crashreporter_write_string(fd, "lr = 0x");
            crashreporter_write_unsigned(fd, __darwin_arm_thread_state64_get_lr(threadState), 16, 16);
            crashreporter_write_string(fd, "\npc = 0x");
            crashreporter_write_unsigned(fd, __darwin_arm_thread_state64_get_pc(threadState), 16, 16);
            crashreporter_write_string(fd, "\nsp = 0x");
            crashreporter_write_unsigned(fd, __darwin_arm_thread_state64_get_sp(threadState), 16, 16);
            crashreporter_write_string(fd, "\nfp = 0x");
            crashreporter_write_unsigned(fd, __darwin_arm_thread_state64_get_fp(threadState), 16, 16);
            crashreporter_write_string(fd, "\ncpsr = 0x");
            crashreporter_write_unsigned(fd, threadState.__cpsr, 16, 8);
            crashreporter_write_string(fd, "\nesr = 0x");
            crashreporter_write_unsigned(fd, ucontext->uc_mcontext->__es.__esr, 16, 8);
            crashreporter_write_string(fd, "\nfar = 0x");
            crashreporter_write_unsigned(fd, ucontext->uc_mcontext->__es.__far, 16, 16);
            crashreporter_write_string(fd, "\n\nStack trace:\npc = 0x");
            crashreporter_write_unsigned(fd, __darwin_arm_thread_state64_get_pc(strippedState), 16, 16);
            crashreporter_write_string(fd, "\nlr = 0x");
            crashreporter_write_unsigned(fd, __darwin_arm_thread_state64_get_lr(strippedState), 16, 16);
            crashreporter_write_string(fd, "\nfp = 0x");
            crashreporter_write_unsigned(fd, __darwin_arm_thread_state64_get_fp(strippedState), 16, 16);
            crashreporter_write_string(fd, "\n\n");
        }

        crashreporter_write_all(fd, gSignalImageList, gSignalImageListLength);
        fchown(fd, 0, 250);
        fchmod(fd, 00660);
        if (fcntl(fd, F_FULLFSYNC) != 0)
            fsync(fd);
        close(fd);

        int directory = open("/var/mobile/Library/Logs/CrashReporter", O_RDONLY | O_DIRECTORY);
        if (directory >= 0) {
            if (fcntl(directory, F_FULLFSYNC) != 0)
                fsync(directory);
            close(directory);
        }
    }

    reboot_np(RB_PANIC | RB_QUICK, "Unexpected signal. A detailed report has been written.");
    _exit(128 + signal);
}

int sigcatch[] = {
    //SIGQUIT, //->SIG_IGN by launchd in main()
    SIGILL,
    SIGTRAP,
    SIGABRT,
    SIGEMT,
    SIGFPE,
    SIGBUS,
    SIGSEGV,
    SIGSYS
    //others ->->SIG_IGN by launchd in main()
};

void crashreporter_start() {
    char pathbuf[PATH_MAX] = {0};
    uint32_t pathlen = sizeof(pathbuf);
    _NSGetExecutablePath(pathbuf, &pathlen);
    gReportName = strdup(basename(pathbuf));
    crashreporter_prepare_signal_metadata();

    for (int i = 0; i < sizeof(sigcatch) / sizeof(sigcatch[0]); i++) {
        struct sigaction act = {0};
        act.sa_flags = SA_SIGINFO | SA_RESETHAND;
        act.sa_sigaction = signal_handler;
        sigfillset(&act.sa_mask);
        sigaction(sigcatch[i], &act, NULL);
    }

    @synchronized(@"CrashReporterState") {
        if (gCrashReporterState == kCrashReporterStateNotActive) {
            kern_return_t status = mach_port_allocate(mach_task_self_, MACH_PORT_RIGHT_RECEIVE, &gExceptionPort);
            if (status != KERN_SUCCESS) {
                JBLogError("crashreporter port allocation failed: %x, %s", status, mach_error_string(status));
                return;
            }

            status = mach_port_insert_right(mach_task_self_, gExceptionPort, gExceptionPort, MACH_MSG_TYPE_MAKE_SEND);
            if (status != KERN_SUCCESS) {
                JBLogError("crashreporter port insertion failed: %x, %s", status, mach_error_string(status));
                mach_port_destruct(mach_task_self_, gExceptionPort, 0, 0);
                gExceptionPort = MACH_PORT_NULL;
                return;
            }

            int pthreadStatus = pthread_create(&gExceptionThread, NULL, crashreporter_listen, NULL);
            if (pthreadStatus != 0) {
                JBLogError("crashreporter listener creation failed: %d, %s", pthreadStatus, strerror(pthreadStatus));
                mach_port_destruct(mach_task_self_, gExceptionPort, -1, 0);
                gExceptionPort = MACH_PORT_NULL;
                return;
            }
            gCrashReporterState = kCrashReporterStatePaused;
            if (gCrashReporterPauseCount == 0)
                crashreporter_activate();
        }
    }
}
