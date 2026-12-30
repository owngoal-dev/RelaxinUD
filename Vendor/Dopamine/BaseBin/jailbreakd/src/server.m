#include <Foundation/Foundation.h>
#include <bsm/libbsm.h>
#include <errno.h>
#include <libproc.h>
#include <stdint.h>
#if DEBUG
#include <stdlib.h>
#include <unistd.h>
#endif

#include "roothider/ioregistry_id_snapshot.h"
#include "txm_exec_trust.h"

#include <libjailbreak/libjailbreak.h>
#include <libjailbreak/log.h>
#include <libjailbreak/roothider.h>

int jailbreakd_reply_message(xpc_object_t reply) {
    int error = xpc_pipe_routine_reply(reply);
    if (error != 0 && error != EPIPE) {
        JBLogError("Failed to send response: %d", error);
    }
    return error;
}

#if DEBUG
static __attribute__((noinline, noreturn)) void jailbreakd_test_bad_access(void) {
    volatile uintptr_t invalidAddress = 8;
    *(volatile uint64_t *)invalidAddress = UINT64_C(0x4352415348525054);
    _exit(254);
}

static __attribute__((noinline, noreturn)) void jailbreakd_test_breakpoint(void) {
    __builtin_trap();
}

static __attribute__((noinline, noreturn)) void jailbreakd_test_bad_instruction(void) {
    __asm__ volatile(".inst 0x00000000");
    _exit(252);
}

static __attribute__((noinline, noreturn)) void jailbreakd_test_objc_exception(void) {
    @throw [NSException exceptionWithName:@"JailbreakdCrashReporterTest"
                                   reason:@"Intentional uncaught exception for crash reporter validation"
                                 userInfo:@{@"source" : @"JBD_MSG_TEST_CALL"}];
}
#endif

void jailbreakd_received_message(mach_port_t port) {
    @autoreleasepool {
        xpc_object_t message = nil;
        int error = xpc_pipe_receive(port, &message);
        if (error != 0) {
            JBLogError("xpc_pipe_receive failed: %d", error);
            return;
        }

        xpc_object_t reply = xpc_dictionary_create_reply(message);

        JBD_MESSAGE_ID messageID = xpc_dictionary_get_uint64(message, "id");

        if (xpc_get_type(message) == XPC_TYPE_DICTIONARY) {
            audit_token_t auditToken = {0};
            xpc_dictionary_get_audit_token(message, &auditToken);
            uid_t clientUID = audit_token_to_euid(auditToken);
            pid_t clientPID = audit_token_to_pid(auditToken);

            switch (messageID) {
                case JBD_MSG_IOREGISTRY_SNAPSHOT: {
                    const char *stage = "unauthorized";
                    int status = clientUID == 0 ? rhid_ioregistry_take_snapshot(&stage) : EPERM;
                    xpc_dictionary_set_int64(reply, "result", status);
                    xpc_dictionary_set_string(reply, "stage", stage);
                    break;
                }
                case JBD_MSG_SPINLOCK_FIX_ONLY: {
                    pid_t pid = xpc_dictionary_get_int64(message, "pid");
                    pid_t parentPID = proc_get_ppid(pid);
                    int64_t result = ENOTSUP;
                    JBLogError(
                        "spinlock fix rejected: policy=stock-dyld " "client=%d child=%d parent=%d path=%s status=%d",
                        clientPID,
                        pid,
                        parentPID,
                        proc_get_path(pid, NULL),
                        ENOTSUP);
                    xpc_dictionary_set_int64(reply, "result", result);
                    break;
                }

                case JBD_MSG_SPAWN_PATCH_CHILD: {
                    int64_t result = 0;
                    pid_t pid = xpc_dictionary_get_int64(message, "pid");
                    bool resume = xpc_dictionary_get_bool(message, "resume");
                    pid_t parentPID = proc_get_ppid(pid);
                    if (parentPID == clientPID) {
                        if (parentPID == 1 && resume == false) {
                            // `frida -f` does not work with proc_patch_dyld on iOS 15.
                            result = proc_patch_csflags(pid);
                        } else if (roothide_patch_proc(pid) == 0) {
                            if (resume)
                                kill(pid, SIGCONT);
                        } else {
                            JBLogError("spawn patch failed: %d", pid);
                            result = -1;
                        }
                    } else {
                        JBLogError("spawn patch denied: %d", pid);
                        result = -1;
                    }
                    xpc_dictionary_set_int64(reply, "result", result);
                    break;
                }

                case JBD_MSG_SPAWN_EXEC_START: {
                    bool resume = xpc_dictionary_get_bool(message, "resume");
                    uint64_t requestID = xpc_dictionary_get_uint64(message, "request-id");
                    int64_t result = spawnExecPatchAdd(clientPID, resume, txm_exec_trust_complete_exec, requestID);
                    xpc_dictionary_set_int64(reply, "result", result);
                    break;
                }

                case JBD_MSG_SPAWN_EXEC_CANCEL: {
                    int64_t result = spawnExecPatchDel(clientPID);
                    xpc_dictionary_set_int64(reply, "result", result);
                    break;
                }

                case JBD_MSG_TXM_EXEC_TRUST_BEGIN: {
                    if (!reply)
                        break;
                    const char *path = xpc_dictionary_get_string(message, "execfile");
                    size_t typesSize = 0, subtypesSize = 0;
                    xpc_object_t typesValue = xpc_dictionary_get_value(message, "preferred-types");
                    xpc_object_t subtypesValue = xpc_dictionary_get_value(message, "preferred-subtypes");
                    bool validTypes = (!typesValue && !subtypesValue)
                        || (typesValue && subtypesValue && xpc_get_type(typesValue) == XPC_TYPE_DATA
                            && xpc_get_type(subtypesValue) == XPC_TYPE_DATA);
                    const uint32_t *types = xpc_dictionary_get_data(message, "preferred-types", &typesSize);
                    const uint32_t *subtypes = xpc_dictionary_get_data(message, "preferred-subtypes", &subtypesSize);
                    uint64_t requestID = 0;
                    int ownerPIDVersion = proc_get_pidversion(clientPID);
                    int64_t result = EINVAL;
                    if (validTypes && typesSize == subtypesSize && typesSize <= 4 * sizeof(*types)
                        && typesSize % sizeof(*types) == 0 && (typesSize == 0 || (types && subtypes))) {
                        preferredArchInfo preferredArch = {typesSize / sizeof(*types), types, subtypes};
                        result = txm_exec_trust_begin(clientPID, ownerPIDVersion, path, &preferredArch, &requestID);
                    }
                    xpc_dictionary_set_int64(reply, "result", result);
                    xpc_dictionary_set_uint64(reply, "request-id", requestID);
                    if (jailbreakd_reply_message(reply) != 0)
                        txm_exec_trust_end(clientPID, ownerPIDVersion, requestID, 0);
                    reply = nil;
                    break;
                }

                case JBD_MSG_TXM_EXEC_TRUST_END: {
                    uint64_t requestID = xpc_dictionary_get_uint64(message, "request-id");
                    pid_t spawnedPID = xpc_dictionary_get_int64(message, "spawned-pid");
                    int64_t result = txm_exec_trust_end(clientPID,
                                                        proc_get_pidversion(clientPID),
                                                        requestID,
                                                        spawnedPID);
                    xpc_dictionary_set_int64(reply, "result", result);
                    break;
                }

                case JBD_MSG_EXEC_TRACE_START: {
                    // Deadlock path: jbd -> ptrace -> kernel -> amfid port -> launchd -> spawn amfid -> jbd.
                    dispatch_async(dispatch_get_global_queue(0, 0), ^{
                        int64_t result = -1;
                        uint64_t traced = xpc_dictionary_get_uint64(message, "traced");
                        result = execTraceProcess(clientPID, traced);
                        xpc_dictionary_set_int64(reply, "result", result);
                        jailbreakd_reply_message(reply);
                    });
                    reply = nil; // Reply later.
                    break;
                }

                case JBD_MSG_EXEC_TRACE_CANCEL: {
                    int64_t result = -1;
                    uint64_t detached = xpc_dictionary_get_uint64(message, "detached");
                    result = execTraceCancel(clientPID, detached);
                    xpc_dictionary_set_int64(reply, "result", result);
                    break;
                }

#if DEBUG
                case JBD_MSG_TEST_CALL: {
                    int64_t result = EPERM;
                    if (clientUID == 0) {
                        JBD_TEST_ACTION action = (JBD_TEST_ACTION)xpc_dictionary_get_int64(message, "value");
                        switch (action) {
                            case JBD_TEST_ACTION_SIGNAL_ABORT:
                                abort();
                            case JBD_TEST_ACTION_MACH_BAD_ACCESS:
                                jailbreakd_test_bad_access();
                            case JBD_TEST_ACTION_MACH_BREAKPOINT:
                                jailbreakd_test_breakpoint();
                            case JBD_TEST_ACTION_MACH_BAD_INSTRUCTION:
                                jailbreakd_test_bad_instruction();
                            case JBD_TEST_ACTION_OBJC_EXCEPTION:
                                jailbreakd_test_objc_exception();
                            default:
                                result = EINVAL;
                                break;
                        }
                    }
                    xpc_dictionary_set_int64(reply, "result", result);
                    break;
                }
#endif
            }
        }
        if (reply) {
            jailbreakd_reply_message(reply);
        }
    }
}
