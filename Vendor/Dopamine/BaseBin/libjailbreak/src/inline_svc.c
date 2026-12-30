#include "inline_svc.h"

#include <errno.h>

#define MACH64_MSG_VECTOR 0x0000000100000000ULL
#define MACH64_SEND_MQ_CALL 0x0000000400000000ULL
#define MACH_MSG2_SHIFT_ARGS(low, high) (((uint64_t)(uint32_t)(high) << 32) | (uint32_t)(low))

typedef struct {
    mach_vm_address_t data;
    mach_vm_address_t receiveAddress;
    mach_msg_size_t sendSize;
    mach_msg_size_t receiveSize;
} mach_msg_vector_inline_t;

extern mach_msg_return_t mach_msg2_trap_inline(void *data,
                                               uint64_t options,
                                               uint64_t bitsAndSendSize,
                                               uint64_t remoteAndLocalPort,
                                               uint64_t voucherAndIdentifier,
                                               uint64_t descriptorsAndReceivePort,
                                               uint64_t receiveSizeAndPriority,
                                               uint64_t timeout);

mach_msg_return_t mach_msg2_overwrite_inline(mach_msg_header_t *message,
                                             mach_msg_size_t sendSize,
                                             mach_msg_header_t *reply,
                                             mach_msg_size_t replySize,
                                             mach_port_name_t replyPort) {
    uint8_t auxiliary[128];
    mach_msg_vector_inline_t vectors[2] = {
        {
            .data = (mach_vm_address_t)message,
            .receiveAddress = (mach_vm_address_t)reply,
            .sendSize = sendSize,
            .receiveSize = replySize,
        },
        {
            .data = (mach_vm_address_t)auxiliary,
            .receiveAddress = 0,
            .sendSize = 0,
            .receiveSize = sizeof(auxiliary),
        },
    };
    uint64_t options = MACH_SEND_MSG | MACH_RCV_MSG | MACH64_MSG_VECTOR | MACH64_SEND_MQ_CALL;
    uint64_t bitsAndSendSize = MACH_MSG2_SHIFT_ARGS(message->msgh_bits, 2);
    uint64_t remoteAndLocalPort = MACH_MSG2_SHIFT_ARGS(message->msgh_remote_port, message->msgh_local_port);
    uint64_t voucherAndIdentifier = MACH_MSG2_SHIFT_ARGS(message->msgh_voucher_port, message->msgh_id);

    mach_msg_return_t result;
    do {
        result = mach_msg2_trap_inline(vectors,
                                       options,
                                       bitsAndSendSize,
                                       remoteAndLocalPort,
                                       voucherAndIdentifier,
                                       MACH_MSG2_SHIFT_ARGS(0, replyPort),
                                       MACH_MSG2_SHIFT_ARGS(2, 0),
                                       0);
    } while (result == MACH_SEND_INTERRUPTED);

    if (result == MACH_RCV_INTERRUPTED) {
        options &= ~(MACH_SEND_MSG | MACH_SEND_INTERRUPT | MACH_RCV_INTERRUPT | MACH_RCV_SYNC_WAIT);
        bitsAndSendSize &= UINT32_MAX;
        do {
            result = mach_msg2_trap_inline(vectors,
                                           options,
                                           bitsAndSendSize,
                                           remoteAndLocalPort,
                                           voucherAndIdentifier,
                                           MACH_MSG2_SHIFT_ARGS(0, replyPort),
                                           MACH_MSG2_SHIFT_ARGS(2, 0),
                                           0);
        } while (result == MACH_RCV_INTERRUPTED);
    }

    return result;
}

#undef MACH_MSG2_SHIFT_ARGS

int waitpid_inline(pid_t pid, int *result, int flags) {
    if ((flags & 0xFFFFFFEC) != 0) {
        errno = 22;
        return -1;
    } else {
        return wait4_inline(pid, result, flags, 0);
    }
}

pid_t getpid_inline(void) {
    extern pid_t getpid_svc_inline(void);
    extern int _current_pid;
    if (_current_pid <= 0) {
        _current_pid = getpid_svc_inline();
    }
    return _current_pid;
}
