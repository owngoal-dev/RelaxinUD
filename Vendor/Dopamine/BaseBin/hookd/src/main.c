#include "client_pause.h"

#include <mach/mach.h>

#include <libjailbreak/hookd.h>
#include <stddef.h>
#include <stdlib.h>
#include <xpc/xpc.h>
#include <xpc_private.h>

extern int audit_token_to_pidversion(audit_token_t token);

static task_port_t task_for_client(pid_t pid, int pidVersion) {
    task_port_t task = MACH_PORT_NULL;
    if (task_for_pid(mach_task_self(), pid, &task) != KERN_SUCCESS || !MACH_PORT_VALID(task)) {
        return MACH_PORT_NULL;
    }

    audit_token_t token = INVALID_AUDIT_TOKEN_VALUE;
    mach_msg_type_number_t tokenCount = TASK_AUDIT_TOKEN_COUNT;
    kern_return_t kr = task_info(task, TASK_AUDIT_TOKEN, (task_info_t)&token, &tokenCount);
    bool matches = kr == KERN_SUCCESS && tokenCount == TASK_AUDIT_TOKEN_COUNT && audit_token_to_pid(token) == pid
        && ((pid == 1 && pidVersion == 0) || (pidVersion != 0 && audit_token_to_pidversion(token) == pidVersion));
    if (!matches) {
        mach_port_deallocate(mach_task_self(), task);
        return MACH_PORT_NULL;
    }

    return task;
}

mach_port_t extract_task_port(mach_port_t clientTaskPort, mach_port_t callerPort) {
    if (!MACH_PORT_VALID(clientTaskPort))
        return MACH_PORT_NULL;

    if (callerPort == -1) {
        mach_port_mod_refs(mach_task_self(), clientTaskPort, MACH_PORT_RIGHT_SEND, 1);
        return clientTaskPort;
    }

    mach_port_t extracted;
    mach_msg_type_name_t right;
    kern_return_t kr = mach_port_extract_right(clientTaskPort, callerPort, MACH_MSG_TYPE_COPY_SEND, &extracted, &right);
    if (kr != KERN_SUCCESS) {
        return MACH_PORT_NULL;
    }

    return extracted;
}

int apply_hook(mach_port_t clientTaskPort,
               mach_port_t taskPortInClient,
               vm_address_t vmaddr,
               const void *data,
               vm_size_t size) {
    if (!data || size == 0)
        return -1;

    mach_port_t taskPort = extract_task_port(clientTaskPort, taskPortInClient);
    if (!MACH_PORT_VALID(taskPort)) {
        return -1;
    }

    task_suspension_token_t pause = client_pause_begin(taskPort, vmaddr, size);
    kern_return_t kr = vm_protect(taskPort, vmaddr, size, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        client_pause_end(pause);
        mach_port_mod_refs(mach_task_self(), taskPort, MACH_PORT_RIGHT_SEND, -1);
        return kr;
    }

    kern_return_t writeStatus = vm_write(taskPort, vmaddr, (vm_offset_t)data, (mach_msg_type_number_t)size);

    kern_return_t protectStatus = vm_protect(taskPort, vmaddr, size, false, VM_PROT_READ | VM_PROT_EXECUTE);
    client_pause_end(pause);

    mach_port_mod_refs(mach_task_self(), taskPort, MACH_PORT_RIGHT_SEND, -1);
    return protectStatus != KERN_SUCCESS ? protectStatus : writeStatus;
}

int apply_fixup(mach_port_t clientTaskPort,
                mach_port_t taskPortInClient,
                vm_address_t address,
                vm_size_t size,
                bool set_maximum,
                vm_prot_t prot) {
    mach_port_t taskPort = extract_task_port(clientTaskPort, taskPortInClient);
    if (!MACH_PORT_VALID(taskPort)) {
        return -1;
    }

    kern_return_t kr = vm_protect(taskPort, address, size, set_maximum, prot);
    mach_port_mod_refs(mach_task_self(), taskPort, MACH_PORT_RIGHT_SEND, -1);
    return kr;
}

void server_loop(mach_port_t port) {
    kern_return_t kr;
    mach_msg_size_t buffer_size = 4096 + MAX_TRAILER_SIZE;
    void *buffer = malloc(buffer_size);
    if (!buffer)
        return;

    while (true) {
        struct hookd_mach_msg *msg = (struct hookd_mach_msg *)buffer;
        task_port_t clientTaskPort = MACH_PORT_NULL;
        int64_t *hookResults = NULL;
        int64_t *fixupResults = NULL;
        struct hookd_mach_msg_reply *reply = NULL;

        kr = mach_msg((mach_msg_header_t *)msg,
                      MACH_RCV_MSG | MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0)
                          | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
                      0,
                      buffer_size,
                      port,
                      MACH_MSG_TIMEOUT_NONE,
                      MACH_PORT_NULL);

        if (kr != KERN_SUCCESS) {
            continue;
        }

        if (msg->hdr.msgh_size < sizeof(struct hookd_mach_msg))
            goto deny;

        mach_msg_trailer_t *trailer = (mach_msg_trailer_t *)((uint8_t *)msg + msg->hdr.msgh_size);
        if (trailer->msgh_trailer_type != MACH_MSG_TRAILER_FORMAT_0
            || trailer->msgh_trailer_size < sizeof(mach_msg_audit_trailer_t))
            goto deny;

        mach_msg_audit_trailer_t *auditTrailer = (mach_msg_audit_trailer_t *)trailer;
        pid_t callerPid = audit_token_to_pid(auditTrailer->msgh_audit);

#if !HOOKD_SKIP_CALLER_VERIFICATION
        if (callerPid != 1)
            goto deny;
#endif

        size_t dataSize = msg->hdr.msgh_size - offsetof(struct hookd_mach_msg, data);

        if (msg->hooksStartOff > dataSize)
            goto deny;
        if (msg->fixupsStartOff > dataSize)
            goto deny;
        if (msg->hooksStartOff > msg->fixupsStartOff)
            goto deny;

        clientTaskPort = task_for_client(msg->clientPid, msg->clientPidVersion);

        size_t hooksSize = msg->fixupsStartOff - msg->hooksStartOff;
        size_t fixupsSize = dataSize - msg->fixupsStartOff;

        uint8_t *hooksStart = &msg->data[msg->hooksStartOff];
        uint8_t *fixupsStart = &msg->data[msg->fixupsStartOff];

        // Apply hooks
        uint32_t hookCount = 0;
        if (hooksSize > 0) {
            for (uint32_t idx = 0; idx < hooksSize;) {
                uint32_t remainingBytes = hooksSize - idx;
                if (remainingBytes < sizeof(struct hookd_encoded_hook))
                    goto deny;
                struct hookd_encoded_hook *hook = (struct hookd_encoded_hook *)&hooksStart[idx];
                if (hook->dataSize > remainingBytes - sizeof(*hook))
                    goto deny;
                uint32_t hookSize = (uint32_t)sizeof(*hook) + (uint32_t)hook->dataSize;

                hookCount++;
                int64_t *newResults = realloc(hookResults, sizeof(int64_t) * hookCount);
                if (!newResults)
                    goto deny;
                hookResults = newResults;
                hookResults[hookCount - 1] = apply_hook(clientTaskPort,
                                                        msg->taskPortInClient,
                                                        hook->address,
                                                        hook->data,
                                                        hook->dataSize);
                idx += hookSize;
            }
        }

        // Apply fixups
        uint32_t fixupCount = 0;
        if ((fixupsSize % sizeof(struct hookd_encoded_fixup)) != 0)
            goto deny;
        if (fixupsSize > 0) {
            fixupCount = fixupsSize / sizeof(struct hookd_encoded_fixup);
            fixupResults = malloc(fixupCount * sizeof(int64_t));
            if (!fixupResults)
                goto deny;

            for (uint32_t idx = 0; idx < fixupCount; idx++) {
                struct hookd_encoded_fixup
                    *fixup = (struct hookd_encoded_fixup *)&fixupsStart[idx * sizeof(struct hookd_encoded_fixup)];
                fixupResults[idx] = apply_fixup(clientTaskPort,
                                                msg->taskPortInClient,
                                                fixup->address,
                                                fixup->size,
                                                fixup->set_maximum,
                                                fixup->prot);
            }
        }

        size_t hookResultsSize = hookCount * sizeof(int64_t);
        size_t fixupResultsSize = fixupCount * sizeof(int64_t);

        size_t replySize = sizeof(struct hookd_mach_msg_reply) + hookResultsSize + fixupResultsSize;
        reply = malloc(replySize);
        if (!reply)
            goto deny;
        reply->hdr.msgh_size = replySize;

        reply->hookResultsCount = hookCount;
        reply->fixupResultsCount = fixupCount;

        if (hookResults) {
            memcpy(&reply->data[0], hookResults, hookResultsSize);
            free(hookResults);
            hookResults = NULL;
        }
        if (fixupResults) {
            memcpy(&reply->data[hookResultsSize], fixupResults, fixupResultsSize);
            free(fixupResults);
            fixupResults = NULL;
        }

        int32_t bits = MACH_MSGH_BITS_REMOTE(msg->hdr.msgh_bits);
        if (bits == MACH_MSG_TYPE_COPY_SEND) {
            bits = MACH_MSG_TYPE_MOVE_SEND;
        }
        reply->hdr.msgh_bits = MACH_MSGH_BITS(bits, 0);
        reply->hdr.msgh_remote_port = msg->hdr.msgh_remote_port;
        reply->hdr.msgh_local_port = 0;
        reply->hdr.msgh_voucher_port = 0;
        reply->hdr.msgh_id = msg->hdr.msgh_id + 100;

        if (mach_msg_send(&reply->hdr) == KERN_SUCCESS) {
            msg->hdr.msgh_remote_port = 0;
            msg->hdr.msgh_bits = msg->hdr.msgh_bits & ~MACH_MSGH_BITS_REMOTE_MASK;
        }
        free(reply);
        reply = NULL;

    deny:
        free(hookResults);
        free(fixupResults);
        free(reply);
        if (MACH_PORT_VALID(clientTaskPort)) {
            mach_port_mod_refs(mach_task_self(), clientTaskPort, MACH_PORT_RIGHT_SEND, -1);
        }
        mach_msg_destroy(&msg->hdr);
        continue;
    }
}

int main(int argc, char **argv) {
    // Create server port
    mach_port_t serverPort = MACH_PORT_NULL;
    kern_return_t kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &serverPort);
    if (kr != KERN_SUCCESS)
        return kr;
    kr = mach_port_insert_right(mach_task_self(), serverPort, serverPort, MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS)
        return kr;

    // Send server port to parent
    mach_port_t *registeredPorts;
    mach_msg_type_number_t registeredPortsCount = 0;
    kr = mach_ports_lookup(mach_task_self(), &registeredPorts, &registeredPortsCount);
    if (kr != KERN_SUCCESS || registeredPortsCount < 3) {
        return -1;
    }

    mach_port_t checkinPort = registeredPorts[2];
    if (!MACH_PORT_VALID(checkinPort)) {
        return -1;
    }

    mach_msg_header_t hdr = {};
    hdr.msgh_size = sizeof(hdr);
    hdr.msgh_bits |= MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND);
    hdr.msgh_remote_port = checkinPort;
    hdr.msgh_local_port = serverPort;
    hdr.msgh_voucher_port = 0;
    hdr.msgh_id = 0x40000000;

    kr = mach_msg(&hdr, MACH_SEND_MSG, hdr.msgh_size, 0, 0, 0, 0);
    if (kr != KERN_SUCCESS) {
        return kr;
    }

    vm_deallocate(mach_task_self(), (vm_address_t)registeredPorts, sizeof(mach_port_t) * registeredPortsCount);

    // Start server
    server_loop(serverPort);

    return 0;
}
