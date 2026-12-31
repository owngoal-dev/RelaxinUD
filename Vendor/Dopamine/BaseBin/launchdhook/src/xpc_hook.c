#include <bsm/libbsm.h>
#include <libjailbreak/jbserver.h>
#include <libjailbreak/libjailbreak.h>
#include <libproc.h>
#include <mach-o/dyld.h>
#include <sandbox.h>
#include <substrate.h>
#include <xpc/xpc.h>

mach_msg_header_t *dispatch_mach_msg_get_msg(void *message, size_t *_Nullable sizeOut);
int jbserver_received_mach_message(audit_token_t *auditToken, struct jbserver_mach_msg *jbsMachMsg);

int xpc_receive_mach_msg(void *message, void *argument2, void *argument3, void *argument4, xpc_object_t *objectOut);
int (*xpc_receive_mach_msg_orig)(void *message,
                                 void *argument2,
                                 void *argument3,
                                 void *argument4,
                                 xpc_object_t *objectOut);

int xpc_receive_mach_msg_hook(void *message,
                              void *argument2,
                              void *argument3,
                              void *argument4,
                              xpc_object_t *objectOut) {
    size_t messageBufferSize = 0;
    struct jbserver_mach_msg *jbserverMachMessage = (struct jbserver_mach_msg *)
        dispatch_mach_msg_get_msg(message, &messageBufferSize);
    bool wasProcessed = false;
    if (jbserverMachMessage != NULL && messageBufferSize >= sizeof(mach_msg_header_t)) {
        size_t messageSize = jbserverMachMessage->hdr.msgh_size;
        if (messageSize <= messageBufferSize && messageSize >= sizeof(struct jbserver_mach_msg)
            && jbserverMachMessage->magic == JBSERVER_MACH_MAGIC) {
            mach_msg_context_trailer_t *trailer = (mach_msg_context_trailer_t *)((uint8_t *)jbserverMachMessage
                                                                                 + round_msg(jbserverMachMessage->hdr
                                                                                                 .msgh_size));
            jbserver_received_mach_message(&trailer->msgh_audit, jbserverMachMessage);
            wasProcessed = true;
            // Pass the message to xpc_receive_mach_msg anyway; it will dispose of the message for us.
        }
    }
    int result = xpc_receive_mach_msg_orig(message, argument2, argument3, argument4, objectOut);
    if (!wasProcessed && result == 0 && objectOut && *objectOut) {
        if (jbserver_received_xpc_message(&gGlobalServer, *objectOut) == 0) {
            // Returning non-null here makes launchd disregard this message. Jailbreak messages are handled here.
            xpc_release(*objectOut);
            return 22;
        }
    }
    return result;
}

void init_xpc_hooks(void) {
    MSHookFunction(xpc_receive_mach_msg, (void *)xpc_receive_mach_msg_hook, (void **)&xpc_receive_mach_msg_orig);
}
