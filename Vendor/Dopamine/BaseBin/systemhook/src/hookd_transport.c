#include "hookd_transport.h"

#include <libjailbreak/inline_svc.h>
#include <libjailbreak/jbclient_mach.h>
#include <stdatomic.h>
#include <stddef.h>

static mach_port_t gLaunchdPort = MACH_PORT_NULL;

struct hookd_reply_slot {
    atomic_int owner;
    pid_t portOwner;
    mach_port_t port;
};

// ponytail: eight nonblocking slots bound port state; increase only if real traffic exhausts them.
static struct hookd_reply_slot gReplySlots[8];

static int hookd_reply_slot_acquire(struct hookd_reply_slot **slotOut) {
    pid_t pid = getpid_inline();
    for (size_t i = 0; i < sizeof(gReplySlots) / sizeof(*gReplySlots); i++) {
        struct hookd_reply_slot *slot = &gReplySlots[i];
        int expected = 0;
        if (!atomic_compare_exchange_strong_explicit(&slot->owner,
                                                     &expected,
                                                     pid,
                                                     memory_order_acquire,
                                                     memory_order_relaxed)) {
            if (expected == pid
                || !atomic_compare_exchange_strong_explicit(&slot->owner,
                                                            &expected,
                                                            pid,
                                                            memory_order_acquire,
                                                            memory_order_relaxed)) {
                continue;
            }
        }

        if (slot->portOwner != pid || !MACH_PORT_VALID(slot->port)) {
            mach_port_t port = MACH_PORT_NULL;
            mach_port_options_t options = {.flags = MPO_REPLY_PORT};
            int status = mach_port_construct(mach_task_self(), &options, 0, &port);
            if (status != KERN_SUCCESS) {
                atomic_store_explicit(&slot->owner, 0, memory_order_release);
                return status;
            }
            slot->portOwner = pid;
            slot->port = port;
        }

        *slotOut = slot;
        return KERN_SUCCESS;
    }

    return KERN_RESOURCE_SHORTAGE;
}

int systemhook_hookd_transport_init(void) {
    if (MACH_PORT_VALID(gLaunchdPort))
        return 0;

    mach_port_t launchdPort = jbclient_mach_get_launchd_port();
    if (!MACH_PORT_VALID(launchdPort))
        return KERN_FAILURE;

    gLaunchdPort = launchdPort;
    return 0;
}

int systemhook_hookd_send_msg(struct hookd_mach_msg *hookdMessage, struct hookd_mach_msg_reply *hookdReply) {
    if (!hookdMessage || !hookdReply || !MACH_PORT_VALID(gLaunchdPort)
        || hookdMessage->hdr.msgh_size < sizeof(*hookdMessage) || hookdMessage->hdr.msgh_size > HOOKD_MSG_MAX_SIZE) {
        return KERN_INVALID_ARGUMENT;
    }
    size_t replyCapacity = hookdReply->hdr.msgh_size;
    if (replyCapacity < sizeof(*hookdReply) || replyCapacity > HOOKD_MSG_MAX_SIZE + MAX_TRAILER_SIZE) {
        return KERN_INVALID_ARGUMENT;
    }

    struct hookd_reply_slot *replySlot = NULL;
    int status = hookd_reply_slot_acquire(&replySlot);
    if (status != KERN_SUCCESS)
        return status;
    mach_port_t replyPort = replySlot->port;

    size_t messageSize = sizeof(struct jbserver_mach_msg_hookd_send_msg) + hookdMessage->hdr.msgh_size;
    uint8_t messageStorage[messageSize];
    struct jbserver_mach_msg_hookd_send_msg *message = (void *)messageStorage;
    message->base.hdr.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
    message->base.hdr.msgh_size = (mach_msg_size_t)messageSize;
    message->base.hdr.msgh_remote_port = gLaunchdPort;
    message->base.hdr.msgh_local_port = replyPort;
    message->base.hdr.msgh_voucher_port = MACH_PORT_NULL;
    message->base.hdr.msgh_id = 0x40000000 | 206;
    message->base.action = JBSERVER_MACH_HOOKD_SEND_MSG;
    message->base.magic = JBSERVER_MACH_MAGIC;
    memcpy_inline(message->hookdMsg, hookdMessage, hookdMessage->hdr.msgh_size);

    size_t replyStorageSize = sizeof(struct jbserver_mach_msg_hookd_send_msg_reply) + replyCapacity;
    uint8_t replyStorage[replyStorageSize];
    struct jbserver_mach_msg_hookd_send_msg_reply *reply = (void *)replyStorage;

    status = mach_msg2_overwrite_inline(&message->base.hdr,
                                        message->base.hdr.msgh_size,
                                        &reply->base.msg.hdr,
                                        replyStorageSize,
                                        replyPort);
    if (status != KERN_SUCCESS)
        goto out;
    if (reply->base.status != 0) {
        status = (int)reply->base.status;
        goto out;
    }

    size_t wrapperSize = offsetof(struct jbserver_mach_msg_hookd_send_msg_reply, hookdReply);
    if (reply->base.msg.hdr.msgh_size < wrapperSize + sizeof(*hookdReply)
        || reply->base.msg.hdr.msgh_size > wrapperSize + HOOKD_MSG_MAX_SIZE) {
        status = KERN_FAILURE;
        goto out;
    }
    size_t hookdReplySize = reply->base.msg.hdr.msgh_size - wrapperSize;
    if (hookdReplySize > replyCapacity) {
        status = MACH_RCV_TOO_LARGE;
        goto out;
    }
    memcpy_inline(hookdReply, reply->hookdReply, hookdReplySize);
    status = KERN_SUCCESS;

out:
    atomic_store_explicit(&replySlot->owner, 0, memory_order_release);
    return status;
}
