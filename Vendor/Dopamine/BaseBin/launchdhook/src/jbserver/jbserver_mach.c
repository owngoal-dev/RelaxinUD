#include <bsm/audit.h>
#include <libjailbreak/info.h>
#include <libjailbreak/jbserver.h>
#include <libjailbreak/roothider.h>
#include <mach/mach.h>
#include <stddef.h>

#include "jbdomain_systemwide.h"
#include "process_custom_trust.h"

extern int audit_token_to_pidversion(audit_token_t token);

int jbserver_send_mach_reply(mach_msg_header_t *hdr, void *replyData) {
    kern_return_t kr = -1;

    if (replyData && MACH_PORT_VALID(hdr->msgh_remote_port) && MACH_MSGH_BITS_REMOTE(hdr->msgh_bits) != 0) {
        struct jbserver_mach_msg_reply *reply = (struct jbserver_mach_msg_reply *)replyData;

        // Send reply
        uint32_t bits = MACH_MSGH_BITS_REMOTE(hdr->msgh_bits);
        if (bits == MACH_MSG_TYPE_COPY_SEND)
            bits = MACH_MSG_TYPE_MOVE_SEND;

        reply->msg.hdr.msgh_bits = MACH_MSGH_BITS(bits, 0);
        // size already set
        reply->msg.hdr.msgh_remote_port = hdr->msgh_remote_port;
        reply->msg.hdr.msgh_local_port = 0;
        reply->msg.hdr.msgh_voucher_port = 0;
        reply->msg.hdr.msgh_id = hdr->msgh_id + 100;

        kr = mach_msg_send(&reply->msg.hdr);
        if (kr
            == KERN_SUCCESS /*|| kr == MACH_SEND_INVALID_MEMORY || kr == MACH_SEND_INVALID_RIGHT || kr == MACH_SEND_INVALID_TYPE || kr == MACH_SEND_MSG_TOO_SMALL*/) {
            // All of these imply the message was either sent or destroyed
            // -> Kill the reply port in the original message as we certainly got rid of the associated right
            hdr->msgh_remote_port = 0;
            hdr->msgh_bits = hdr->msgh_bits & ~MACH_MSGH_BITS_REMOTE_MASK;
        }
    }

    return kr;
}

int jbserver_received_mach_message(audit_token_t *auditToken, struct jbserver_mach_msg *jbsMachMsg) {
    int r = -1;

    // Anything implemented by the mach server is provided systemwide
    // So we also need to honor the allowed handler of the systemwide domain
    if (!roothide_domain_allowed(*auditToken))
        return -1;

    uint64_t msgSize = jbsMachMsg->hdr.msgh_size;
    void *replyData = NULL;

    if (jbsMachMsg->action == JBSERVER_MACH_CHECKIN) {
        if (msgSize < sizeof(struct jbserver_mach_msg_checkin))
            return -1;
        struct jbserver_mach_msg_checkin *checkinMsg = (struct jbserver_mach_msg_checkin *)jbsMachMsg;

        size_t replySize = sizeof(struct jbserver_mach_msg_checkin_reply);
        replyData = malloc(replySize);
        struct jbserver_mach_msg_checkin_reply *reply = (struct jbserver_mach_msg_checkin_reply *)replyData;
        memset(reply, 0, replySize);

        char *jbRootPath = NULL, *bootUUID = NULL, *sandboxExtensions = NULL;
        bool fullyDebugged = false;
        int result = systemwide_process_checkin(auditToken,
                                                &jbRootPath,
                                                &bootUUID,
                                                &sandboxExtensions,
                                                &reply->fullyDebugged,
                                                &reply->usesSPTM);

        reply->base.msg.magic = jbsMachMsg->magic;
        reply->base.msg.action = jbsMachMsg->action;
        reply->base.msg.hdr.msgh_size = replySize;

        if (jbRootPath) {
            strlcpy(reply->jbRootPath, jbRootPath, sizeof(reply->jbRootPath));
            free(jbRootPath);
        }
        if (bootUUID) {
            strlcpy(reply->bootUUID, bootUUID, sizeof(reply->bootUUID));
            free(bootUUID);
        }
        if (sandboxExtensions) {
            strlcpy(reply->sandboxExtensions, sandboxExtensions, sizeof(reply->sandboxExtensions));
            free(sandboxExtensions);
        }

        reply->base.status = result;
        r = 0;
    } else if (jbsMachMsg->action == JBSERVER_MACH_FORK_FIX) {
        if (msgSize < sizeof(struct jbserver_mach_msg_forkfix))
            return -1;
        struct jbserver_mach_msg_forkfix *forkfixMsg = (struct jbserver_mach_msg_forkfix *)jbsMachMsg;

        size_t replySize = sizeof(struct jbserver_mach_msg_forkfix_reply);
        replyData = malloc(replySize);
        struct jbserver_mach_msg_forkfix_reply *reply = (struct jbserver_mach_msg_forkfix_reply *)replyData;
        memset(reply, 0, replySize);

        int result = systemwide_fork_fix(auditToken, forkfixMsg->childPid);

        reply->base.msg.magic = jbsMachMsg->magic;
        reply->base.msg.action = jbsMachMsg->action;
        reply->base.msg.hdr.msgh_size = replySize;

        reply->base.status = result;
        r = 0;
    } else if (jbsMachMsg->action == JBSERVER_MACH_FORK_FIX_PREPARE
               || jbsMachMsg->action == JBSERVER_MACH_FORK_FIX_RESTORE
               || jbsMachMsg->action == JBSERVER_MACH_RECONCILE_TXM_TRUST) {
        if (msgSize < sizeof(struct jbserver_mach_msg)) {
            return -1;
        }

        size_t replySize = sizeof(struct jbserver_mach_msg_reply);
        replyData = calloc(1, replySize);
        if (!replyData)
            return -1;
        struct jbserver_mach_msg_reply *reply = replyData;

        int result = 0;
        if (jbsMachMsg->action == JBSERVER_MACH_FORK_FIX_PREPARE) {
            result = systemwide_fork_fix_prepare(auditToken);
        } else if (jbsMachMsg->action == JBSERVER_MACH_FORK_FIX_RESTORE) {
            result = systemwide_fork_fix_restore(auditToken);
        } else {
            result = process_custom_trust_reconcile_sptm(auditToken);
        }
        reply->msg.magic = jbsMachMsg->magic;
        reply->msg.action = jbsMachMsg->action;
        reply->msg.hdr.msgh_size = replySize;
        reply->status = result;
        r = 0;
    } else if (jbsMachMsg->action == JBSERVER_MACH_TRUST_FILE) {
        if (msgSize < sizeof(struct jbserver_mach_msg_trust_fd))
            return -1;
        struct jbserver_mach_msg_trust_fd *trustMsg = (struct jbserver_mach_msg_trust_fd *)jbsMachMsg;

        size_t replySize = sizeof(struct jbserver_mach_msg_trust_fd_reply);
        replyData = malloc(replySize);
        struct jbserver_mach_msg_trust_fd_reply *reply = (struct jbserver_mach_msg_trust_fd_reply *)replyData;
        memset(reply, 0, replySize);

        int result = systemwide_trust_file(auditToken,
                                           trustMsg->fd,
                                           trustMsg->siginfoPopulated ? &trustMsg->siginfo : NULL,
                                           sizeof(struct siginfo));

        reply->base.msg.magic = jbsMachMsg->magic;
        reply->base.msg.action = jbsMachMsg->action;
        reply->base.msg.hdr.msgh_size = replySize;

        reply->base.status = result;
        r = 0;
    } else if (jbsMachMsg->action == JBSERVER_MACH_HOOKD_SEND_MSG) {
        if (!__builtin_available(iOS 19.0, tvOS 19.0, visionOS 3.0, *))
            return -1;

        size_t wrapperSize = offsetof(struct jbserver_mach_msg_hookd_send_msg, hookdMsg);
        if (msgSize < wrapperSize + sizeof(struct hookd_mach_msg) || msgSize > wrapperSize + HOOKD_MSG_MAX_SIZE) {
            return -1;
        }

        struct jbserver_mach_msg_hookd_send_msg *redirect = (void *)jbsMachMsg;
        struct hookd_mach_msg *hookdMessage = (void *)redirect->hookdMsg;
        size_t hookdMessageSize = hookdMessage->hdr.msgh_size;
        if (hookdMessageSize < sizeof(*hookdMessage) || hookdMessageSize > HOOKD_MSG_MAX_SIZE
            || wrapperSize + hookdMessageSize > msgSize) {
            return -1;
        }

        memset(&hookdMessage->hdr, 0, sizeof(hookdMessage->hdr));
        hookdMessage->hdr.msgh_size = (mach_msg_size_t)hookdMessageSize;
        hookdMessage->clientPid = audit_token_to_pid(*auditToken);
        hookdMessage->clientPidVersion = audit_token_to_pidversion(*auditToken);

        uint8_t hookdReplyBuffer[HOOKD_MSG_MAX_SIZE + MAX_TRAILER_SIZE];
        bzero(hookdReplyBuffer, sizeof(hookdReplyBuffer));
        struct hookd_mach_msg_reply *hookdReply = (void *)hookdReplyBuffer;
        hookdReply->hdr.msgh_size = sizeof(hookdReplyBuffer);
        int result = hookd_send_msg(hookdMessage, hookdReply);

        size_t hookdReplySize = 0;
        if (result == 0) {
            hookdReplySize = hookdReply->hdr.msgh_size;
            if (hookdReplySize < sizeof(*hookdReply) || hookdReplySize > HOOKD_MSG_MAX_SIZE) {
                result = -1;
                hookdReplySize = 0;
            }
        }

        size_t replySize = sizeof(struct jbserver_mach_msg_hookd_send_msg_reply) + hookdReplySize;
        replyData = calloc(1, replySize);
        if (!replyData)
            return -1;
        struct jbserver_mach_msg_hookd_send_msg_reply *reply = replyData;
        if (hookdReplySize != 0)
            memcpy(reply->hookdReply, hookdReply, hookdReplySize);

        reply->base.msg.magic = jbsMachMsg->magic;
        reply->base.msg.action = jbsMachMsg->action;
        reply->base.msg.hdr.msgh_size = (mach_msg_size_t)replySize;
        reply->base.status = result;
        r = 0;
    }

    jbserver_send_mach_reply(&jbsMachMsg->hdr, replyData);

    if (replyData)
        free(replyData);

    return r;
}
