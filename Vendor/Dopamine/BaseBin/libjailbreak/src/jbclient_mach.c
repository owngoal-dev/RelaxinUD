#include "jbclient_mach.h"

#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <stddef.h>
#include <sys/mount.h>
#include <sys/stat.h>
extern int fileport_makeport(int fd, mach_port_t *port);

mach_port_t jbclient_mach_get_launchd_port(void) {
    mach_port_t launchdPort = MACH_PORT_NULL;
    task_get_bootstrap_port(mach_task_self(), &launchdPort);
    if (launchdPort == MACH_PORT_NULL) {
        mach_port_t *registeredPorts;
        mach_msg_type_number_t registeredPortsCount = 0;
        if (mach_ports_lookup(mach_task_self(), &registeredPorts, &registeredPortsCount) == KERN_SUCCESS) {
            launchdPort = registeredPorts[0];
            for (mach_msg_type_number_t i = 1; i < registeredPortsCount; i++) {
                mach_port_deallocate(mach_task_self(), registeredPorts[i]);
            }
            vm_deallocate(mach_task_self(), (vm_address_t)registeredPorts, registeredPortsCount * sizeof(mach_port_t));
        }
    }

    return launchdPort;
}

kern_return_t jbclient_mach_send_msg(mach_msg_header_t *hdr, struct jbserver_mach_msg_reply *reply) {
    mach_port_t replyPort = mig_get_reply_port();
    if (!replyPort)
        return KERN_FAILURE;

    mach_port_t launchdPort = jbclient_mach_get_launchd_port();
    if (!launchdPort)
        return KERN_FAILURE;

    hdr->msgh_bits |= MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);

    // size already set
    hdr->msgh_remote_port = launchdPort;
    hdr->msgh_local_port = replyPort;
    hdr->msgh_voucher_port = 0;
    hdr->msgh_id = 0x40000000 | 206;
    // 206: magic value to make WebContent work (seriously, this is the only ID that the WebContent sandbox allows)

    reply->status = -1;
    kern_return_t kr;
    if (((struct jbserver_mach_msg *)hdr)->action == JBSERVER_MACH_HOOKD_SEND_MSG) {
        // Stay inside one Mach RPC while hookd temporarily changes executable-page protections.
        kr = mach_msg_overwrite(hdr,
                                MACH_SEND_MSG | MACH_RCV_MSG,
                                hdr->msgh_size,
                                reply->msg.hdr.msgh_size,
                                replyPort,
                                0,
                                0,
                                &reply->msg.hdr,
                                0);
    } else {
        kr = mach_msg(hdr, MACH_SEND_MSG, hdr->msgh_size, 0, 0, 0, 0);
        if (kr == KERN_SUCCESS) {
            kr = mach_msg(&reply->msg.hdr, MACH_RCV_MSG, 0, reply->msg.hdr.msgh_size, replyPort, 0, 0);
        }
    }
    if (kr != KERN_SUCCESS) {
        mach_port_deallocate(mach_task_self(), launchdPort);
        return kr;
    }

    // Get rid of any rights we might have received
    mach_msg_destroy(&reply->msg.hdr);
    mach_port_deallocate(mach_task_self(), launchdPort);
    return KERN_SUCCESS;
}

int jbclient_mach_process_checkin(char *jbRootPathOut,
                                  char *bootUUIDOut,
                                  char *sandboxExtensionsOut,
                                  bool *fullyDebuggedOut,
                                  bool *usesSPTMOut) {
    struct jbserver_mach_msg_checkin msg;
    msg.base.hdr.msgh_size = sizeof(msg);
    msg.base.hdr.msgh_bits = 0;
    msg.base.action = JBSERVER_MACH_CHECKIN;
    msg.base.magic = JBSERVER_MACH_MAGIC;

    size_t replySize = sizeof(struct jbserver_mach_msg_checkin_reply) + MAX_TRAILER_SIZE;
    uint8_t replyU[replySize];
    bzero(replyU, replySize);
    struct jbserver_mach_msg_checkin_reply *reply = (struct jbserver_mach_msg_checkin_reply *)&replyU;
    reply->base.msg.hdr.msgh_size = replySize;

    kern_return_t kr = jbclient_mach_send_msg(&msg.base.hdr, (struct jbserver_mach_msg_reply *)reply);
    if (kr != KERN_SUCCESS)
        return kr;

    reply->jbRootPath[sizeof(reply->jbRootPath) - 1] = '\0';
    if (jbRootPathOut)
        strcpy(jbRootPathOut, reply->jbRootPath);

    reply->bootUUID[sizeof(reply->bootUUID) - 1] = '\0';
    if (bootUUIDOut)
        strcpy(bootUUIDOut, reply->bootUUID);

    reply->sandboxExtensions[sizeof(reply->sandboxExtensions) - 1] = '\0';
    if (sandboxExtensionsOut)
        strcpy(sandboxExtensionsOut, reply->sandboxExtensions);

    if (fullyDebuggedOut)
        *fullyDebuggedOut = reply->fullyDebugged;
    if (usesSPTMOut)
        *usesSPTMOut = reply->usesSPTM;

    return (int)reply->base.status;
}

int jbclient_mach_fork_fix(pid_t childPid) {
    struct jbserver_mach_msg_forkfix msg;
    msg.base.hdr.msgh_size = sizeof(msg);
    msg.base.hdr.msgh_bits = 0;
    msg.base.action = JBSERVER_MACH_FORK_FIX;
    msg.base.magic = JBSERVER_MACH_MAGIC;

    msg.childPid = childPid;

    size_t replySize = sizeof(struct jbserver_mach_msg_forkfix_reply) + MAX_TRAILER_SIZE;
    uint8_t replyU[replySize];
    bzero(replyU, replySize);
    struct jbserver_mach_msg_forkfix_reply *reply = (struct jbserver_mach_msg_forkfix_reply *)&replyU;
    reply->base.msg.hdr.msgh_size = replySize;

    kern_return_t kr = jbclient_mach_send_msg(&msg.base.hdr, (struct jbserver_mach_msg_reply *)reply);
    if (kr != KERN_SUCCESS)
        return kr;

    return (int)reply->base.status;
}

static int jbclient_mach_simple_action(uint64_t action) {
    struct jbserver_mach_msg msg = {0};
    msg.hdr.msgh_size = sizeof(msg);
    msg.action = action;
    msg.magic = JBSERVER_MACH_MAGIC;

    size_t replySize = sizeof(struct jbserver_mach_msg_reply) + MAX_TRAILER_SIZE;
    uint8_t replyU[replySize];
    bzero(replyU, replySize);
    struct jbserver_mach_msg_reply *reply = (struct jbserver_mach_msg_reply *)&replyU;
    reply->msg.hdr.msgh_size = replySize;

    kern_return_t kr = jbclient_mach_send_msg(&msg.hdr, reply);
    if (kr != KERN_SUCCESS)
        return kr;

    return (int)reply->status;
}

int jbclient_mach_fork_fix_prepare(void) {
    return jbclient_mach_simple_action(JBSERVER_MACH_FORK_FIX_PREPARE);
}

int jbclient_mach_fork_fix_restore(void) {
    return jbclient_mach_simple_action(JBSERVER_MACH_FORK_FIX_RESTORE);
}

int jbclient_mach_reconcile_txm_trust(void) {
    return jbclient_mach_simple_action(JBSERVER_MACH_RECONCILE_TXM_TRUST);
}

int jbclient_mach_trust_file(int fd, struct siginfo *siginfo) {
    struct jbserver_mach_msg_trust_fd msg;
    msg.base.hdr.msgh_size = sizeof(msg);
    msg.base.hdr.msgh_bits = 0;
    msg.base.action = JBSERVER_MACH_TRUST_FILE;
    msg.base.magic = JBSERVER_MACH_MAGIC;

    msg.fd = fd;
    msg.siginfoPopulated = siginfo ? true : false;
    if (siginfo) {
        memcpy(&msg.siginfo, siginfo, sizeof(struct siginfo));
    }

    size_t replySize = sizeof(struct jbserver_mach_msg_trust_fd_reply) + MAX_TRAILER_SIZE;
    uint8_t replyU[replySize];
    bzero(replyU, replySize);
    struct jbserver_mach_msg_trust_fd_reply *reply = (struct jbserver_mach_msg_trust_fd_reply *)&replyU;
    reply->base.msg.hdr.msgh_size = replySize;

    kern_return_t kr = jbclient_mach_send_msg(&msg.base.hdr, (struct jbserver_mach_msg_reply *)reply);
    if (kr != KERN_SUCCESS)
        return kr;

    return (int)reply->base.status;
}

int jbclient_mach_hookd_send_msg(struct hookd_mach_msg *hookdMsg, struct hookd_mach_msg_reply *hookdReply) {
    if (!hookdMsg || !hookdReply || hookdMsg->hdr.msgh_size < sizeof(*hookdMsg)
        || hookdMsg->hdr.msgh_size > HOOKD_MSG_MAX_SIZE) {
        return -1;
    }

    size_t messageSize = sizeof(struct jbserver_mach_msg_hookd_send_msg) + hookdMsg->hdr.msgh_size;
    uint8_t messageBuffer[sizeof(struct jbserver_mach_msg_hookd_send_msg) + HOOKD_MSG_MAX_SIZE];
    bzero(messageBuffer, sizeof(messageBuffer));
    struct jbserver_mach_msg_hookd_send_msg *message = (void *)messageBuffer;
    message->base.hdr.msgh_size = (mach_msg_size_t)messageSize;
    message->base.action = JBSERVER_MACH_HOOKD_SEND_MSG;
    message->base.magic = JBSERVER_MACH_MAGIC;
    memcpy(message->hookdMsg, hookdMsg, hookdMsg->hdr.msgh_size);

    uint8_t replyBuffer[sizeof(struct jbserver_mach_msg_hookd_send_msg_reply) + HOOKD_MSG_MAX_SIZE + MAX_TRAILER_SIZE];
    bzero(replyBuffer, sizeof(replyBuffer));
    struct jbserver_mach_msg_hookd_send_msg_reply *fullReply = (void *)replyBuffer;
    fullReply->base.msg.hdr.msgh_size = sizeof(replyBuffer);

    kern_return_t kr = jbclient_mach_send_msg(&message->base.hdr, (struct jbserver_mach_msg_reply *)fullReply);
    if (kr != KERN_SUCCESS || fullReply->base.status != 0) {
        return kr != KERN_SUCCESS ? kr : (int)fullReply->base.status;
    }

    size_t wrapperSize = offsetof(struct jbserver_mach_msg_hookd_send_msg_reply, hookdReply);
    if (fullReply->base.msg.hdr.msgh_size < wrapperSize + sizeof(*hookdReply)
        || fullReply->base.msg.hdr.msgh_size > wrapperSize + HOOKD_MSG_MAX_SIZE) {
        return -1;
    }
    size_t hookdReplySize = fullReply->base.msg.hdr.msgh_size - wrapperSize;
    memcpy(hookdReply, fullReply->hookdReply, hookdReplySize);
    return 0;
}
