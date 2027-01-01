#include "fork_fix_reprotect.h"
#include "hookd_provider.h"

#include <TargetConditionals.h>
#include <errno.h>
#include <libjailbreak/hookd.h>
#include <libjailbreak/info.h>
#include <stdlib.h>
#include <string.h>

extern int proc_get_pidversion(pid_t pid);

bool fork_fix_needs_exec_reprotect(void) {
    if (!hookd_provider_is_active())
        return false;
    if (gSystemInfo.xnuVersion.components[0] >= 13432)
        return true;
#if TARGET_OS_IPHONE
    if (__builtin_available(iOS 27.0, *))
        return true;
#endif
    return false;
}

void fork_fix_reprotect_list_reset(struct fork_fix_reprotect_list *list) {
    if (list)
        list->count = 0;
}

void fork_fix_reprotect_list_free(struct fork_fix_reprotect_list *list) {
    if (!list)
        return;
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

static int fork_fix_reprotect_list_append(struct fork_fix_reprotect_list *list,
                                          uint64_t start,
                                          uint64_t size,
                                          vm_prot_t writeProt,
                                          vm_prot_t restoreProt) {
    if (!list || size == 0 || start > UINT64_MAX - size)
        return EINVAL;

    if (list->count > 0) {
        struct fork_fix_reprotect_range *last = &list->items[list->count - 1];
        if (last->start + last->size == start && last->writeProt == writeProt && last->restoreProt == restoreProt
            && last->size <= UINT64_MAX - size) {
            last->size += size;
            return 0;
        }
    }

    if (list->count == list->capacity) {
        if (list->capacity > SIZE_MAX / 2 / sizeof(*list->items))
            return ENOMEM;
        size_t nextCapacity = list->capacity ? list->capacity * 2 : 16;
        struct fork_fix_reprotect_range *nextItems = realloc(list->items, nextCapacity * sizeof(*nextItems));
        if (!nextItems)
            return ENOMEM;
        list->items = nextItems;
        list->capacity = nextCapacity;
    }

    list->items[list->count++] = (struct fork_fix_reprotect_range){
        .start = start,
        .size = size,
        .writeProt = writeProt,
        .restoreProt = restoreProt,
    };
    return 0;
}

int fork_fix_reprotect_collect_entry(struct fork_fix_reprotect_list *list,
                                     uint64_t start,
                                     uint64_t end,
                                     uint8_t prot,
                                     uint8_t maxProt,
                                     bool userDebug) {
    if (!list || !userDebug || (prot & VM_PROT_EXECUTE) == 0 || (maxProt & VM_PROT_WRITE) == 0)
        return 0;
    if (end <= start)
        return EINVAL;

    vm_prot_t writeProt = (vm_prot_t)((maxProt & VM_PROT_READ) | VM_PROT_WRITE);
    return fork_fix_reprotect_list_append(list, start, end - start, writeProt, (vm_prot_t)prot);
}

static int fork_fix_reprotect_fail(struct fork_fix_reprotect_error *errorOut,
                                   const char *stage,
                                   int status,
                                   uint64_t address,
                                   size_t size) {
    if (errorOut) {
        errorOut->stage = stage;
        errorOut->status = status;
        errorOut->address = address;
        errorOut->size = size;
    }
    return status;
}

int fork_fix_reprotect_child(pid_t childPid,
                             const struct fork_fix_reprotect_list *list,
                             struct fork_fix_reprotect_error *errorOut) {
    if (errorOut)
        *errorOut = (struct fork_fix_reprotect_error){0};
    if (!list || list->count == 0)
        return 0;
    if (!hookd_send_msg || !hookd_provider_is_active())
        return fork_fix_reprotect_fail(errorOut, "child-reprotect-unavailable", ENOTSUP, 0, 0);

    int childPidVersion = proc_get_pidversion(childPid);
    if (childPidVersion <= 0)
        return fork_fix_reprotect_fail(errorOut, "child-reprotect-pidversion", ESRCH, 0, 0);

    enum {
        kForkFixReprotectMaxFixups = (HOOKD_MSG_MAX_SIZE - sizeof(struct hookd_mach_msg))
            / sizeof(struct hookd_encoded_fixup),
        kForkFixReprotectMaxRanges = kForkFixReprotectMaxFixups / 2,
    };
    _Static_assert(kForkFixReprotectMaxRanges > 0, "hookd message must fit at least one reprotect pair");
    _Static_assert(sizeof(struct hookd_mach_msg_reply) + (kForkFixReprotectMaxRanges * 2) * sizeof(int64_t)
                       <= HOOKD_MSG_MAX_SIZE,
                   "hookd reply must fit within HOOKD_MSG_MAX_SIZE");

    for (size_t offset = 0; offset < list->count; offset += kForkFixReprotectMaxRanges) {
        size_t batchRanges = list->count - offset;
        if (batchRanges > kForkFixReprotectMaxRanges)
            batchRanges = kForkFixReprotectMaxRanges;
        size_t fixupCount = batchRanges * 2;

        uint8_t msgBuf[HOOKD_MSG_MAX_SIZE];
        memset(msgBuf, 0, sizeof(msgBuf));
        struct hookd_mach_msg *msg = (struct hookd_mach_msg *)msgBuf;
        msg->hdr.msgh_size = (mach_msg_size_t)(sizeof(*msg) + fixupCount * sizeof(struct hookd_encoded_fixup));
        msg->clientPid = childPid;
        msg->clientPidVersion = childPidVersion;
        msg->taskPortInClient = (task_port_t)-1;
        msg->hooksStartOff = 0;
        msg->fixupsStartOff = 0;

        for (size_t index = 0; index < batchRanges; index++) {
            const struct fork_fix_reprotect_range *range = &list->items[offset + index];
            struct hookd_encoded_fixup pair[2] = {
                {
                    .address = (vm_address_t)range->start,
                    .size = (vm_size_t)range->size,
                    .set_maximum = false,
                    .prot = range->writeProt,
                },
                {
                    .address = (vm_address_t)range->start,
                    .size = (vm_size_t)range->size,
                    .set_maximum = false,
                    .prot = range->restoreProt,
                },
            };
            memcpy(&msg->data[index * sizeof(pair)], pair, sizeof(pair));
        }

        uint8_t replyBuf[HOOKD_MSG_MAX_SIZE + MAX_TRAILER_SIZE];
        memset(replyBuf, 0, sizeof(replyBuf));
        struct hookd_mach_msg_reply *reply = (struct hookd_mach_msg_reply *)replyBuf;
        reply->hdr.msgh_size = sizeof(replyBuf);

        int rpcStatus = hookd_send_msg(msg, reply);
        if (rpcStatus != 0) {
            return fork_fix_reprotect_fail(errorOut,
                                           "child-reprotect-rpc",
                                           rpcStatus,
                                           list->items[offset].start,
                                           (size_t)list->items[offset].size);
        }

        size_t expectedReplySize = sizeof(*reply) + fixupCount * sizeof(int64_t);
        if (reply->hdr.msgh_size != expectedReplySize || reply->hookResultsCount != 0
            || reply->fixupResultsCount != fixupCount) {
            return fork_fix_reprotect_fail(errorOut,
                                           "child-reprotect-reply",
                                           EIO,
                                           list->items[offset].start,
                                           (size_t)list->items[offset].size);
        }

        for (size_t fixupIndex = 0; fixupIndex < fixupCount; fixupIndex++) {
            int64_t kr = 0;
            memcpy(&kr, &reply->data[fixupIndex * sizeof(kr)], sizeof(kr));
            if (kr != KERN_SUCCESS) {
                const struct fork_fix_reprotect_range *range = &list->items[offset + (fixupIndex / 2)];
                int reportedStatus = (kr > 0 && kr <= INT32_MAX) ? (int)kr : EIO;
                return fork_fix_reprotect_fail(errorOut,
                                               "child-reprotect-apply",
                                               reportedStatus,
                                               range->start,
                                               (size_t)range->size);
            }
        }
    }

    return 0;
}
